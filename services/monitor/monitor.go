package monitor

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cookiengineer/procexp/adapters/procfs"
	"github.com/cookiengineer/procexp/models"
	"github.com/cookiengineer/procexp/services/filehistory"
	"github.com/cookiengineer/procexp/services/network"
)

// Config controls sampling cadence and history retention.
type Config struct {
	Interval            time.Duration
	HistoryCapacity     int
	ScanFileDescriptors bool
	ScanSockets         bool
}

func DefaultConfig() Config {
	return Config{
		Interval:            time.Second,
		HistoryCapacity:     180,
		ScanFileDescriptors: true,
		ScanSockets:         true,
	}
}

type previousProcess struct {
	SampledAt   time.Time
	UserTicks   uint64
	SystemTicks uint64
	ReadBytes   uint64
	WriteBytes  uint64
	Access      models.AccessLevel
}

type previousNetwork struct {
	SampledAt   time.Time
	Received    uint64
	Sent        uint64
	ReceiveRate float64
	SendRate    float64
}

type cachedStatus struct {
	At     time.Time
	Status procfs.ProcessStatus
	Err    error
}

type staticProcessInfo struct {
	ReceivedAt   time.Time
	CommandLine  string
	Executable   string
	WorkingDir   string
	RootDir      string
	LoginUID     uint32
	FileInfoRead bool
}

type systemPrevious struct {
	SampledAt        time.Time
	CPU              procfs.CPUTimes
	Cores            []procfs.CPUTimes
	ContextSwitches  uint64
	ProcessesCreated uint64
	Disks            map[string]procfs.DiskCounters
	Network          map[string]procfs.NetworkInterfaceCounters
}

// Monitor samples procfs and publishes snapshots. It is safe to call Snapshot
// and History from the GTK main thread while the sampling loop runs.
type Monitor struct {
	config  Config
	reader  *procfs.Reader
	network *network.Service
	files   *filehistory.Tracker
	logger  *slog.Logger

	mu               sync.RWMutex
	snapshot         atomic.Pointer[models.Snapshot]
	histories        map[models.ProcessIdentity]*models.ProcessHistory
	systemHistory    *models.SystemHistory
	staticInfo       map[models.ProcessIdentity]staticProcessInfo
	previous         map[models.ProcessIdentity]previousProcess
	previousNetwork  map[models.ProcessIdentity]previousNetwork
	statusCache      map[models.ProcessIdentity]cachedStatus
	previousSystem   systemPrevious
	lastFileScan     time.Time
	socketIndex      map[uint64][]models.ProcessIdentity
	processSockets   map[models.ProcessIdentity][]uint64
	fdCounts         map[models.ProcessIdentity]int
	networkAvailable bool
	startedAt        time.Time
}

func New(config Config, reader *procfs.Reader, networkService *network.Service, fileTracker *filehistory.Tracker, logger *slog.Logger) *Monitor {
	if config.Interval <= 0 {
		config.Interval = time.Second
	}
	if config.HistoryCapacity <= 0 {
		config.HistoryCapacity = 180
	}
	if logger == nil {
		logger = slog.Default()
	}
	monitor := &Monitor{
		config:          config,
		reader:          reader,
		network:         networkService,
		logger:          logger,
		histories:       make(map[models.ProcessIdentity]*models.ProcessHistory),
		systemHistory:   models.NewSystemHistory(config.HistoryCapacity),
		staticInfo:      make(map[models.ProcessIdentity]staticProcessInfo),
		previous:        make(map[models.ProcessIdentity]previousProcess),
		previousNetwork: make(map[models.ProcessIdentity]previousNetwork),
		statusCache:     make(map[models.ProcessIdentity]cachedStatus),
		socketIndex:     make(map[uint64][]models.ProcessIdentity),
		processSockets:  make(map[models.ProcessIdentity][]uint64),
		fdCounts:        make(map[models.ProcessIdentity]int),
		startedAt:       time.Now(),
	}
	empty := &models.Snapshot{SampledAt: time.Now(), Processes: map[models.ProcessIdentity]models.ProcessRecord{}}
	monitor.snapshot.Store(empty)
	return monitor
}

// Run samples until the context is cancelled.
func (m *Monitor) Run(ctx context.Context) {
	ticker := time.NewTicker(m.config.Interval)
	defer ticker.Stop()
	m.SampleOnce()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.SampleOnce()
		}
	}
}

// SampleOnce performs one complete sampling pass. It is exported for tests and
// for the headless probe command.
func (m *Monitor) SampleOnce() {
	started := time.Now()
	processIDs, err := m.reader.ListProcessIDs()
	if err != nil {
		m.logger.Warn("cannot enumerate processes", "error", err)
		return
	}

	now := time.Now()
	records := make(map[models.ProcessIdentity]models.ProcessRecord, len(processIDs))
	pidToIdentity := make(map[int32]models.ProcessIdentity, len(processIDs))

	for _, pid := range processIDs {
		record, ok := m.readProcess(pid, now)
		if !ok {
			continue
		}
		records[record.Identity] = record
		pidToIdentity[pid] = record.Identity
	}

	m.refreshFileDescriptorMetadata(now, records, pidToIdentity)

	// Attach the fd-derived data after the optional scan.
	for identity, record := range records {
		if count, ok := m.fdCounts[identity]; ok {
			record.FileDescriptorCount = count
			record.FileDescriptorCountAvailable = true
		}
		if inodes, ok := m.processSockets[identity]; ok {
			m.attachNetwork(&record, inodes, now)
		}
		records[identity] = record
	}

	children, roots := buildProcessTree(records, pidToIdentity)
	systemStats := m.readSystem(now, records)
	snapshot := &models.Snapshot{
		SampledAt: now,
		Processes: records,
		Children:  children,
		Roots:     roots,
		System:    systemStats,
	}
	m.snapshot.Store(snapshot)
	m.appendHistory(now, records, systemStats)
	m.prunePrevious(records)

	m.logger.Debug("sample complete",
		"processes", len(records),
		"duration", time.Since(started),
	)
}

func (m *Monitor) readProcess(pid int32, now time.Time) (models.ProcessRecord, bool) {
	stat, err := m.reader.ReadProcessStat(pid)
	if err != nil {
		return models.ProcessRecord{}, false
	}
	status, statusErr := m.readStatus(stat.Identity, pid, now)
	var memoryCounts procfs.ProcessMemoryCounts
	var memoryErr error
	if statusErr != nil || status.Memory.ResidentBytes == 0 {
		memoryCounts, memoryErr = m.reader.ReadProcessMemoryCounts(pid)
	}

	record := models.ProcessRecord{
		Identity:  stat.Identity,
		ParentPID: stat.ParentPID,
		Name:      stat.Name,
		State:     stat.State,
		StartedAt: m.reader.StartTime(stat.StartTimeTicks),
		Nice:      stat.Nice,
		Priority:  stat.Priority,
		Policy:    stat.Policy,
		Processor: stat.Processor,
		CPU: models.CPUUsage{
			UserTicks:        stat.UserTicks,
			SystemTicks:      stat.SystemTicks,
			ChildUserTicks:   stat.ChildUserTicks,
			ChildSystemTicks: stat.ChildSystemTicks,
			Total:            ticksToDuration(stat.UserTicks+stat.SystemTicks, m.reader.ClockTicks),
		},
		ThreadCount: int(stat.ThreadCount),
		Access:      models.AccessPartial,
	}
	if stat.IsKernelThread {
		record.Flags |= models.FlagKernelThread
	}

	if statusErr == nil {
		if status.CapabilityEffective != 0 {
			record.Flags |= models.FlagHasCapabilities
		}
		record.UserID = status.UserID
		record.GroupID = status.GroupID
		record.UserName = m.reader.LookupUser(status.UserID)
		record.GroupName = m.reader.LookupGroup(status.GroupID)
		record.ThreadCount = status.ThreadCount
		record.Memory = status.Memory
	} else {
		record.Access = models.AccessPartial
		record.Memory.Reason = statusErr.Error()
	}
	if memoryErr == nil {
		if record.Memory.VirtualBytes == 0 {
			record.Memory.VirtualBytes = memoryCounts.VirtualBytes
		}
		if record.Memory.ResidentBytes == 0 {
			record.Memory.ResidentBytes = memoryCounts.ResidentBytes
		}
		if record.Memory.SharedBytes == 0 {
			record.Memory.SharedBytes = memoryCounts.SharedBytes
		}
		if record.Memory.TextBytes == 0 {
			record.Memory.TextBytes = memoryCounts.TextBytes
		}
		if record.Memory.LibraryBytes == 0 {
			record.Memory.LibraryBytes = memoryCounts.LibraryBytes
		}
		if record.Memory.DataBytes == 0 {
			record.Memory.DataBytes = memoryCounts.DataBytes
		}
		record.Memory.Available = true
	}

	io, ioErr := m.reader.ReadProcessIO(pid)
	if ioErr == nil {
		record.Disk = models.DiskUsage{
			ReadBytes:           io.ReadBytes,
			WriteBytes:          io.WriteBytes,
			CancelledWriteBytes: io.CancelledWriteBytes,
			LogicalReadBytes:    io.LogicalReadBytes,
			LogicalWriteBytes:   io.LogicalWriteBytes,
			ReadSyscalls:        io.ReadSyscalls,
			WriteSyscalls:       io.WriteSyscalls,
			Available:           true,
		}
	} else {
		record.Disk.Available = false
		record.Disk.Reason = ioErr.Error()
	}
	if statusErr == nil && ioErr == nil {
		record.Access = models.AccessFull
	}

	info := m.staticInfoFor(stat.Identity, pid, now)
	record.CommandLine = info.CommandLine
	record.ExecutablePath = info.Executable
	record.WorkingDirectory = info.WorkingDir
	record.RootDirectory = info.RootDir
	record.LoginUID = info.LoginUID

	record.Flags |= classifyFlags(record, os.Geteuid(), info)
	record.CPU.Percent, record.Disk.ReadBytesPerSecond, record.Disk.WriteBytesPerSecond =
		m.calculateProcessRates(record, now)

	if record.Network.ReceivePerSecond == 0 {
		record.Network.Available = false
		if !m.networkAvailable {
			record.Network.Reason = "network attribution is not available"
		}
	}
	return record, true
}

func (m *Monitor) readStatus(identity models.ProcessIdentity, pid int32, now time.Time) (procfs.ProcessStatus, error) {
	if cached, ok := m.statusCache[identity]; ok && now.Sub(cached.At) < 2*time.Second {
		return cached.Status, cached.Err
	}
	status, err := m.reader.ReadProcessStatus(pid)
	m.statusCache[identity] = cachedStatus{At: now, Status: status, Err: err}
	return status, err
}

func (m *Monitor) staticInfoFor(identity models.ProcessIdentity, pid int32, now time.Time) staticProcessInfo {
	info, ok := m.staticInfo[identity]
	if ok && now.Sub(info.ReceivedAt) < 30*time.Second {
		return info
	}
	info = staticProcessInfo{ReceivedAt: now}
	if command, err := m.reader.ReadCommandLine(pid); err == nil {
		info.CommandLine = strings.Join(command, " ")
	}
	if executable, err := m.reader.ReadLink(pid, "exe"); err == nil {
		info.Executable = strings.TrimSuffix(executable, " (deleted)")
	}
	if workingDirectory, err := m.reader.ReadLink(pid, "cwd"); err == nil {
		info.WorkingDir = workingDirectory
	}
	if rootDirectory, err := m.reader.ReadLink(pid, "root"); err == nil {
		info.RootDir = rootDirectory
	}
	if data, err := m.reader.ReadProcessFile(pid, "loginuid", 4096); err == nil {
		info.LoginUID = uint32(models.ParseUint(strings.TrimSpace(string(data))))
	}
	info.FileInfoRead = true
	m.staticInfo[identity] = info
	return info
}

func classifyFlags(record models.ProcessRecord, effectiveUserID int, info staticProcessInfo) models.ProcessFlags {
	var flags models.ProcessFlags
	if int(record.UserID) == effectiveUserID {
		flags |= models.FlagOwnUser
	}
	if record.State == "Z" {
		flags |= models.FlagZombie
	}
	if record.State == "T" || record.State == "t" {
		flags |= models.FlagStopped
	}
	if record.Access != models.AccessFull {
		flags |= models.FlagRestricted
	}
	return flags
}

func (m *Monitor) calculateProcessRates(record models.ProcessRecord, now time.Time) (cpuPercent, readRate, writeRate float64) {
	previous, ok := m.previous[record.Identity]
	m.previous[record.Identity] = previousProcess{
		SampledAt:   now,
		UserTicks:   record.CPU.UserTicks,
		SystemTicks: record.CPU.SystemTicks,
		ReadBytes:   record.Disk.ReadBytes,
		WriteBytes:  record.Disk.WriteBytes,
		Access:      record.Access,
	}
	if !ok {
		return 0, 0, 0
	}
	elapsed := now.Sub(previous.SampledAt).Seconds()
	if elapsed <= 0 {
		return 0, 0, 0
	}
	currentTicks := record.CPU.UserTicks + record.CPU.SystemTicks
	previousTicks := previous.UserTicks + previous.SystemTicks
	if currentTicks >= previousTicks {
		deltaTicks := currentTicks - previousTicks
		cpuPercent = float64(deltaTicks) / float64(m.reader.ClockTicks) / elapsed * 100
	}
	if record.Disk.ReadBytes >= previous.ReadBytes {
		readRate = float64(record.Disk.ReadBytes-previous.ReadBytes) / elapsed
	}
	if record.Disk.WriteBytes >= previous.WriteBytes {
		writeRate = float64(record.Disk.WriteBytes-previous.WriteBytes) / elapsed
	}
	return cpuPercent, readRate, writeRate
}

func (m *Monitor) refreshFileDescriptorMetadata(now time.Time, records map[models.ProcessIdentity]models.ProcessRecord, pidToIdentity map[int32]models.ProcessIdentity) {
	if !m.config.ScanFileDescriptors && !m.config.ScanSockets {
		return
	}
	if !m.lastFileScan.IsZero() && now.Sub(m.lastFileScan) < 5*time.Second {
		return
	}
	m.lastFileScan = now
	newCounts := make(map[models.ProcessIdentity]int)
	socketIndex := make(map[uint64][]models.ProcessIdentity)
	processSockets := make(map[models.ProcessIdentity][]uint64)
	for pid, identity := range pidToIdentity {
		entries, err := m.reader.ListFileDescriptors(pid)
		if err != nil {
			continue
		}
		newCounts[identity] = len(entries)
		observedFiles := make([]models.OpenFile, 0, len(entries))
		for _, entry := range entries {
			observedFiles = append(observedFiles, models.OpenFile{
				FileDescriptor: entry.FileDescriptor,
				Kind:           entry.Kind,
				Target:         entry.LinkTarget,
				LinkTarget:     entry.LinkTarget,
				Deleted:        entry.Deleted,
			})
			if entry.Kind != models.OpenFileSocket {
				continue
			}
			value := strings.TrimSuffix(strings.TrimPrefix(entry.LinkTarget, "socket:["), "]")
			inode := models.ParseUint(value)
			if inode == 0 {
				continue
			}
			socketIndex[inode] = append(socketIndex[inode], identity)
			processSockets[identity] = append(processSockets[identity], inode)
		}
		if m.files != nil && m.config.ScanFileDescriptors {
			m.files.Observe(identity, observedFiles, now)
		}
	}
	m.fdCounts = newCounts
	m.socketIndex = socketIndex
	m.processSockets = processSockets
	if m.config.ScanSockets && m.network != nil {
		if err := m.network.Refresh(); err != nil {
			m.networkAvailable = false
			m.logger.Debug("network refresh failed", "error", err)
		} else {
			m.networkAvailable = true
		}
	}
}

func (m *Monitor) attachNetwork(record *models.ProcessRecord, inodes []uint64, now time.Time) {
	if m.network == nil {
		record.Network.Available = false
		record.Network.Reason = "network service is not configured"
		return
	}
	received, sent, available := m.network.TotalsForInodes(inodes)
	record.Network.ReceivedBytes = received
	record.Network.SentBytes = sent
	record.Network.Available = available
	if !available {
		record.Network.Reason = "TCP byte counters are unavailable for these sockets"
	}
	previous, ok := m.previousNetwork[record.Identity]
	if ok && !previous.SampledAt.IsZero() {
		if received == previous.Received && sent == previous.Sent {
			record.Network.ReceivePerSecond = previous.ReceiveRate
			record.Network.SendPerSecond = previous.SendRate
			return
		}
		elapsed := now.Sub(previous.SampledAt).Seconds()
		if elapsed > 0 {
			if received >= previous.Received {
				record.Network.ReceivePerSecond = float64(received-previous.Received) / elapsed
			}
			if sent >= previous.Sent {
				record.Network.SendPerSecond = float64(sent-previous.Sent) / elapsed
			}
		}
	}
	m.previousNetwork[record.Identity] = previousNetwork{
		SampledAt:   now,
		Received:    received,
		Sent:        sent,
		ReceiveRate: record.Network.ReceivePerSecond,
		SendRate:    record.Network.SendPerSecond,
	}
}

func buildProcessTree(records map[models.ProcessIdentity]models.ProcessRecord, pidToIdentity map[int32]models.ProcessIdentity) (map[models.ProcessIdentity][]models.ProcessIdentity, []models.ProcessIdentity) {
	children := make(map[models.ProcessIdentity][]models.ProcessIdentity)
	roots := make([]models.ProcessIdentity, 0)
	for identity, record := range records {
		if record.ParentPID == 0 {
			roots = append(roots, identity)
			continue
		}
		parentIdentity, ok := pidToIdentity[record.ParentPID]
		if !ok {
			roots = append(roots, identity)
			continue
		}
		children[parentIdentity] = append(children[parentIdentity], identity)
	}
	sortIdentities := func(identities []models.ProcessIdentity) {
		sort.SliceStable(identities, func(left, right int) bool {
			return records[identities[left]].Name < records[identities[right]].Name
		})
	}
	sortIdentities(roots)
	for parent := range children {
		sortIdentities(children[parent])
	}
	return children, roots
}

func (m *Monitor) appendHistory(now time.Time, records map[models.ProcessIdentity]models.ProcessRecord, system models.SystemStats) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for identity, record := range records {
		history, ok := m.histories[identity]
		if !ok {
			history = models.NewProcessHistory(m.config.HistoryCapacity)
			m.histories[identity] = history
		}
		history.CPUPercent.Append(now, float32(record.CPU.Percent))
		history.ResidentBytes.Append(now, float32(record.Memory.ResidentBytes))
		history.VirtualBytes.Append(now, float32(record.Memory.VirtualBytes))
		history.SwapBytes.Append(now, float32(record.Memory.SwapBytes))
		history.ReadBytesPerSecond.Append(now, float32(record.Disk.ReadBytesPerSecond))
		history.WriteBytesPerSecond.Append(now, float32(record.Disk.WriteBytesPerSecond))
		history.ReceiveBytesPerSecond.Append(now, float32(record.Network.ReceivePerSecond))
		history.SendBytesPerSecond.Append(now, float32(record.Network.SendPerSecond))
	}
	m.systemHistory.CPUPercent.Append(now, float32(system.CPU.Percent))
	m.systemHistory.MemoryUsedBytes.Append(now, float32(system.Memory.UsedBytes))
	m.systemHistory.ReadBytesPerSecond.Append(now, float32(system.Disk.ReadBytesPerSecond))
	m.systemHistory.WriteBytesPerSecond.Append(now, float32(system.Disk.WriteBytesPerSecond))
	m.systemHistory.ReceiveBytesPerSecond.Append(now, float32(system.Network.ReceiveBytesPerSecond))
	m.systemHistory.SendBytesPerSecond.Append(now, float32(system.Network.SendBytesPerSecond))
}

func (m *Monitor) prunePrevious(records map[models.ProcessIdentity]models.ProcessRecord) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for identity := range m.previous {
		if _, ok := records[identity]; !ok {
			// Keep the previous entry for a short grace period so that a
			// briefly missing process does not lose its rate baseline.
			if time.Since(m.previous[identity].SampledAt) > 10*time.Second {
				delete(m.previous, identity)
				delete(m.previousNetwork, identity)
				delete(m.statusCache, identity)
				delete(m.histories, identity)
				delete(m.staticInfo, identity)
			}
		}
	}
}

// Snapshot returns the most recent immutable snapshot.
func (m *Monitor) Snapshot() *models.Snapshot {
	return m.snapshot.Load()
}

// History returns a copy of the history series for one process.
func (m *Monitor) History(identity models.ProcessIdentity) *models.ProcessHistory {
	m.mu.RLock()
	history, ok := m.histories[identity]
	m.mu.RUnlock()
	if !ok {
		return nil
	}
	return cloneProcessHistory(history)
}

// SystemHistory returns a copy of the system history series.
func (m *Monitor) SystemHistory() *models.SystemHistory {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneSystemHistory(m.systemHistory)
}

func cloneProcessHistory(history *models.ProcessHistory) *models.ProcessHistory {
	if history == nil {
		return nil
	}
	cloneSeries := func(series *models.HistorySeries) *models.HistorySeries {
		result := models.NewHistorySeries(series.Capacity)
		result.Samples = append(result.Samples, series.Samples...)
		return result
	}
	return &models.ProcessHistory{
		CPUPercent:            cloneSeries(history.CPUPercent),
		ResidentBytes:         cloneSeries(history.ResidentBytes),
		VirtualBytes:          cloneSeries(history.VirtualBytes),
		SwapBytes:             cloneSeries(history.SwapBytes),
		ReadBytesPerSecond:    cloneSeries(history.ReadBytesPerSecond),
		WriteBytesPerSecond:   cloneSeries(history.WriteBytesPerSecond),
		ReceiveBytesPerSecond: cloneSeries(history.ReceiveBytesPerSecond),
		SendBytesPerSecond:    cloneSeries(history.SendBytesPerSecond),
	}
}

func cloneSystemHistory(history *models.SystemHistory) *models.SystemHistory {
	cloneSeries := func(series *models.HistorySeries) *models.HistorySeries {
		result := models.NewHistorySeries(series.Capacity)
		result.Samples = append(result.Samples, series.Samples...)
		return result
	}
	return &models.SystemHistory{
		CPUPercent:            cloneSeries(history.CPUPercent),
		MemoryUsedBytes:       cloneSeries(history.MemoryUsedBytes),
		ReadBytesPerSecond:    cloneSeries(history.ReadBytesPerSecond),
		WriteBytesPerSecond:   cloneSeries(history.WriteBytesPerSecond),
		ReceiveBytesPerSecond: cloneSeries(history.ReceiveBytesPerSecond),
		SendBytesPerSecond:    cloneSeries(history.SendBytesPerSecond),
	}
}

func ticksToDuration(ticks uint64, clockTicks uint64) time.Duration {
	if clockTicks == 0 {
		clockTicks = 100
	}
	return time.Duration(float64(ticks) / float64(clockTicks) * float64(time.Second))
}

func (m *Monitor) String() string {
	snapshot := m.Snapshot()
	return fmt.Sprintf("monitor processes=%d sampled=%s", len(snapshot.Processes), snapshot.SampledAt.Format(time.RFC3339))
}
