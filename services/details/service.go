// Package details loads the lazy, tab-specific data for one process.
package details

import (
	"context"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/cookiengineer/procexp/adapters/elf"
	"github.com/cookiengineer/procexp/adapters/procfs"
	"github.com/cookiengineer/procexp/analyzers/environment"
	"github.com/cookiengineer/procexp/analyzers/libraries"
	"github.com/cookiengineer/procexp/models"
	"github.com/cookiengineer/procexp/services/filehistory"
	"github.com/cookiengineer/procexp/services/network"
)

type Service struct {
	reader  *procfs.Reader
	elf     *elf.Reader
	files   *filehistory.Tracker
	network *network.Service

	threadMutex    sync.Mutex
	threadPrevious map[models.ProcessIdentity]threadSnapshot
}

type threadSnapshot struct {
	At    time.Time
	Ticks map[int32]uint64
}

func NewService(reader *procfs.Reader, elfReader *elf.Reader, files *filehistory.Tracker, networkService *network.Service) *Service {
	return &Service{
		reader:         reader,
		elf:            elfReader,
		files:          files,
		network:        networkService,
		threadPrevious: make(map[models.ProcessIdentity]threadSnapshot),
	}
}

// Load gathers all detail tabs. Individual tab errors are retained in the
// result instead of failing the whole window.
func (s *Service) Load(ctx context.Context, record models.ProcessRecord, parent *models.ProcessRecord) models.ProcessDetails {
	result := models.ProcessDetails{Identity: record.Identity}
	result.Summary = models.ProcessSummary{Record: record, Parent: parent}

	status, statusErr := s.reader.ReadProcessStatus(record.Identity.PID)
	if statusErr == nil {
		result.Security = s.reader.ReadSecurityDetails(record.Identity.PID, status)
		result.Summary.CgroupPath = result.Security.CgroupPath
		result.Summary.Container = result.Security.Container
	} else {
		result.SecurityError = statusErr
	}

	if ctx.Err() != nil {
		return result
	}
	result.Threads, result.ThreadsError = s.reader.ReadThreads(record.Identity.PID)
	s.annotateThreadCPU(record.Identity, result.Threads, time.Now())

	if ctx.Err() != nil {
		return result
	}
	files, filesErr := s.reader.ReadFileDescriptors(record.Identity.PID)
	if filesErr != nil {
		s.files.ObserveUnavailable(record.Identity, filesErr.Error())
		result.Files = s.files.History(record.Identity)
		result.FilesError = filesErr
	} else {
		result.Files = s.files.Observe(record.Identity, files, time.Now())
	}

	if ctx.Err() != nil {
		return result
	}
	regions, mapsErr := s.reader.ReadMaps(record.Identity.PID)
	if mapsErr != nil {
		result.LibrariesError = mapsErr
		result.Libraries = models.LibraryGraph{Reason: mapsErr.Error()}
	} else {
		result.Libraries = libraries.Build(regions, s.elf)
	}

	if ctx.Err() != nil {
		return result
	}
	environmentEntries, environmentErr := s.reader.ReadEnvironment(record.Identity.PID)
	if environmentErr != nil {
		result.EnvironmentError = environmentErr
		result.Environment = models.EnvironmentDetails{Reason: environmentErr.Error()}
	} else {
		var parentEntries []procfs.EnvironmentEntry
		if parent != nil {
			parentEntries, _ = s.reader.ReadEnvironment(parent.Identity.PID)
		}
		result.Environment = models.EnvironmentDetails{
			Variables:       environment.Analyze(environmentEntries, parentEntries),
			ParentAvailable: len(parentEntries) > 0,
			Available:       true,
		}
	}

	if ctx.Err() != nil {
		return result
	}
	if err := s.network.Refresh(); err != nil {
		result.SocketsError = err
	} else {
		result.Sockets, result.SocketsError = s.network.SocketsForProcess(record.Identity)
	}

	if ctx.Err() != nil {
		return result
	}
	result.Memory = s.loadMemory(record, regions)
	return result
}

func (s *Service) annotateThreadCPU(identity models.ProcessIdentity, threads []models.ThreadInfo, now time.Time) {
	s.threadMutex.Lock()
	defer s.threadMutex.Unlock()
	ticks := make(map[int32]uint64, len(threads))
	current := threadSnapshot{At: now, Ticks: ticks}
	previous, ok := s.threadPrevious[identity]
	elapsed := now.Sub(previous.At).Seconds()
	for index := range threads {
		total := threads[index].CPU.UserTicks + threads[index].CPU.SystemTicks
		ticks[threads[index].TID] = total
		if !ok || elapsed <= 0 {
			continue
		}
		if previousTicks, found := previous.Ticks[threads[index].TID]; found && total >= previousTicks {
			threads[index].CPU.Percent = float64(total-previousTicks) / float64(s.reader.ClockTicks) / elapsed * 100
		}
	}
	s.threadPrevious[identity] = current
}

func (s *Service) loadMemory(record models.ProcessRecord, regions []procfs.MapRegion) models.MemoryDetails {
	details := models.MemoryDetails{
		Composition: record.Memory,
		Available:   true,
	}
	mappings, err := s.reader.ReadSmaps(record.Identity.PID)
	if err != nil {
		details.Reason = err.Error()
		if len(regions) == 0 {
			details.Available = false
			return details
		}
		// Fall back to mapping sizes when PSS is unavailable.
		for _, region := range regions {
			size := region.EndAddress - region.StartAddress
			details.Mappings = append(details.Mappings, models.MemoryMapping{
				StartAddress: region.StartAddress,
				EndAddress:   region.EndAddress,
				Permissions:  region.Permissions,
				Offset:       region.Offset,
				Device:       region.Device,
				Inode:        region.Inode,
				Path:         region.Path,
				SizeBytes:    size,
				Deleted:      region.Deleted,
			})
		}
	} else {
		details.Mappings = mappings
	}
	details.Histogram = buildHistogram(details.Mappings)
	return details
}

func buildHistogram(mappings []models.MemoryMapping) []models.MemoryHistogramBucket {
	labels := []string{"4 KiB", "16 KiB", "64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB", "256 MiB", "1 GiB", "4 GiB", "larger"}
	lowerBounds := []uint64{4 << 10, 16 << 10, 64 << 10, 256 << 10, 1 << 20, 4 << 20, 16 << 20, 64 << 20, 256 << 20, 1 << 30, 4 << 30, math.MaxUint64}
	buckets := make([]models.MemoryHistogramBucket, len(labels))
	for index := range buckets {
		buckets[index] = models.MemoryHistogramBucket{Label: labels[index], LowerBound: lowerBounds[index]}
	}
	for _, mapping := range mappings {
		value := mapping.PSSBytes
		if value == 0 {
			value = mapping.SizeBytes
		}
		if value == 0 {
			continue
		}
		index := 0
		for index+1 < len(lowerBounds) && value >= lowerBounds[index+1] {
			index++
		}
		buckets[index].Count++
		buckets[index].TotalBytes += value
	}
	return buckets
}

// DescribeError produces a short user-facing error string.
func DescribeError(err error) string {
	if err == nil {
		return ""
	}
	message := err.Error()
	if strings.Contains(message, "permission denied") {
		return "permission denied by procfs"
	}
	return message
}
