package monitor

import (
	"os"
	"path/filepath"
	"time"

	"github.com/cookiengineer/procexp/adapters/procfs"
	"github.com/cookiengineer/procexp/models"
)

func (m *Monitor) readSystem(now time.Time, records map[models.ProcessIdentity]models.ProcessRecord) models.SystemStats {
	stats := models.SystemStats{SampledAt: now}
	stats.ProcessCount = len(records)
	for _, record := range records {
		stats.ThreadCount += record.ThreadCount
		if record.FileDescriptorCountAvailable {
			stats.FileDescriptorCount += record.FileDescriptorCount
		}
	}
	if !m.reader.BootTime.IsZero() {
		stats.Uptime = now.Sub(m.reader.BootTime)
	}

	cpuRaw, cpuErr := m.reader.ReadSystemCPU()
	memoryRaw, memoryErr := m.reader.ReadSystemMemory()
	diskRaw, diskErr := m.reader.ReadDiskCounters()
	networkRaw, networkErr := m.reader.ReadNetworkCounters()
	stats.CPUPressure, stats.MemoryPressure, stats.IOPressure = m.reader.ReadPressure()
	load1, load5, load15, running, blocked := m.reader.ReadLoadAverage()
	stats.CPU.Load1 = load1
	stats.CPU.Load5 = load5
	stats.CPU.Load15 = load15
	stats.CPU.Running = running
	stats.CPU.Blocked = blocked

	if memoryErr == nil {
		stats.Memory = memoryRaw.MemoryStats()
	}
	if cpuErr == nil {
		stats.CPU.Cores = make([]models.CPUCoreStats, len(cpuRaw.Cores))
		previous := m.previousSystem
		elapsed := now.Sub(previous.SampledAt).Seconds()
		if elapsed > 0 && !previous.SampledAt.IsZero() {
			totalDelta := deltaCPUTimes(cpuRaw.Total, previous.CPU)
			stats.CPU.Percent = cpuBusyPercent(totalDelta)
			stats.CPU.User = cpuFieldPercent(totalDelta, totalDelta.User+totalDelta.Nice)
			stats.CPU.System = cpuFieldPercent(totalDelta, totalDelta.System+totalDelta.IRQ+totalDelta.SoftIRQ)
			stats.CPU.Idle = cpuFieldPercent(totalDelta, totalDelta.Idle)
			stats.CPU.IOwait = cpuFieldPercent(totalDelta, totalDelta.IOwait)
			stats.CPU.Steal = cpuFieldPercent(totalDelta, totalDelta.Steal)
			stats.CPU.ContextSwitchesPerSecond = float64(cpuRaw.ContextSwitches-previous.ContextSwitches) / elapsed
			stats.CPU.ProcessesCreatedPerSecond = float64(cpuRaw.ProcessesCreated-previous.ProcessesCreated) / elapsed
			for index := range cpuRaw.Cores {
				core := models.CPUCoreStats{Index: index}
				if index < len(previous.Cores) {
					coreDelta := deltaCPUTimes(cpuRaw.Cores[index], previous.Cores[index])
					core.Percent = cpuBusyPercent(coreDelta)
					core.User = cpuFieldPercent(coreDelta, coreDelta.User+coreDelta.Nice)
					core.System = cpuFieldPercent(coreDelta, coreDelta.System+coreDelta.IRQ+coreDelta.SoftIRQ)
					core.Idle = cpuFieldPercent(coreDelta, coreDelta.Idle)
					core.IOwait = cpuFieldPercent(coreDelta, coreDelta.IOwait)
				}
				stats.CPU.Cores[index] = core
			}
		} else {
			for index := range cpuRaw.Cores {
				stats.CPU.Cores[index] = models.CPUCoreStats{Index: index}
			}
		}
	}

	if diskErr == nil {
		previous := m.previousSystem
		elapsed := now.Sub(previous.SampledAt).Seconds()
		stats.Disk.Devices = make([]models.DiskDeviceStats, 0, len(diskRaw))
		for _, current := range diskRaw {
			device := models.DiskDeviceStats{Name: current.Name}
			if elapsed > 0 {
				if previousDevice, ok := previous.Disks[current.Name]; ok {
					device.ReadBytesPerSecond = float64(current.ReadSectors-previousDevice.ReadSectors) * 512 / elapsed
					device.WriteBytesPerSecond = float64(current.WriteSectors-previousDevice.WriteSectors) * 512 / elapsed
					device.ReadOperationsPerSecond = float64(current.ReadsCompleted-previousDevice.ReadsCompleted) / elapsed
					device.WriteOperationsPerSecond = float64(current.WritesCompleted-previousDevice.WritesCompleted) / elapsed
				}
			}
			if isWholeBlockDevice(current.Name) {
				stats.Disk.ReadBytesPerSecond += device.ReadBytesPerSecond
				stats.Disk.WriteBytesPerSecond += device.WriteBytesPerSecond
			}
			stats.Disk.Devices = append(stats.Disk.Devices, device)
		}
	}

	if networkErr == nil {
		previous := m.previousSystem
		elapsed := now.Sub(previous.SampledAt).Seconds()
		stats.Network.Interfaces = make([]models.NetworkInterfaceStats, 0, len(networkRaw))
		for _, current := range networkRaw {
			networkInterface := models.NetworkInterfaceStats{
				Name:         current.Name,
				ReceiveBytes: current.ReceiveBytes,
				SendBytes:    current.SendBytes,
			}
			if elapsed > 0 {
				if previousInterface, ok := previous.Network[current.Name]; ok {
					networkInterface.ReceiveBytesPerSecond = float64(current.ReceiveBytes-previousInterface.ReceiveBytes) / elapsed
					networkInterface.SendBytesPerSecond = float64(current.SendBytes-previousInterface.SendBytes) / elapsed
				}
			}
			stats.Network.ReceiveBytesPerSecond += networkInterface.ReceiveBytesPerSecond
			stats.Network.SendBytesPerSecond += networkInterface.SendBytesPerSecond
			stats.Network.Interfaces = append(stats.Network.Interfaces, networkInterface)
		}
	}

	if cpuErr == nil {
		disks := make(map[string]procfs.DiskCounters, len(diskRaw))
		for _, device := range diskRaw {
			disks[device.Name] = device
		}
		networks := make(map[string]procfs.NetworkInterfaceCounters, len(networkRaw))
		for _, networkInterface := range networkRaw {
			networks[networkInterface.Name] = networkInterface
		}
		m.previousSystem = systemPrevious{
			SampledAt:        now,
			CPU:              cpuRaw.Total,
			Cores:            cpuRaw.Cores,
			ContextSwitches:  cpuRaw.ContextSwitches,
			ProcessesCreated: cpuRaw.ProcessesCreated,
			Disks:            disks,
			Network:          networks,
		}
	}
	return stats
}

func deltaCPUTimes(current, previous procfs.CPUTimes) procfs.CPUTimes {
	return procfs.CPUTimes{
		User:      subtractCounter(current.User, previous.User),
		Nice:      subtractCounter(current.Nice, previous.Nice),
		System:    subtractCounter(current.System, previous.System),
		Idle:      subtractCounter(current.Idle, previous.Idle),
		IOwait:    subtractCounter(current.IOwait, previous.IOwait),
		IRQ:       subtractCounter(current.IRQ, previous.IRQ),
		SoftIRQ:   subtractCounter(current.SoftIRQ, previous.SoftIRQ),
		Steal:     subtractCounter(current.Steal, previous.Steal),
		Guest:     subtractCounter(current.Guest, previous.Guest),
		GuestNice: subtractCounter(current.GuestNice, previous.GuestNice),
	}
}

func subtractCounter(current, previous uint64) uint64 {
	if current < previous {
		return 0
	}
	return current - previous
}

func cpuBusyPercent(times procfs.CPUTimes) float64 {
	total := times.Total()
	if total == 0 {
		return 0
	}
	return float64(total-times.Idle) / float64(total) * 100
}

func cpuFieldPercent(times procfs.CPUTimes, value uint64) float64 {
	total := times.Total()
	if total == 0 {
		return 0
	}
	return float64(value) / float64(total) * 100
}

func isWholeBlockDevice(name string) bool {
	if name == "" {
		return false
	}
	info, err := os.Stat(filepath.Join("/sys/block", name))
	return err == nil && info.IsDir()
}
