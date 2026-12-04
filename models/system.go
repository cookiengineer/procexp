package models

import "time"

// CPUCoreStats is the delta-derived usage of one logical CPU.
type CPUCoreStats struct {
	Index   int
	Percent float64
	User    float64
	System  float64
	Idle    float64
	IOwait  float64
}

// SystemCPUStats is a system-wide CPU snapshot.
type SystemCPUStats struct {
	Percent                   float64
	Cores                     []CPUCoreStats
	User                      float64
	System                    float64
	Idle                      float64
	IOwait                    float64
	Steal                     float64
	Load1                     float64
	Load5                     float64
	Load15                    float64
	Running                   int
	Blocked                   int
	ContextSwitchesPerSecond  float64
	ProcessesCreatedPerSecond float64
}

// SystemMemoryStats is derived from /proc/meminfo.
type SystemMemoryStats struct {
	TotalBytes       uint64
	FreeBytes        uint64
	AvailableBytes   uint64
	UsedBytes        uint64
	BuffersBytes     uint64
	CachedBytes      uint64
	SlabBytes        uint64
	PageTableBytes   uint64
	DirtyBytes       uint64
	WritebackBytes   uint64
	SwapTotalBytes   uint64
	SwapFreeBytes    uint64
	SwapUsedBytes    uint64
	CommittedBytes   uint64
	CommitLimitBytes uint64
}

// DiskDeviceStats is the rate for one block device.
type DiskDeviceStats struct {
	Name                     string
	ReadBytesPerSecond       float64
	WriteBytesPerSecond      float64
	ReadOperationsPerSecond  float64
	WriteOperationsPerSecond float64
}

// SystemDiskStats aggregates /proc/diskstats.
type SystemDiskStats struct {
	ReadBytesPerSecond  float64
	WriteBytesPerSecond float64
	Devices             []DiskDeviceStats
}

// NetworkInterfaceStats is one interface from /proc/net/dev.
type NetworkInterfaceStats struct {
	Name                  string
	ReceiveBytesPerSecond float64
	SendBytesPerSecond    float64
	ReceiveBytes          uint64
	SendBytes             uint64
}

// SystemNetworkStats aggregates /proc/net/dev.
type SystemNetworkStats struct {
	ReceiveBytesPerSecond float64
	SendBytesPerSecond    float64
	Interfaces            []NetworkInterfaceStats
}

// PressureStats represents one /proc/pressure file.
type PressureStats struct {
	SomeAverage10  float64
	SomeAverage60  float64
	SomeAverage300 float64
	FullAverage10  float64
	FullAverage60  float64
	FullAverage300 float64
	Available      bool
}

// SystemStats is everything shown in the system summary and system info view.
type SystemStats struct {
	SampledAt           time.Time
	CPU                 SystemCPUStats
	Memory              SystemMemoryStats
	Disk                SystemDiskStats
	Network             SystemNetworkStats
	CPUPressure         PressureStats
	MemoryPressure      PressureStats
	IOPressure          PressureStats
	ProcessCount        int
	ThreadCount         int
	FileDescriptorCount int
	Uptime              time.Duration
}
