package models

import "time"

// ProcessIdentity is the stable key for a process. PIDs are reused by Linux,
// so every lookup, history series, details window, and signal action must use
// the pair of PID and start time instead of the PID alone.
type ProcessIdentity struct {
	PID            int32
	StartTimeTicks uint64
}

// ProcessFlags drive row colouring, badges, and filtering.
type ProcessFlags uint32

const (
	FlagOwnUser ProcessFlags = 1 << iota
	FlagKernelThread
	FlagZombie
	FlagStopped
	FlagContainer
	FlagService
	FlagSetUID
	FlagHasCapabilities
	FlagNew
	FlagExited
	FlagRestricted
)

func (f ProcessFlags) Has(flag ProcessFlags) bool {
	return f&flag != 0
}

// CPUUsage contains cumulative counters and the most recent derived rate.
type CPUUsage struct {
	UserTicks        uint64
	SystemTicks      uint64
	ChildUserTicks   uint64
	ChildSystemTicks uint64

	// Percent follows top/htop semantics: 100 means one fully busy core.
	Percent float64
	// Total is the cumulative user+system CPU time.
	Total time.Duration
}

// MemoryUsage contains the values available from statm and status. Detailed
// PSS and per-mapping values live in MemoryDetails.
type MemoryUsage struct {
	VirtualBytes   uint64
	ResidentBytes  uint64
	SharedBytes    uint64
	TextBytes      uint64
	DataBytes      uint64
	LibraryBytes   uint64
	StackBytes     uint64
	PageTableBytes uint64
	SwapBytes      uint64

	PeakVirtualBytes  uint64
	PeakResidentBytes uint64
	AnonymousBytes    uint64
	FileBackedBytes   uint64
	ShmemBytes        uint64

	MinorPageFaults uint64
	MajorPageFaults uint64

	Available bool
	Reason    string
}

// DiskUsage contains both the block-layer counters from /proc/pid/io and the
// logical syscall counters. The block-layer values are the ones that match a
// physical disk usage view. Logical bytes include page cache traffic.
type DiskUsage struct {
	ReadBytes           uint64
	WriteBytes          uint64
	CancelledWriteBytes uint64
	LogicalReadBytes    uint64
	LogicalWriteBytes   uint64
	ReadSyscalls        uint64
	WriteSyscalls       uint64

	ReadBytesPerSecond  float64
	WriteBytesPerSecond float64

	Available bool
	Reason    string
}

// NetworkUsage is an aggregate over the sockets attributed to a process. It is
// best-effort: Linux does not expose a per-process network counter.
type NetworkUsage struct {
	ReceivedBytes    uint64
	SentBytes        uint64
	ReceivePerSecond float64
	SendPerSecond    float64

	Available bool
	Reason    string
}

// ProcessRecord is one process at one sampling instant. It is treated as an
// immutable value by the UI.
type ProcessRecord struct {
	Identity ProcessIdentity

	ParentPID        int32
	Name             string
	CommandLine      string
	ExecutablePath   string
	WorkingDirectory string
	RootDirectory    string
	TTY              string

	State     string
	UserID    uint32
	GroupID   uint32
	UserName  string
	GroupName string

	CPU     CPUUsage
	Memory  MemoryUsage
	Disk    DiskUsage
	Network NetworkUsage

	ThreadCount                  int
	FileDescriptorCount          int
	FileDescriptorCountAvailable bool

	StartedAt time.Time
	Nice      int8
	Priority  int32
	Policy    uint32
	Processor int32
	TTYNumber int32
	LoginUID  uint32

	Flags  ProcessFlags
	Access AccessLevel
}

// Snapshot is the complete process list and system state at one instant.
type Snapshot struct {
	SampledAt time.Time
	Processes map[ProcessIdentity]ProcessRecord
	Children  map[ProcessIdentity][]ProcessIdentity
	Roots     []ProcessIdentity
	System    SystemStats
	Warnings  []string
}

// ProcessByPID finds the most recent record for a PID. It is only intended for
// UI lookups; persistent identity must use ProcessIdentity.
func (s Snapshot) ProcessByPID(pid int32) (ProcessRecord, bool) {
	for identity, record := range s.Processes {
		if identity.PID == pid {
			return record, true
		}
	}
	return ProcessRecord{}, false
}
