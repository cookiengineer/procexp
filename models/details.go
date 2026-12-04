package models

import "time"

// ThreadInfo describes a Linux task below /proc/<pid>/task.
type ThreadInfo struct {
	TID                        int32
	Name                       string
	State                      string
	CPU                        CPUUsage
	Nice                       int8
	Priority                   int32
	Policy                     uint32
	Processor                  int32
	WaitChannel                string
	VoluntaryContextSwitches   uint64
	InvoluntaryContextSwitches uint64
}

// OpenFileKind classifies a file descriptor target.
type OpenFileKind string

const (
	OpenFileRegular   OpenFileKind = "file"
	OpenFileDirectory OpenFileKind = "directory"
	OpenFileSocket    OpenFileKind = "socket"
	OpenFilePipe      OpenFileKind = "pipe"
	OpenFileAnonymous OpenFileKind = "anon"
	OpenFileDevice    OpenFileKind = "device"
	OpenFileOther     OpenFileKind = "other"
)

// OpenFile is one observed file descriptor. Closed entries are retained in the
// history list so the user can see files that were open previously.
type OpenFile struct {
	FileDescriptor int
	Kind           OpenFileKind
	Target         string
	LinkTarget     string
	AccessMode     string
	Flags          uint64
	Position       uint64
	MountID        uint64
	Inode          uint64
	Device         string
	Size           int64
	Mode           string
	Owner          string
	Deleted        bool
	FirstSeen      time.Time
	LastSeen       time.Time
	ClosedAt       time.Time
	Closed         bool
}

// FileHistory is the current fd table plus previously closed entries.
type FileHistory struct {
	Current   []OpenFile
	Previous  []OpenFile
	Available bool
	Reason    string
}

// MemoryMapping is one line-group from /proc/<pid>/smaps.
type MemoryMapping struct {
	StartAddress      uint64
	EndAddress        uint64
	Permissions       string
	Offset            uint64
	Device            string
	Inode             uint64
	Path              string
	SizeBytes         uint64
	ResidentBytes     uint64
	PSSBytes          uint64
	SharedCleanBytes  uint64
	SharedDirtyBytes  uint64
	PrivateCleanBytes uint64
	PrivateDirtyBytes uint64
	ReferencedBytes   uint64
	AnonymousBytes    uint64
	SwapBytes         uint64
	Deleted           bool
}

// MemoryHistogramBucket groups mappings by size. LowerBound is inclusive.
type MemoryHistogramBucket struct {
	Label      string
	LowerBound uint64
	Count      int
	TotalBytes uint64
}

// MemoryDetails is the detailed memory view for one process.
type MemoryDetails struct {
	Composition MemoryUsage
	Mappings    []MemoryMapping
	Histogram   []MemoryHistogramBucket
	Available   bool
	Reason      string
}

// ModuleInfo describes one file-backed mapping group.
type ModuleInfo struct {
	Path         string
	Name         string
	SizeBytes    uint64
	MappingCount int
	Inode        uint64
	Device       string
	BuildID      string
	SONAME       string
	ELFType      string
	ELFMachine   string
	Interpreter  string
	Deleted      bool
	Loaded       bool
	ParseError   string
}

// DependencyKind distinguishes what we know about a library edge.
type DependencyKind string

const (
	DependencyDeclared DependencyKind = "declared"
	DependencyLoaded   DependencyKind = "loaded"
	DependencyRuntime  DependencyKind = "runtime"
)

// DependencyEdge is one library relationship.
type DependencyEdge struct {
	From     string
	To       string
	Kind     DependencyKind
	Resolved bool
	Reason   string
}

// LibraryGraph is the dependency view for a process.
type LibraryGraph struct {
	Modules   []ModuleInfo
	Edges     []DependencyEdge
	Reverse   map[string][]string
	Available bool
	Reason    string
}

// EnvironmentSeverity communicates how strongly a variable is worth noticing.
type EnvironmentSeverity string

const (
	EnvironmentInfo    EnvironmentSeverity = "info"
	EnvironmentWarning EnvironmentSeverity = "warning"
	EnvironmentHigh    EnvironmentSeverity = "high"
)

// EnvironmentFinding is one suspicious environment variable.
type EnvironmentFinding struct {
	Name     string
	Severity EnvironmentSeverity
	Reason   string
}

// EnvironmentVariable is one entry from /proc/<pid>/environ.
type EnvironmentVariable struct {
	Name            string
	Value           string
	Masked          bool
	Added           bool
	Changed         bool
	PresentInParent bool
	Findings        []EnvironmentFinding
}

// EnvironmentDetails is the environment tab model.
type EnvironmentDetails struct {
	Variables       []EnvironmentVariable
	ParentAvailable bool
	Available       bool
	Reason          string
}

// SocketInfo describes one process socket.
type SocketInfo struct {
	FileDescriptor        int
	Protocol              string
	State                 string
	LocalAddress          string
	RemoteAddress         string
	Inode                 uint64
	UserID                uint32
	ReceiveQueue          uint64
	SendQueue             uint64
	ReceiveBytes          uint64
	SendBytes             uint64
	ReceiveBytesPerSecond float64
	SendBytesPerSecond    float64
	Retransmits           uint64
	RoundTripMicroseconds uint64
	ReceiveRateAvailable  bool
	SendRateAvailable     bool
}

// SecurityDetails contains the Linux equivalents of Procexp's Security tab.
type SecurityDetails struct {
	RealUserID          uint32
	EffectiveUserID     uint32
	SavedUserID         uint32
	FilesystemUserID    uint32
	RealGroupID         uint32
	EffectiveGroupID    uint32
	SavedGroupID        uint32
	FilesystemGroupID   uint32
	Groups              []uint32
	SupplementaryGroups string

	CapabilityInheritable uint64
	CapabilityPermitted   uint64
	CapabilityEffective   uint64
	CapabilityBounding    uint64
	CapabilityAmbient     uint64
	CapabilityNames       []string

	SeccompMode     string
	SeccompFilters  int
	NoNewPrivileges bool
	TracerPID       int32
	CoreDumping     bool

	LSMLabel       string
	LoginUID       uint32
	OOMScore       int
	OOMScoreAdjust int

	Namespaces  map[string]string
	Container   bool
	CPUsAllowed string
	MemsAllowed string

	CgroupPath  string
	SystemdUnit string
	Limits      string

	Available bool
	Reason    string
}

// ProcessSummary is the identity and static information shown at the top of
// the details window.
type ProcessSummary struct {
	Record     ProcessRecord
	Parent     *ProcessRecord
	CgroupPath string
	Container  bool
}

// ProcessDetails collects all lazy-loaded detail tabs.
type ProcessDetails struct {
	Identity    ProcessIdentity
	Summary     ProcessSummary
	Threads     []ThreadInfo
	Files       FileHistory
	Libraries   LibraryGraph
	Environment EnvironmentDetails
	Sockets     []SocketInfo
	Security    SecurityDetails
	Memory      MemoryDetails

	ThreadsError     error
	FilesError       error
	LibrariesError   error
	EnvironmentError error
	SocketsError     error
	SecurityError    error
	MemoryError      error
}
