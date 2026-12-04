package procfs

import (
	"strconv"
	"strings"

	"github.com/cookiengineer/procexp/models"
)

// ProcessStatus is the subset of /proc/<pid>/status that the application uses.
// Values is kept as well so details views can show fields that do not need a
// dedicated typed representation.
type ProcessStatus struct {
	Values map[string]string

	Name        string
	State       string
	ThreadCount int
	FDSize      int

	UserID            uint32
	EffectiveUserID   uint32
	SavedUserID       uint32
	FilesystemUserID  uint32
	GroupID           uint32
	EffectiveGroupID  uint32
	SavedGroupID      uint32
	FilesystemGroupID uint32
	Groups            []uint32

	CapabilityInheritable uint64
	CapabilityPermitted   uint64
	CapabilityEffective   uint64
	CapabilityBounding    uint64
	CapabilityAmbient     uint64

	NoNewPrivileges bool
	SeccompMode     string
	SeccompFilters  int
	TracerPID       int32
	CoreDumping     bool

	VoluntaryContextSwitches   uint64
	InvoluntaryContextSwitches uint64
	CPUsAllowed                string
	MemsAllowed                string

	Memory models.MemoryUsage
}

func (r *Reader) ReadProcessStatus(pid int32) (ProcessStatus, error) {
	data, err := r.readProcessFile(pid, "status", maxSmallFileSize)
	if err != nil {
		return ProcessStatus{}, err
	}
	return parseProcessStatus(string(data), r.PageSize)
}

func parseProcessStatus(text string, pageSize int) (ProcessStatus, error) {
	status := ProcessStatus{Values: make(map[string]string)}
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		status.Values[key] = value

		switch key {
		case "Name":
			status.Name = value
		case "State":
			status.State = value
		case "Threads":
			status.ThreadCount = int(models.ParseUint(value))
		case "FDSize":
			status.FDSize = int(models.ParseUint(value))
		case "Uid":
			fields := strings.Fields(value)
			if len(fields) >= 4 {
				status.UserID = uint32(models.ParseUint(fields[0]))
				status.EffectiveUserID = uint32(models.ParseUint(fields[1]))
				status.SavedUserID = uint32(models.ParseUint(fields[2]))
				status.FilesystemUserID = uint32(models.ParseUint(fields[3]))
			}
		case "Gid":
			fields := strings.Fields(value)
			if len(fields) >= 4 {
				status.GroupID = uint32(models.ParseUint(fields[0]))
				status.EffectiveGroupID = uint32(models.ParseUint(fields[1]))
				status.SavedGroupID = uint32(models.ParseUint(fields[2]))
				status.FilesystemGroupID = uint32(models.ParseUint(fields[3]))
			}
		case "Groups":
			for _, field := range strings.Fields(value) {
				status.Groups = append(status.Groups, uint32(models.ParseUint(field)))
			}
		case "CapInh":
			status.CapabilityInheritable = parseHexUint(value)
		case "CapPrm":
			status.CapabilityPermitted = parseHexUint(value)
		case "CapEff":
			status.CapabilityEffective = parseHexUint(value)
		case "CapBnd":
			status.CapabilityBounding = parseHexUint(value)
		case "CapAmb":
			status.CapabilityAmbient = parseHexUint(value)
		case "NoNewPrivs":
			status.NoNewPrivileges = models.ParseUint(value) != 0
		case "Seccomp":
			status.SeccompMode = value
		case "Seccomp_filters":
			status.SeccompFilters = int(models.ParseUint(value))
		case "TracerPid":
			status.TracerPID = int32(models.ParseUint(value))
		case "CoreDumping":
			status.CoreDumping = models.ParseUint(value) != 0
		case "voluntary_ctxt_switches":
			status.VoluntaryContextSwitches = models.ParseUint(value)
		case "nonvoluntary_ctxt_switches":
			status.InvoluntaryContextSwitches = models.ParseUint(value)
		case "Cpus_allowed_list":
			status.CPUsAllowed = value
		case "Mems_allowed_list":
			status.MemsAllowed = value
		case "VmSize":
			status.Memory.VirtualBytes = parseKilobytes(value, pageSize)
		case "VmRSS":
			status.Memory.ResidentBytes = parseKilobytes(value, pageSize)
		case "RssAnon":
			status.Memory.AnonymousBytes = parseKilobytes(value, pageSize)
		case "RssFile":
			status.Memory.FileBackedBytes = parseKilobytes(value, pageSize)
		case "RssShmem":
			status.Memory.ShmemBytes = parseKilobytes(value, pageSize)
		case "VmData":
			status.Memory.DataBytes = parseKilobytes(value, pageSize)
		case "VmStk":
			status.Memory.StackBytes = parseKilobytes(value, pageSize)
		case "VmExe":
			status.Memory.TextBytes = parseKilobytes(value, pageSize)
		case "VmLib":
			status.Memory.LibraryBytes = parseKilobytes(value, pageSize)
		case "VmPTE":
			status.Memory.PageTableBytes = parseKilobytes(value, pageSize)
		case "VmSwap":
			status.Memory.SwapBytes = parseKilobytes(value, pageSize)
		case "VmPeak":
			status.Memory.PeakVirtualBytes = parseKilobytes(value, pageSize)
		case "VmHWM":
			status.Memory.PeakResidentBytes = parseKilobytes(value, pageSize)
		}
	}
	status.Memory.Available = true
	return status, nil
}

func parseKilobytes(value string, pageSize int) uint64 {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return 0
	}
	number := models.ParseUint(fields[0])
	if len(fields) > 1 && strings.EqualFold(fields[1], "kB") {
		return number * 1024
	}
	return number
}

func parseHexUint(value string) uint64 {
	parsed, _ := strconv.ParseUint(strings.TrimSpace(value), 16, 64)
	return parsed
}
