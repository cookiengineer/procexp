package procfs

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/cookiengineer/procexp/models"
)

const kernelThreadFlagBit = 0x00200000

// ProcessStat is the parsed content of /proc/<pid>/stat. Field numbering is
// documented in proc(5); the comments below use one-based field numbers from
// that documentation.
type ProcessStat struct {
	Identity models.ProcessIdentity

	Name           string
	State          string
	IsKernelThread bool
	ParentPID      int32
	GroupPID       int32
	SessionID      int32
	TTYNumber      int32
	TTYGroup       int32
	Flags          uint32

	MinorFaults              uint64
	ChildMinorFaults         uint64
	MajorFaults              uint64
	ChildMajorFaults         uint64
	UserTicks                uint64
	SystemTicks              uint64
	ChildUserTicks           uint64
	ChildSystemTicks         uint64
	Priority                 int32
	Nice                     int8
	ThreadCount              int32
	StartTimeTicks           uint64
	VirtualBytes             uint64
	ResidentPages            uint64
	ResidentLimitBytes       uint64
	StartCode                uint64
	EndCode                  uint64
	StartStack               uint64
	KernelStackPointer       uint64
	KernelInstructionPointer uint64
	PendingSignals           uint64
	BlockedSignals           uint64
	IgnoredSignals           uint64
	CaughtSignals            uint64
	WaitChannel              uint64
	Processor                int32
	RealTimePriority         int32
	Policy                   uint32
	BlockIODelayTicks        uint64
	GuestTimeTicks           uint64
	ChildGuestTimeTicks      uint64
	ExitCode                 int32
}

func (r *Reader) ReadProcessStat(pid int32) (ProcessStat, error) {
	data, err := r.readProcessFile(pid, "stat", maxSmallFileSize)
	if err != nil {
		return ProcessStat{}, err
	}
	return parseProcessStat(pid, string(data))
}

func parseProcessStat(pid int32, line string) (ProcessStat, error) {
	line = strings.TrimSpace(line)
	open := strings.IndexByte(line, '(')
	close := strings.LastIndexByte(line, ')')
	if open < 0 || close < open {
		return ProcessStat{}, fmt.Errorf("stat for pid %d has no comm field", pid)
	}
	name := line[open+1 : close]
	remainder := strings.Fields(strings.TrimSpace(line[close+1:]))
	if len(remainder) < 22 {
		return ProcessStat{}, fmt.Errorf("stat for pid %d has only %d fields", pid, len(remainder))
	}

	parseUint := func(index int) uint64 {
		value, _ := strconv.ParseUint(remainder[index], 10, 64)
		return value
	}
	parseInt := func(index int) int64 {
		value, _ := strconv.ParseInt(remainder[index], 10, 64)
		return value
	}

	stat := ProcessStat{
		Identity: models.ProcessIdentity{
			PID:            pid,
			StartTimeTicks: parseUint(19),
		},
		Name:             name,
		State:            remainder[0],
		IsKernelThread:   parseUint(6)&kernelThreadFlagBit != 0,
		ParentPID:        int32(parseInt(1)),
		GroupPID:         int32(parseInt(2)),
		SessionID:        int32(parseInt(3)),
		TTYNumber:        int32(parseInt(4)),
		TTYGroup:         int32(parseInt(5)),
		Flags:            uint32(parseUint(6)),
		MinorFaults:      parseUint(7),
		ChildMinorFaults: parseUint(8),
		MajorFaults:      parseUint(9),
		ChildMajorFaults: parseUint(10),
		UserTicks:        parseUint(11),
		SystemTicks:      parseUint(12),
		ChildUserTicks:   parseUint(13),
		ChildSystemTicks: parseUint(14),
		Priority:         int32(parseInt(15)),
		Nice:             int8(parseInt(16)),
		ThreadCount:      int32(parseUint(17)),
		VirtualBytes:     parseUint(20),
		ResidentPages:    parseUint(21),
	}
	if len(remainder) > 22 {
		stat.ResidentLimitBytes = parseUint(22)
	}
	if len(remainder) > 36 {
		stat.Processor = int32(parseInt(36))
	}
	if len(remainder) > 37 {
		stat.RealTimePriority = int32(parseInt(37))
	}
	if len(remainder) > 38 {
		stat.Policy = uint32(parseUint(38))
	}
	if len(remainder) > 39 {
		stat.BlockIODelayTicks = parseUint(39)
	}
	return stat, nil
}

func (r *Reader) StartTime(startTimeTicks uint64) time.Time {
	if r.BootTime.IsZero() || r.ClockTicks == 0 {
		return time.Time{}
	}
	seconds := float64(startTimeTicks) / float64(r.ClockTicks)
	return r.BootTime.Add(time.Duration(seconds * float64(time.Second)))
}

func (r *Reader) ResidentBytes(residentPages uint64) uint64 {
	return residentPages * uint64(r.PageSize)
}
