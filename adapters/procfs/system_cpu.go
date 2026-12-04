package procfs

import (
	"os"
	"strconv"
	"strings"

	"github.com/cookiengineer/procexp/models"
)

// CPUTimes are the cumulative tick counters from one cpu line in /proc/stat.
type CPUTimes struct {
	User      uint64
	Nice      uint64
	System    uint64
	Idle      uint64
	IOwait    uint64
	IRQ       uint64
	SoftIRQ   uint64
	Steal     uint64
	Guest     uint64
	GuestNice uint64
}

func (c CPUTimes) Total() uint64 {
	return c.User + c.Nice + c.System + c.Idle + c.IOwait + c.IRQ + c.SoftIRQ + c.Steal
}

func (c CPUTimes) Busy() uint64 {
	total := c.Total()
	if c.Idle >= total {
		return 0
	}
	return total - c.Idle
}

type SystemCPURaw struct {
	Total            CPUTimes
	Cores            []CPUTimes
	ContextSwitches  uint64
	ProcessesCreated uint64
	Running          int
	Blocked          int
	BootTime         uint64
}

func (r *Reader) ReadSystemCPU() (SystemCPURaw, error) {
	data, err := os.ReadFile(r.path("stat"))
	if err != nil {
		return SystemCPURaw{}, ClassifyError("read", r.path("stat"), err)
	}
	return parseSystemCPU(string(data))
}

func parseSystemCPU(text string) (SystemCPURaw, error) {
	var result SystemCPURaw
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch {
		case fields[0] == "cpu":
			result.Total = parseCPUTimes(fields[1:])
		case strings.HasPrefix(fields[0], "cpu") && len(fields[0]) > 3:
			result.Cores = append(result.Cores, parseCPUTimes(fields[1:]))
		case fields[0] == "ctxt" && len(fields) > 1:
			result.ContextSwitches = models.ParseUint(fields[1])
		case fields[0] == "processes" && len(fields) > 1:
			result.ProcessesCreated = models.ParseUint(fields[1])
		case fields[0] == "procs_running" && len(fields) > 1:
			result.Running = int(models.ParseUint(fields[1]))
		case fields[0] == "procs_blocked" && len(fields) > 1:
			result.Blocked = int(models.ParseUint(fields[1]))
		case fields[0] == "btime" && len(fields) > 1:
			result.BootTime = models.ParseUint(fields[1])
		}
	}
	return result, nil
}

func parseCPUTimes(fields []string) CPUTimes {
	at := func(index int) uint64 {
		if index >= len(fields) {
			return 0
		}
		return models.ParseUint(fields[index])
	}
	return CPUTimes{
		User:      at(0),
		Nice:      at(1),
		System:    at(2),
		Idle:      at(3),
		IOwait:    at(4),
		IRQ:       at(5),
		SoftIRQ:   at(6),
		Steal:     at(7),
		Guest:     at(8),
		GuestNice: at(9),
	}
}

func (r *Reader) ReadLoadAverage() (float64, float64, float64, int, int) {
	data, err := os.ReadFile(r.path("loadavg"))
	if err != nil {
		return 0, 0, 0, 0, 0
	}
	fields := strings.Fields(string(data))
	if len(fields) < 5 {
		return 0, 0, 0, 0, 0
	}
	load1, _ := strconv.ParseFloat(fields[0], 64)
	load5, _ := strconv.ParseFloat(fields[1], 64)
	load15, _ := strconv.ParseFloat(fields[2], 64)
	running := 0
	blocked := 0
	parts := strings.SplitN(fields[3], "/", 2)
	if len(parts) == 2 {
		running = int(models.ParseUint(parts[0]))
		blocked = int(models.ParseUint(parts[1])) - running
		if blocked < 0 {
			blocked = 0
		}
	}
	return load1, load5, load15, running, blocked
}
