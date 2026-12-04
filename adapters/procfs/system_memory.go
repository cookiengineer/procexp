package procfs

import (
	"os"
	"strings"

	"github.com/cookiengineer/procexp/models"
)

type SystemMemoryRaw map[string]uint64

func (r *Reader) ReadSystemMemory() (SystemMemoryRaw, error) {
	data, err := os.ReadFile(r.path("meminfo"))
	if err != nil {
		return nil, ClassifyError("read", r.path("meminfo"), err)
	}
	return parseSystemMemory(string(data)), nil
}

func parseSystemMemory(text string) SystemMemoryRaw {
	values := make(SystemMemoryRaw)
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) == 0 {
			continue
		}
		number := models.ParseUint(fields[0])
		if len(fields) > 1 && strings.EqualFold(fields[1], "kB") {
			number *= 1024
		}
		values[strings.TrimSpace(key)] = number
	}
	return values
}

func (raw SystemMemoryRaw) MemoryStats() models.SystemMemoryStats {
	total := raw["MemTotal"]
	available := raw["MemAvailable"]
	if available == 0 {
		available = raw["MemFree"] + raw["Buffers"] + raw["Cached"]
	}
	used := uint64(0)
	if total > available {
		used = total - available
	}
	swapTotal := raw["SwapTotal"]
	swapFree := raw["SwapFree"]
	swapUsed := uint64(0)
	if swapTotal > swapFree {
		swapUsed = swapTotal - swapFree
	}
	return models.SystemMemoryStats{
		TotalBytes:       total,
		FreeBytes:        raw["MemFree"],
		AvailableBytes:   available,
		UsedBytes:        used,
		BuffersBytes:     raw["Buffers"],
		CachedBytes:      raw["Cached"],
		SlabBytes:        raw["Slab"],
		PageTableBytes:   raw["PageTables"],
		DirtyBytes:       raw["Dirty"],
		WritebackBytes:   raw["Writeback"],
		SwapTotalBytes:   swapTotal,
		SwapFreeBytes:    swapFree,
		SwapUsedBytes:    swapUsed,
		CommittedBytes:   raw["Committed_AS"],
		CommitLimitBytes: raw["CommitLimit"],
	}
}
