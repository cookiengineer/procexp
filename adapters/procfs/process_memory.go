package procfs

import (
	"strings"

	"github.com/cookiengineer/procexp/models"
)

// ProcessMemoryCounts is the parsed content of /proc/<pid>/statm. Values are
// expressed in bytes in the exported fields.
type ProcessMemoryCounts struct {
	VirtualBytes  uint64
	ResidentBytes uint64
	SharedBytes   uint64
	TextBytes     uint64
	LibraryBytes  uint64
	DataBytes     uint64
	DirtyPages    uint64
}

func (r *Reader) ReadProcessMemoryCounts(pid int32) (ProcessMemoryCounts, error) {
	data, err := r.readProcessFile(pid, "statm", maxSmallFileSize)
	if err != nil {
		return ProcessMemoryCounts{}, err
	}
	return parseProcessMemoryCounts(string(data), r.PageSize), nil
}

func parseProcessMemoryCounts(text string, pageSize int) ProcessMemoryCounts {
	fields := strings.Fields(text)
	at := func(index int) uint64 {
		if index >= len(fields) {
			return 0
		}
		return models.ParseUint(fields[index]) * uint64(pageSize)
	}
	return ProcessMemoryCounts{
		VirtualBytes:  at(0),
		ResidentBytes: at(1),
		SharedBytes:   at(2),
		TextBytes:     at(3),
		LibraryBytes:  at(4),
		DataBytes:     at(5),
		DirtyPages:    at(6) / uint64(pageSize),
	}
}
