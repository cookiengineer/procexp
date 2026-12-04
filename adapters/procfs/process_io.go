package procfs

import (
	"strings"

	"github.com/cookiengineer/procexp/models"
)

// ProcessIO is the parsed content of /proc/<pid>/io.
type ProcessIO struct {
	ReadBytes           uint64
	WriteBytes          uint64
	CancelledWriteBytes uint64
	LogicalReadBytes    uint64
	LogicalWriteBytes   uint64
	ReadSyscalls        uint64
	WriteSyscalls       uint64
}

func (r *Reader) ReadProcessIO(pid int32) (ProcessIO, error) {
	data, err := r.readProcessFile(pid, "io", maxSmallFileSize)
	if err != nil {
		return ProcessIO{}, err
	}
	return parseProcessIO(string(data)), nil
}

func parseProcessIO(text string) ProcessIO {
	var result ProcessIO
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		parsed := models.ParseUint(strings.TrimSpace(value))
		switch strings.TrimSpace(key) {
		case "read_bytes":
			result.ReadBytes = parsed
		case "write_bytes":
			result.WriteBytes = parsed
		case "cancelled_write_bytes":
			result.CancelledWriteBytes = parsed
		case "rchar":
			result.LogicalReadBytes = parsed
		case "wchar":
			result.LogicalWriteBytes = parsed
		case "syscr":
			result.ReadSyscalls = parsed
		case "syscw":
			result.WriteSyscalls = parsed
		}
	}
	return result
}
