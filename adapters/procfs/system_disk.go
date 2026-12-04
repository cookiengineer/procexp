package procfs

import (
	"os"
	"strings"

	"github.com/cookiengineer/procexp/models"
)

type DiskCounters struct {
	Name            string
	ReadsCompleted  uint64
	ReadSectors     uint64
	WritesCompleted uint64
	WriteSectors    uint64
}

func (r *Reader) ReadDiskCounters() ([]DiskCounters, error) {
	data, err := os.ReadFile(r.path("diskstats"))
	if err != nil {
		return nil, ClassifyError("read", r.path("diskstats"), err)
	}
	return parseDiskCounters(string(data)), nil
}

func parseDiskCounters(text string) []DiskCounters {
	result := make([]DiskCounters, 0)
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		name := fields[2]
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") {
			continue
		}
		result = append(result, DiskCounters{
			Name:            name,
			ReadsCompleted:  models.ParseUint(fields[3]),
			ReadSectors:     models.ParseUint(fields[5]),
			WritesCompleted: models.ParseUint(fields[7]),
			WriteSectors:    models.ParseUint(fields[9]),
		})
	}
	return result
}
