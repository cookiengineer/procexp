package procfs

import (
	"os"
	"strings"

	"github.com/cookiengineer/procexp/models"
)

type NetworkInterfaceCounters struct {
	Name           string
	ReceiveBytes   uint64
	SendBytes      uint64
	ReceivePackets uint64
	SendPackets    uint64
}

func (r *Reader) ReadNetworkCounters() ([]NetworkInterfaceCounters, error) {
	data, err := os.ReadFile(r.path("net", "dev"))
	if err != nil {
		return nil, ClassifyError("read", r.path("net", "dev"), err)
	}
	return parseNetworkCounters(string(data)), nil
}

func parseNetworkCounters(text string) []NetworkInterfaceCounters {
	result := make([]NetworkInterfaceCounters, 0)
	for _, line := range strings.Split(text, "\n") {
		_, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) < 16 {
			continue
		}
		before, _, _ := strings.Cut(strings.TrimSpace(line), ":")
		result = append(result, NetworkInterfaceCounters{
			Name:           strings.TrimSpace(before),
			ReceiveBytes:   models.ParseUint(fields[0]),
			ReceivePackets: models.ParseUint(fields[1]),
			SendBytes:      models.ParseUint(fields[8]),
			SendPackets:    models.ParseUint(fields[9]),
		})
	}
	return result
}
