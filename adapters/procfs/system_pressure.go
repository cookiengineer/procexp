package procfs

import (
	"os"
	"strconv"
	"strings"

	"github.com/cookiengineer/procexp/models"
)

func (r *Reader) ReadPressure() (cpu, memory, io models.PressureStats) {
	cpu = r.readPressureFile("cpu")
	memory = r.readPressureFile("memory")
	io = r.readPressureFile("io")
	return cpu, memory, io
}

func (r *Reader) readPressureFile(name string) models.PressureStats {
	data, err := os.ReadFile(r.path("pressure", name))
	if err != nil {
		return models.PressureStats{}
	}
	return parsePressure(string(data))
}

func parsePressure(text string) models.PressureStats {
	result := models.PressureStats{Available: true}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		values := make(map[string]float64)
		for _, field := range fields[1:] {
			key, value, ok := strings.Cut(field, "=")
			if !ok {
				continue
			}
			parsed, _ := strconv.ParseFloat(value, 64)
			values[key] = parsed
		}
		switch fields[0] {
		case "some":
			result.SomeAverage10 = values["avg10"]
			result.SomeAverage60 = values["avg60"]
			result.SomeAverage300 = values["avg300"]
		case "full":
			result.FullAverage10 = values["avg10"]
			result.FullAverage60 = values["avg60"]
			result.FullAverage300 = values["avg300"]
		}
	}
	return result
}
