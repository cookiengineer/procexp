package procfs

import (
	"strconv"
	"strings"

	"github.com/cookiengineer/procexp/models"
)

// MapRegion is one line from /proc/<pid>/maps.
type MapRegion struct {
	StartAddress uint64
	EndAddress   uint64
	Permissions  string
	Offset       uint64
	Device       string
	Inode        uint64
	Path         string
	Deleted      bool
}

func (r *Reader) ReadMaps(pid int32) ([]MapRegion, error) {
	data, err := r.readProcessFile(pid, "maps", maxMapsSize)
	if err != nil {
		return nil, err
	}
	return parseMaps(string(data))
}

func parseMaps(text string) ([]MapRegion, error) {
	regions := make([]MapRegion, 0, 128)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		addressRange := strings.SplitN(fields[0], "-", 2)
		if len(addressRange) != 2 {
			continue
		}
		start, startErr := strconv.ParseUint(addressRange[0], 16, 64)
		end, endErr := strconv.ParseUint(addressRange[1], 16, 64)
		if startErr != nil || endErr != nil || end < start {
			continue
		}
		offset, _ := strconv.ParseUint(fields[2], 16, 64)
		inode, _ := strconv.ParseUint(fields[4], 10, 64)
		path := ""
		if len(fields) > 5 {
			path = strings.Join(fields[5:], " ")
		}
		deleted := strings.HasSuffix(path, " (deleted)")
		path = strings.TrimSuffix(path, " (deleted)")
		regions = append(regions, MapRegion{
			StartAddress: start,
			EndAddress:   end,
			Permissions:  fields[1],
			Offset:       offset,
			Device:       fields[3],
			Inode:        inode,
			Path:         path,
			Deleted:      deleted,
		})
	}
	return regions, nil
}

// ReadSmaps parses /proc/<pid>/smaps into detailed mappings. It is only called
// while the details window is open because the file can be very large.
func (r *Reader) ReadSmaps(pid int32) ([]models.MemoryMapping, error) {
	data, err := r.readProcessFile(pid, "smaps", maxSmapsSize)
	if err != nil {
		return nil, err
	}
	return parseSmaps(string(data), r.PageSize)
}

func parseSmaps(text string, bytesPerKilobyte int) ([]models.MemoryMapping, error) {
	var mappings []models.MemoryMapping
	var current *models.MemoryMapping
	flush := func() {
		if current != nil {
			current.SizeBytes = current.EndAddress - current.StartAddress
			mappings = append(mappings, *current)
			current = nil
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 5 {
			addressRange := strings.SplitN(fields[0], "-", 2)
			if len(addressRange) == 2 {
				start, startErr := strconv.ParseUint(addressRange[0], 16, 64)
				end, endErr := strconv.ParseUint(addressRange[1], 16, 64)
				if startErr == nil && endErr == nil && end >= start {
					flush()
					offset, _ := strconv.ParseUint(fields[2], 16, 64)
					inode, _ := strconv.ParseUint(fields[4], 10, 64)
					path := ""
					if len(fields) > 5 {
						path = strings.Join(fields[5:], " ")
					}
					deleted := strings.HasSuffix(path, " (deleted)")
					current = &models.MemoryMapping{
						StartAddress: start,
						EndAddress:   end,
						Permissions:  fields[1],
						Offset:       offset,
						Device:       fields[3],
						Inode:        inode,
						Path:         strings.TrimSuffix(path, " (deleted)"),
						Deleted:      deleted,
					}
					continue
				}
			}
		}
		if current == nil {
			continue
		}
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		bytes := parseSmapsBytes(value, bytesPerKilobyte)
		switch strings.TrimSpace(key) {
		case "Size":
			current.SizeBytes = bytes
		case "Rss":
			current.ResidentBytes = bytes
		case "Pss":
			current.PSSBytes = bytes
		case "Shared_Clean":
			current.SharedCleanBytes = bytes
		case "Shared_Dirty":
			current.SharedDirtyBytes = bytes
		case "Private_Clean":
			current.PrivateCleanBytes = bytes
		case "Private_Dirty":
			current.PrivateDirtyBytes = bytes
		case "Referenced":
			current.ReferencedBytes = bytes
		case "Anonymous":
			current.AnonymousBytes = bytes
		case "Swap":
			current.SwapBytes = bytes
		}
	}
	flush()
	return mappings, nil
}

func parseSmapsBytes(value string, bytesPerKilobyte int) uint64 {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return 0
	}
	number := models.ParseUint(fields[0])
	if len(fields) > 1 && strings.EqualFold(fields[1], "kB") {
		return number * uint64(bytesPerKilobyte)
	}
	return number
}

// ReadSmapsRollup parses the aggregate mapping values for a process.
func (r *Reader) ReadSmapsRollup(pid int32) (models.MemoryUsage, error) {
	data, err := r.readProcessFile(pid, "smaps_rollup", maxSmallFileSize)
	if err != nil {
		return models.MemoryUsage{}, err
	}
	return parseSmapsRollup(string(data), r.PageSize), nil
}

func parseSmapsRollup(text string, pageSize int) models.MemoryUsage {
	var memory models.MemoryUsage
	memory.Available = true
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		bytes := parseSmapsBytes(value, pageSize)
		switch strings.TrimSpace(key) {
		case "Rss":
			memory.ResidentBytes = bytes
		case "Pss":
			// Kept in AnonymousBytes? No: PSS has a dedicated field in the
			// detailed view. For the main record we retain RSS and composition.
		case "Shared_Clean":
			memory.SharedBytes += bytes
		case "Shared_Dirty":
			memory.SharedBytes += bytes
		case "Private_Clean":
			memory.AnonymousBytes += bytes
		case "Private_Dirty":
			memory.AnonymousBytes += bytes
		case "Anonymous":
			memory.AnonymousBytes = bytes
		case "Swap":
			memory.SwapBytes = bytes
		}
	}
	return memory
}
