package procfs

import "strings"

// EnvironmentEntry is one NAME=VALUE pair from /proc/<pid>/environ.
type EnvironmentEntry struct {
	Name  string
	Value string
	Raw   string
}

func (r *Reader) ReadEnvironment(pid int32) ([]EnvironmentEntry, error) {
	data, err := r.readProcessFile(pid, "environ", maxEnvironSize)
	if err != nil {
		return nil, err
	}
	return parseEnvironment(string(data)), nil
}

func parseEnvironment(text string) []EnvironmentEntry {
	parts := splitNullSeparated(text)
	entries := make([]EnvironmentEntry, 0, len(parts))
	for _, part := range parts {
		name, value, found := strings.Cut(part, "=")
		if !found {
			entries = append(entries, EnvironmentEntry{Raw: part})
			continue
		}
		entries = append(entries, EnvironmentEntry{Name: name, Value: value, Raw: part})
	}
	return entries
}
