package procfs

import "strings"

func (r *Reader) ReadCommandLine(pid int32) ([]string, error) {
	data, err := r.readProcessFile(pid, "cmdline", maxEnvironSize)
	if err != nil {
		return nil, err
	}
	return splitNullSeparated(string(data)), nil
}

func splitNullSeparated(text string) []string {
	if text == "" {
		return nil
	}
	parts := strings.Split(text, "\x00")
	if len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	return parts
}
