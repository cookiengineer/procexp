package procfs

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cookiengineer/procexp/models"
)

// FileDescriptorEntry is the cheap part of an open file: the fd number and the
// readlink target. The monitor uses this for counts and socket attribution.
type FileDescriptorEntry struct {
	FileDescriptor int
	LinkTarget     string
	Kind           models.OpenFileKind
	Deleted        bool
}

func (r *Reader) ListFileDescriptors(pid int32) ([]FileDescriptorEntry, error) {
	directory := r.path(strconv.FormatInt(int64(pid), 10), "fd")
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, ClassifyError("readdir", directory, err)
	}
	result := make([]FileDescriptorEntry, 0, len(entries))
	for _, entry := range entries {
		fileDescriptor, err := strconv.Atoi(entry.Name())
		if err != nil || fileDescriptor < 0 {
			continue
		}
		path := r.path(strconv.FormatInt(int64(pid), 10), "fd", entry.Name())
		linkTarget, err := os.Readlink(path)
		if err != nil {
			continue
		}
		deleted := strings.HasSuffix(linkTarget, " (deleted)")
		cleanTarget := strings.TrimSuffix(linkTarget, " (deleted)")
		result = append(result, FileDescriptorEntry{
			FileDescriptor: fileDescriptor,
			LinkTarget:     cleanTarget,
			Kind:           classifyLinkTarget(cleanTarget),
			Deleted:        deleted,
		})
	}
	return result, nil
}

func (r *Reader) ReadFileDescriptors(pid int32) ([]models.OpenFile, error) {
	entries, err := r.ListFileDescriptors(pid)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	result := make([]models.OpenFile, 0, len(entries))
	for _, entry := range entries {
		file := models.OpenFile{
			FileDescriptor: entry.FileDescriptor,
			Kind:           entry.Kind,
			Target:         entry.LinkTarget,
			LinkTarget:     entry.LinkTarget,
			Deleted:        entry.Deleted,
			FirstSeen:      now,
			LastSeen:       now,
		}
		if entry.Kind == models.OpenFileRegular || entry.Kind == models.OpenFileDirectory || entry.Kind == models.OpenFileDevice {
			if info, err := os.Stat(entry.LinkTarget); err == nil {
				if info.IsDir() {
					file.Kind = models.OpenFileDirectory
				} else if info.Mode()&os.ModeDevice != 0 {
					file.Kind = models.OpenFileDevice
				}
				file.Size = info.Size()
				file.Mode = info.Mode().String()
				if stat, ok := info.Sys().(*syscall.Stat_t); ok {
					file.Inode = stat.Ino
					file.Device = fmt.Sprintf("%d:%d", stat.Dev>>8, stat.Dev&0xff)
					file.Owner = r.LookupUser(stat.Uid)
				}
			}
		}
		r.enrichFileDescriptorInfo(pid, &file)
		result = append(result, file)
	}
	return result, nil
}

func (r *Reader) enrichFileDescriptorInfo(pid int32, file *models.OpenFile) {
	path := r.path(strconv.FormatInt(int64(pid), 10), "fdinfo", strconv.Itoa(file.FileDescriptor))
	data, err := readFileLimited(path, maxSmallFileSize)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch key {
		case "pos":
			file.Position = models.ParseUint(value)
		case "flags":
			flags, _ := strconv.ParseUint(value, 8, 64)
			file.Flags = flags
			file.AccessMode = describeFileAccessMode(flags)
		case "mnt_id":
			file.MountID = models.ParseUint(value)
		case "ino":
			file.Inode = models.ParseUint(value)
		}
	}
}

func describeFileAccessMode(flags uint64) string {
	switch flags & 3 {
	case 0:
		return "read-only"
	case 1:
		return "write-only"
	case 2:
		return "read-write"
	default:
		return "unknown"
	}
}

func classifyLinkTarget(target string) models.OpenFileKind {
	switch {
	case strings.HasPrefix(target, "socket:["):
		return models.OpenFileSocket
	case strings.HasPrefix(target, "pipe:["):
		return models.OpenFilePipe
	case strings.HasPrefix(target, "anon_inode:"):
		return models.OpenFileAnonymous
	case strings.HasPrefix(target, "/memfd:"):
		return models.OpenFileAnonymous
	case target == "":
		return models.OpenFileOther
	case strings.HasPrefix(target, "/dev/"):
		return models.OpenFileDevice
	}
	// A directory is also a regular filesystem object. The caller can refine
	// this with stat when it needs to, but the fd link target itself is enough
	// for the common path.
	return models.OpenFileRegular
}

// ReadSocketInodes returns the inode numbers of socket fds held by a process.
func (r *Reader) ReadSocketInodes(pid int32) ([]uint64, error) {
	entries, err := r.ListFileDescriptors(pid)
	if err != nil {
		return nil, err
	}
	inodes := make([]uint64, 0)
	for _, entry := range entries {
		if entry.Kind != models.OpenFileSocket {
			continue
		}
		value := strings.TrimSuffix(strings.TrimPrefix(entry.LinkTarget, "socket:["), "]")
		inode := models.ParseUint(value)
		if inode != 0 {
			inodes = append(inodes, inode)
		}
	}
	return inodes, nil
}
