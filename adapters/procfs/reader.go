package procfs

import (
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultClockTicks = 100
	maxSmallFileSize  = 4 << 20
	maxEnvironSize    = 1 << 20
	maxMapsSize       = 64 << 20
	maxSmapsSize      = 256 << 20
)

// Reader reads Linux procfs data below Root. Tests point Root at fixture
// directories, while production points it at "/proc".
type Reader struct {
	Root       string
	PageSize   int
	ClockTicks uint64
	BootTime   time.Time

	userCacheMutex sync.RWMutex
	userCache      map[uint32]string
	groupCache     map[uint32]string
}

type Option func(*Reader)

func WithClockTicks(ticks uint64) Option {
	return func(reader *Reader) {
		if ticks > 0 {
			reader.ClockTicks = ticks
		}
	}
}

func WithBootTime(bootTime time.Time) Option {
	return func(reader *Reader) {
		if !bootTime.IsZero() {
			reader.BootTime = bootTime
		}
	}
}

func NewReader(root string, options ...Option) (*Reader, error) {
	if root == "" {
		root = "/proc"
	}
	reader := &Reader{
		Root:       root,
		PageSize:   os.Getpagesize(),
		ClockTicks: defaultClockTicks,
		userCache:  make(map[uint32]string),
		groupCache: make(map[uint32]string),
	}
	for _, option := range options {
		option(reader)
	}
	reader.loadAuxiliaryClockTicks()
	reader.loadBootTime()
	return reader, nil
}

func (r *Reader) loadAuxiliaryClockTicks() {
	data, err := os.ReadFile(filepath.Join(r.Root, "self", "auxv"))
	if err != nil {
		return
	}
	ticks, err := parseClockTicksFromAuxiliaryVector(data)
	if err == nil && ticks > 0 {
		r.ClockTicks = ticks
	}
}

func (r *Reader) loadBootTime() {
	data, err := os.ReadFile(filepath.Join(r.Root, "stat"))
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "btime ") {
			continue
		}
		seconds, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "btime ")), 10, 64)
		if err == nil && seconds > 0 {
			r.BootTime = time.Unix(seconds, 0)
		}
		return
	}
}

func (r *Reader) path(parts ...string) string {
	all := make([]string, 0, len(parts)+1)
	all = append(all, r.Root)
	all = append(all, parts...)
	return filepath.Join(all...)
}

func (r *Reader) readProcessFile(pid int32, name string, limit int64) ([]byte, error) {
	path := r.path(strconv.FormatInt(int64(pid), 10), name)
	return readFileLimited(path, limit)
}

// ReadProcessFile exposes a bounded read for fields that do not have a
// dedicated typed accessor yet.
func (r *Reader) ReadProcessFile(pid int32, name string, limit int64) ([]byte, error) {
	return r.readProcessFile(pid, name, limit)
}

func readFileLimited(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, ClassifyError("open", path, err)
	}
	defer file.Close()
	reader := io.Reader(file)
	if limit > 0 {
		reader = io.LimitReader(file, limit)
	}
	data, readErr := io.ReadAll(reader)
	if readErr != nil {
		return nil, ClassifyError("read", path, readErr)
	}
	return data, nil
}

// ListProcessIDs enumerates numeric entries below /proc. Processes can vanish
// between readdir and the first read; callers must tolerate that.
func (r *Reader) ListProcessIDs() ([]int32, error) {
	entries, err := os.ReadDir(r.Root)
	if err != nil {
		return nil, ClassifyError("readdir", r.Root, err)
	}
	processIDs := make([]int32, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.ParseInt(entry.Name(), 10, 32)
		if err != nil || pid <= 0 {
			continue
		}
		processIDs = append(processIDs, int32(pid))
	}
	sort.Slice(processIDs, func(left, right int) bool { return processIDs[left] < processIDs[right] })
	return processIDs, nil
}

func (r *Reader) ReadLink(pid int32, name string) (string, error) {
	path := r.path(strconv.FormatInt(int64(pid), 10), name)
	target, err := os.Readlink(path)
	if err != nil {
		return "", ClassifyError("readlink", path, err)
	}
	return target, nil
}

func (r *Reader) ReadMountOptions() (string, error) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return "", ClassifyError("read", "/proc/self/mountinfo", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[4] != "/proc" {
			continue
		}
		return fields[5], nil
	}
	return "", nil
}

func (r *Reader) LookupUser(userID uint32) string {
	r.userCacheMutex.RLock()
	name, ok := r.userCache[userID]
	r.userCacheMutex.RUnlock()
	if ok {
		return name
	}
	name = strconv.FormatUint(uint64(userID), 10)
	if account, err := user.LookupId(strconv.FormatUint(uint64(userID), 10)); err == nil {
		name = account.Username
	}
	r.userCacheMutex.Lock()
	r.userCache[userID] = name
	r.userCacheMutex.Unlock()
	return name
}

func (r *Reader) LookupGroup(groupID uint32) string {
	r.userCacheMutex.RLock()
	name, ok := r.groupCache[groupID]
	r.userCacheMutex.RUnlock()
	if ok {
		return name
	}
	name = strconv.FormatUint(uint64(groupID), 10)
	if group, err := user.LookupGroupId(strconv.FormatUint(uint64(groupID), 10)); err == nil {
		name = group.Name
	}
	r.userCacheMutex.Lock()
	r.groupCache[groupID] = name
	r.userCacheMutex.Unlock()
	return name
}

func processPath(pid int32, name string) string {
	return fmt.Sprintf("%d/%s", pid, name)
}
