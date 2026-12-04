package procfs

import (
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cookiengineer/procexp/models"
)

func (r *Reader) ReadThreads(pid int32) ([]models.ThreadInfo, error) {
	directory := r.path(strconv.FormatInt(int64(pid), 10), "task")
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, ClassifyError("readdir", directory, err)
	}
	threads := make([]models.ThreadInfo, 0, len(entries))
	for _, entry := range entries {
		tid, err := strconv.ParseInt(entry.Name(), 10, 32)
		if err != nil || tid <= 0 {
			continue
		}
		statData, err := readFileLimited(r.path(strconv.FormatInt(int64(pid), 10), "task", entry.Name(), "stat"), maxSmallFileSize)
		if err != nil {
			continue
		}
		stat, err := parseProcessStat(int32(tid), string(statData))
		if err != nil {
			continue
		}
		thread := models.ThreadInfo{
			TID:   int32(tid),
			Name:  stat.Name,
			State: stat.State,
			CPU: models.CPUUsage{
				UserTicks:   stat.UserTicks,
				SystemTicks: stat.SystemTicks,
				Total:       timeFromTicks(stat.UserTicks+stat.SystemTicks, r.ClockTicks),
			},
			Nice:      stat.Nice,
			Priority:  stat.Priority,
			Policy:    stat.Policy,
			Processor: stat.Processor,
		}
		if waitChannel, waitErr := readFileLimited(r.path(strconv.FormatInt(int64(pid), 10), "task", entry.Name(), "wchan"), maxSmallFileSize); waitErr == nil {
			thread.WaitChannel = strings.TrimSpace(string(waitChannel))
		}
		threadStatus, statusErr := readFileLimited(r.path(strconv.FormatInt(int64(pid), 10), "task", entry.Name(), "status"), maxSmallFileSize)
		if statusErr == nil {
			for _, line := range strings.Split(string(threadStatus), "\n") {
				key, value, ok := strings.Cut(line, ":")
				if !ok {
					continue
				}
				switch strings.TrimSpace(key) {
				case "voluntary_ctxt_switches":
					thread.VoluntaryContextSwitches = models.ParseUint(strings.TrimSpace(value))
				case "nonvoluntary_ctxt_switches":
					thread.InvoluntaryContextSwitches = models.ParseUint(strings.TrimSpace(value))
				}
			}
		}
		threads = append(threads, thread)
	}
	return threads, nil
}

func timeFromTicks(ticks uint64, clockTicks uint64) time.Duration {
	if clockTicks == 0 {
		clockTicks = defaultClockTicks
	}
	return time.Duration(float64(ticks) / float64(clockTicks) * float64(time.Second))
}
