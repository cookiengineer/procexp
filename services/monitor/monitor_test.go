package monitor

import (
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/cookiengineer/procexp/adapters/procfs"
	"github.com/cookiengineer/procexp/models"
	"github.com/cookiengineer/procexp/services/filehistory"
	"github.com/cookiengineer/procexp/services/network"
)

func TestSampleOnceIncludesCurrentProcess(t *testing.T) {
	reader, err := procfs.NewReader("/proc")
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	sampler := New(DefaultConfig(), reader, network.NewService(reader), filehistory.NewTracker(), logger)
	sampler.SampleOnce()
	snapshot := sampler.Snapshot()
	record, ok := snapshot.ProcessByPID(int32(os.Getpid()))
	if !ok {
		t.Fatalf("current process %d not in snapshot", os.Getpid())
	}
	if record.Identity.StartTimeTicks == 0 {
		t.Fatal("start time ticks are zero")
	}
	if len(snapshot.System.CPU.Cores) == 0 {
		t.Fatal("no CPU cores in system stats")
	}
	if snapshot.System.Memory.TotalBytes == 0 {
		t.Fatal("no total memory in system stats")
	}

	time.Sleep(20 * time.Millisecond)
	sampler.SampleOnce()
	history := sampler.History(record.Identity)
	if history == nil {
		t.Fatal("no process history")
	}
	if len(history.CPUPercent.Samples) != 2 {
		t.Fatalf("history samples = %d", len(history.CPUPercent.Samples))
	}
}

func TestBuildProcessTreeHandlesMissingParent(t *testing.T) {
	records := make(map[models.ProcessIdentity]models.ProcessRecord)
	childIdentity := models.ProcessIdentity{PID: 2, StartTimeTicks: 20}
	rootIdentity := models.ProcessIdentity{PID: 1, StartTimeTicks: 10}
	records[childIdentity] = models.ProcessRecord{Identity: childIdentity, ParentPID: 999, Name: "child"}
	records[rootIdentity] = models.ProcessRecord{Identity: rootIdentity, ParentPID: 0, Name: "root"}
	children, roots := buildProcessTree(records, map[int32]models.ProcessIdentity{1: rootIdentity})
	if len(roots) != 2 {
		t.Fatalf("roots = %+v", roots)
	}
	if len(children) != 0 {
		t.Fatalf("children = %+v", children)
	}
}
