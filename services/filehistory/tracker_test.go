package filehistory

import (
	"testing"
	"time"

	"github.com/cookiengineer/procexp/models"
)

func TestTrackerRecordsOpenCloseAndRetarget(t *testing.T) {
	tracker := NewTracker()
	identity := models.ProcessIdentity{PID: 42, StartTimeTicks: 100}
	observedAt := time.Unix(1000, 0)
	files := []models.OpenFile{
		{FileDescriptor: 3, Kind: models.OpenFileRegular, Target: "/tmp/a", LinkTarget: "/tmp/a"},
		{FileDescriptor: 4, Kind: models.OpenFileSocket, Target: "socket:[1]", LinkTarget: "socket:[1]"},
	}
	history := tracker.Observe(identity, files, observedAt)
	if len(history.Current) != 2 || len(history.Previous) != 0 {
		t.Fatalf("first history = %+v", history)
	}

	observedAt = observedAt.Add(time.Second)
	files = []models.OpenFile{
		{FileDescriptor: 3, Kind: models.OpenFileRegular, Target: "/tmp/b", LinkTarget: "/tmp/b"},
	}
	history = tracker.Observe(identity, files, observedAt)
	if len(history.Current) != 1 || history.Current[0].Target != "/tmp/b" {
		t.Fatalf("current after retarget = %+v", history.Current)
	}
	if len(history.Previous) != 2 {
		t.Fatalf("previous after retarget/close = %+v", history.Previous)
	}
	if !history.Previous[0].Closed || !history.Previous[1].Closed {
		t.Fatalf("previous entries not closed = %+v", history.Previous)
	}
}

func TestTrackerUnavailableDoesNotCloseFiles(t *testing.T) {
	tracker := NewTracker()
	identity := models.ProcessIdentity{PID: 7}
	tracker.Observe(identity, []models.OpenFile{{FileDescriptor: 1, Kind: models.OpenFileRegular, Target: "/tmp/x"}}, time.Now())
	tracker.ObserveUnavailable(identity, "permission denied")
	history := tracker.History(identity)
	if history.Available {
		t.Fatal("history should be marked unavailable")
	}
	if len(history.Previous) != 0 {
		t.Fatalf("unavailable observation closed files: %+v", history.Previous)
	}
}
