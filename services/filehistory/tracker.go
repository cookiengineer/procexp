// Package filehistory tracks open-file observations over time.
package filehistory

import (
	"sync"
	"time"

	"github.com/cookiengineer/procexp/models"
)

const maxPreviousEntries = 1000

type Tracker struct {
	mutex     sync.RWMutex
	histories map[models.ProcessIdentity]*models.FileHistory
	active    map[models.ProcessIdentity]map[int]models.OpenFile
}

func NewTracker() *Tracker {
	return &Tracker{
		histories: make(map[models.ProcessIdentity]*models.FileHistory),
		active:    make(map[models.ProcessIdentity]map[int]models.OpenFile),
	}
}

// Observe compares a fresh fd snapshot with the previous one and records open
// and close events. Files that disappear between samples are kept in Previous.
func (t *Tracker) Observe(identity models.ProcessIdentity, files []models.OpenFile, observedAt time.Time) models.FileHistory {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	history, ok := t.histories[identity]
	if !ok {
		history = &models.FileHistory{Available: true}
		t.histories[identity] = history
	}
	active, ok := t.active[identity]
	if !ok {
		active = make(map[int]models.OpenFile)
		t.active[identity] = active
	}

	current := make([]models.OpenFile, 0, len(files))
	nextActive := make(map[int]models.OpenFile, len(files))
	for _, file := range files {
		if previous, exists := active[file.FileDescriptor]; exists &&
			previous.LinkTarget == file.LinkTarget &&
			previous.Kind == file.Kind {
			file.FirstSeen = previous.FirstSeen
		} else if previous, exists := active[file.FileDescriptor]; exists {
			previous.Closed = true
			previous.ClosedAt = observedAt
			previous.LastSeen = observedAt
			history.Previous = append(history.Previous, previous)
		}
		if file.FirstSeen.IsZero() {
			file.FirstSeen = observedAt
		}
		file.LastSeen = observedAt
		file.Closed = false
		file.ClosedAt = time.Time{}
		nextActive[file.FileDescriptor] = file
		current = append(current, file)
	}

	// FDs that were active but are no longer present.
	for descriptor, previous := range active {
		if _, stillOpen := nextActive[descriptor]; stillOpen {
			continue
		}
		previous.Closed = true
		previous.ClosedAt = observedAt
		previous.LastSeen = observedAt
		history.Previous = append(history.Previous, previous)
	}

	if len(history.Previous) > maxPreviousEntries {
		history.Previous = history.Previous[len(history.Previous)-maxPreviousEntries:]
	}
	history.Current = current
	history.Available = true
	history.Reason = ""
	t.active[identity] = nextActive
	return cloneHistory(*history)
}

// ObserveUnavailable records that the fd table could not be read. Existing
// active entries are not treated as closed, because a permission denial is not
// evidence that the files were closed.
func (t *Tracker) ObserveUnavailable(identity models.ProcessIdentity, reason string) {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	history, ok := t.histories[identity]
	if !ok {
		history = &models.FileHistory{}
		t.histories[identity] = history
	}
	history.Available = false
	history.Reason = reason
}

func (t *Tracker) History(identity models.ProcessIdentity) models.FileHistory {
	t.mutex.RLock()
	defer t.mutex.RUnlock()
	history, ok := t.histories[identity]
	if !ok {
		return models.FileHistory{}
	}
	return cloneHistory(*history)
}

func (t *Tracker) Forget(identity models.ProcessIdentity) {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	delete(t.histories, identity)
	delete(t.active, identity)
}

func cloneHistory(history models.FileHistory) models.FileHistory {
	result := history
	result.Current = append([]models.OpenFile(nil), history.Current...)
	result.Previous = append([]models.OpenFile(nil), history.Previous...)
	return result
}
