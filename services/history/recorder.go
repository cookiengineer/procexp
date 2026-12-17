// Package history stores bounded per-process and system chart series derived
// from snapshots. It is shared by the local monitor and the remote client.
package history

import (
	"sync"
	"time"

	"github.com/cookiengineer/procexp/models"
)

// Recorder accumulates snapshot values into bounded histories.
type Recorder struct {
	mu            sync.RWMutex
	capacity      int
	histories     map[models.ProcessIdentity]*models.ProcessHistory
	systemHistory *models.SystemHistory
}

func New(capacity int) *Recorder {
	if capacity <= 0 {
		capacity = 180
	}
	return &Recorder{
		capacity:      capacity,
		histories:     make(map[models.ProcessIdentity]*models.ProcessHistory),
		systemHistory: models.NewSystemHistory(capacity),
	}
}

// Append records one snapshot. It is safe to call from sampling goroutines.
func (r *Recorder) Append(now time.Time, records map[models.ProcessIdentity]models.ProcessRecord, system models.SystemStats) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for identity, record := range records {
		history, ok := r.histories[identity]
		if !ok {
			history = models.NewProcessHistory(r.capacity)
			r.histories[identity] = history
		}
		history.CPUPercent.Append(now, float32(record.CPU.Percent))
		history.ResidentBytes.Append(now, float32(record.Memory.ResidentBytes))
		history.VirtualBytes.Append(now, float32(record.Memory.VirtualBytes))
		history.SwapBytes.Append(now, float32(record.Memory.SwapBytes))
		history.ReadBytesPerSecond.Append(now, float32(record.Disk.ReadBytesPerSecond))
		history.WriteBytesPerSecond.Append(now, float32(record.Disk.WriteBytesPerSecond))
		history.ReceiveBytesPerSecond.Append(now, float32(record.Network.ReceivePerSecond))
		history.SendBytesPerSecond.Append(now, float32(record.Network.SendPerSecond))
	}
	r.systemHistory.CPUPercent.Append(now, float32(system.CPU.Percent))
	r.systemHistory.MemoryUsedBytes.Append(now, float32(system.Memory.UsedBytes))
	r.systemHistory.ReadBytesPerSecond.Append(now, float32(system.Disk.ReadBytesPerSecond))
	r.systemHistory.WriteBytesPerSecond.Append(now, float32(system.Disk.WriteBytesPerSecond))
	r.systemHistory.ReceiveBytesPerSecond.Append(now, float32(system.Network.ReceiveBytesPerSecond))
	r.systemHistory.SendBytesPerSecond.Append(now, float32(system.Network.SendBytesPerSecond))
}

// Prune drops histories for processes that have been absent for grace.
func (r *Recorder) Prune(records map[models.ProcessIdentity]models.ProcessRecord, previous map[models.ProcessIdentity]time.Time, now time.Time, grace time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for identity, lastSeen := range previous {
		if _, ok := records[identity]; ok {
			continue
		}
		if now.Sub(lastSeen) > grace {
			delete(r.histories, identity)
		}
	}
}

// Forget removes one process history immediately.
func (r *Recorder) Forget(identity models.ProcessIdentity) {
	r.mu.Lock()
	delete(r.histories, identity)
	r.mu.Unlock()
}

// History returns a copy of one process history.
func (r *Recorder) History(identity models.ProcessIdentity) *models.ProcessHistory {
	r.mu.RLock()
	history, ok := r.histories[identity]
	r.mu.RUnlock()
	if !ok {
		return nil
	}
	return CloneProcess(history)
}

// SystemHistory returns a copy of the system history.
func (r *Recorder) SystemHistory() *models.SystemHistory {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return CloneSystem(r.systemHistory)
}

func CloneProcess(history *models.ProcessHistory) *models.ProcessHistory {
	if history == nil {
		return nil
	}
	cloneSeries := func(series *models.HistorySeries) *models.HistorySeries {
		result := models.NewHistorySeries(series.Capacity)
		result.Samples = append(result.Samples, series.Samples...)
		return result
	}
	return &models.ProcessHistory{
		CPUPercent:            cloneSeries(history.CPUPercent),
		ResidentBytes:         cloneSeries(history.ResidentBytes),
		VirtualBytes:          cloneSeries(history.VirtualBytes),
		SwapBytes:             cloneSeries(history.SwapBytes),
		ReadBytesPerSecond:    cloneSeries(history.ReadBytesPerSecond),
		WriteBytesPerSecond:   cloneSeries(history.WriteBytesPerSecond),
		ReceiveBytesPerSecond: cloneSeries(history.ReceiveBytesPerSecond),
		SendBytesPerSecond:    cloneSeries(history.SendBytesPerSecond),
	}
}

func CloneSystem(history *models.SystemHistory) *models.SystemHistory {
	cloneSeries := func(series *models.HistorySeries) *models.HistorySeries {
		result := models.NewHistorySeries(series.Capacity)
		result.Samples = append(result.Samples, series.Samples...)
		return result
	}
	return &models.SystemHistory{
		CPUPercent:            cloneSeries(history.CPUPercent),
		MemoryUsedBytes:       cloneSeries(history.MemoryUsedBytes),
		ReadBytesPerSecond:    cloneSeries(history.ReadBytesPerSecond),
		WriteBytesPerSecond:   cloneSeries(history.WriteBytesPerSecond),
		ReceiveBytesPerSecond: cloneSeries(history.ReceiveBytesPerSecond),
		SendBytesPerSecond:    cloneSeries(history.SendBytesPerSecond),
	}
}
