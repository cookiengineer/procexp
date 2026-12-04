package models

import "time"

// HistorySample is one point in a process history series.
type HistorySample struct {
	At    time.Time
	Value float32
}

// HistorySeries is a fixed-capacity, append-only series. Callers receive a
// copy so the UI can render without holding any monitor locks.
type HistorySeries struct {
	Capacity int
	Samples  []HistorySample
}

func NewHistorySeries(capacity int) *HistorySeries {
	if capacity < 1 {
		capacity = 1
	}
	return &HistorySeries{Capacity: capacity, Samples: make([]HistorySample, 0, capacity)}
}

func (s *HistorySeries) Append(at time.Time, value float32) {
	if s == nil {
		return
	}
	if len(s.Samples) == s.Capacity {
		copy(s.Samples, s.Samples[1:])
		s.Samples[len(s.Samples)-1] = HistorySample{At: at, Value: value}
		return
	}
	s.Samples = append(s.Samples, HistorySample{At: at, Value: value})
}

func (s *HistorySeries) Values() []float64 {
	if s == nil {
		return nil
	}
	values := make([]float64, len(s.Samples))
	for index, sample := range s.Samples {
		values[index] = float64(sample.Value)
	}
	return values
}

func (s *HistorySeries) Last() float32 {
	if s == nil || len(s.Samples) == 0 {
		return 0
	}
	return s.Samples[len(s.Samples)-1].Value
}

// ProcessHistory contains the chart series for one process.
type ProcessHistory struct {
	CPUPercent            *HistorySeries
	ResidentBytes         *HistorySeries
	VirtualBytes          *HistorySeries
	SwapBytes             *HistorySeries
	ReadBytesPerSecond    *HistorySeries
	WriteBytesPerSecond   *HistorySeries
	ReceiveBytesPerSecond *HistorySeries
	SendBytesPerSecond    *HistorySeries
}

func NewProcessHistory(capacity int) *ProcessHistory {
	return &ProcessHistory{
		CPUPercent:            NewHistorySeries(capacity),
		ResidentBytes:         NewHistorySeries(capacity),
		VirtualBytes:          NewHistorySeries(capacity),
		SwapBytes:             NewHistorySeries(capacity),
		ReadBytesPerSecond:    NewHistorySeries(capacity),
		WriteBytesPerSecond:   NewHistorySeries(capacity),
		ReceiveBytesPerSecond: NewHistorySeries(capacity),
		SendBytesPerSecond:    NewHistorySeries(capacity),
	}
}

// SystemHistory contains the chart series for the system summary strip.
type SystemHistory struct {
	CPUPercent            *HistorySeries
	MemoryUsedBytes       *HistorySeries
	ReadBytesPerSecond    *HistorySeries
	WriteBytesPerSecond   *HistorySeries
	ReceiveBytesPerSecond *HistorySeries
	SendBytesPerSecond    *HistorySeries
}

func NewSystemHistory(capacity int) *SystemHistory {
	return &SystemHistory{
		CPUPercent:            NewHistorySeries(capacity),
		MemoryUsedBytes:       NewHistorySeries(capacity),
		ReadBytesPerSecond:    NewHistorySeries(capacity),
		WriteBytesPerSecond:   NewHistorySeries(capacity),
		ReceiveBytesPerSecond: NewHistorySeries(capacity),
		SendBytesPerSecond:    NewHistorySeries(capacity),
	}
}
