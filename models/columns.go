package models

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// SortKind tells the table how a column should be ordered.
type SortKind uint8

const (
	SortText SortKind = iota
	SortNumber
)

// Column describes one process-list column. Keeping this metadata in the model
// package makes the table, column chooser, and sorting logic agree.
type Column struct {
	ID             string
	Title          string
	DefaultWidth   int
	RightAligned   bool
	SortKind       SortKind
	DefaultVisible bool
	Value          func(ProcessRecord) string
	SortValue      func(ProcessRecord) float64
}

var processColumns = []Column{
	{
		ID: "name", Title: "Process", DefaultWidth: 260, DefaultVisible: true, SortKind: SortText,
		Value: func(record ProcessRecord) string { return record.Name },
	},
	{
		ID: "pid", Title: "PID", DefaultWidth: 70, RightAligned: true, DefaultVisible: true, SortKind: SortNumber,
		Value:     func(record ProcessRecord) string { return fmt.Sprintf("%d", record.Identity.PID) },
		SortValue: func(record ProcessRecord) float64 { return float64(record.Identity.PID) },
	},
	{
		ID: "ppid", Title: "PPID", DefaultWidth: 70, RightAligned: true, DefaultVisible: true, SortKind: SortNumber,
		Value:     func(record ProcessRecord) string { return fmt.Sprintf("%d", record.ParentPID) },
		SortValue: func(record ProcessRecord) float64 { return float64(record.ParentPID) },
	},
	{
		ID: "user", Title: "User", DefaultWidth: 120, DefaultVisible: true, SortKind: SortText,
		Value: func(record ProcessRecord) string { return record.UserName },
	},
	{
		ID: "state", Title: "State", DefaultWidth: 70, DefaultVisible: true, SortKind: SortText,
		Value: func(record ProcessRecord) string { return record.State },
	},
	{
		ID: "cpu", Title: "CPU %", DefaultWidth: 80, RightAligned: true, DefaultVisible: true, SortKind: SortNumber,
		Value:     func(record ProcessRecord) string { return FormatPercent(record.CPU.Percent) },
		SortValue: func(record ProcessRecord) float64 { return record.CPU.Percent },
	},
	{
		ID: "cpu_time", Title: "CPU Time", DefaultWidth: 100, RightAligned: true, DefaultVisible: true, SortKind: SortNumber,
		Value:     func(record ProcessRecord) string { return FormatDurationShort(record.CPU.Total) },
		SortValue: func(record ProcessRecord) float64 { return record.CPU.Total.Seconds() },
	},
	{
		ID: "rss", Title: "Resident", DefaultWidth: 100, RightAligned: true, DefaultVisible: true, SortKind: SortNumber,
		Value:     func(record ProcessRecord) string { return FormatBytes(record.Memory.ResidentBytes) },
		SortValue: func(record ProcessRecord) float64 { return float64(record.Memory.ResidentBytes) },
	},
	{
		ID: "private", Title: "Private", DefaultWidth: 100, RightAligned: true, DefaultVisible: false, SortKind: SortNumber,
		Value: func(record ProcessRecord) string {
			if record.Memory.AnonymousBytes == 0 && record.Memory.ResidentBytes == 0 {
				return ""
			}
			return FormatBytes(record.Memory.AnonymousBytes)
		},
		SortValue: func(record ProcessRecord) float64 { return float64(record.Memory.AnonymousBytes) },
	},
	{
		ID: "virtual", Title: "Virtual", DefaultWidth: 100, RightAligned: true, DefaultVisible: true, SortKind: SortNumber,
		Value:     func(record ProcessRecord) string { return FormatBytes(record.Memory.VirtualBytes) },
		SortValue: func(record ProcessRecord) float64 { return float64(record.Memory.VirtualBytes) },
	},
	{
		ID: "swap", Title: "Swap", DefaultWidth: 90, RightAligned: true, DefaultVisible: false, SortKind: SortNumber,
		Value:     func(record ProcessRecord) string { return FormatBytes(record.Memory.SwapBytes) },
		SortValue: func(record ProcessRecord) float64 { return float64(record.Memory.SwapBytes) },
	},
	{
		ID: "threads", Title: "Threads", DefaultWidth: 80, RightAligned: true, DefaultVisible: true, SortKind: SortNumber,
		Value:     func(record ProcessRecord) string { return fmt.Sprintf("%d", record.ThreadCount) },
		SortValue: func(record ProcessRecord) float64 { return float64(record.ThreadCount) },
	},
	{
		ID: "fds", Title: "FDs", DefaultWidth: 70, RightAligned: true, DefaultVisible: true, SortKind: SortNumber,
		Value: func(record ProcessRecord) string {
			if !record.FileDescriptorCountAvailable {
				return ""
			}
			return fmt.Sprintf("%d", record.FileDescriptorCount)
		},
		SortValue: func(record ProcessRecord) float64 { return float64(record.FileDescriptorCount) },
	},
	{
		ID: "started", Title: "Started", DefaultWidth: 150, DefaultVisible: false, SortKind: SortNumber,
		Value: func(record ProcessRecord) string {
			if record.StartedAt.IsZero() {
				return ""
			}
			return record.StartedAt.Format(time.DateTime)
		},
		SortValue: func(record ProcessRecord) float64 { return float64(record.StartedAt.Unix()) },
	},
}

func AllColumns() []Column {
	columns := make([]Column, len(processColumns))
	copy(columns, processColumns)
	return columns
}

func ColumnByID(id string) (Column, bool) {
	for _, column := range processColumns {
		if column.ID == id {
			return column, true
		}
	}
	return Column{}, false
}

func DefaultColumns() []Column {
	columns := make([]Column, 0, len(processColumns))
	for _, column := range processColumns {
		if column.DefaultVisible {
			columns = append(columns, column)
		}
	}
	return columns
}

// SortProcesses sorts records in place according to a column.
func SortProcesses(records []ProcessRecord, columnID string, ascending bool) {
	column, ok := ColumnByID(columnID)
	if !ok {
		column, _ = ColumnByID("cpu")
		ascending = false
	}
	sort.SliceStable(records, func(left, right int) bool {
		var comparison int
		if column.SortKind == SortNumber {
			leftValue := column.SortValue(records[left])
			rightValue := column.SortValue(records[right])
			switch {
			case leftValue < rightValue:
				comparison = -1
			case leftValue > rightValue:
				comparison = 1
			}
		} else {
			comparison = strings.Compare(strings.ToLower(column.Value(records[left])), strings.ToLower(column.Value(records[right])))
		}
		if ascending {
			return comparison < 0
		}
		return comparison > 0
	})
}
