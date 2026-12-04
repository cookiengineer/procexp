package models

import (
	"strings"
	"testing"
	"time"
)

func TestHistorySeriesKeepsCapacity(t *testing.T) {
	series := NewHistorySeries(3)
	base := time.Unix(100, 0)
	for index := 0; index < 5; index++ {
		series.Append(base.Add(time.Duration(index)*time.Second), float32(index))
	}
	if len(series.Samples) != 3 {
		t.Fatalf("samples = %d", len(series.Samples))
	}
	values := series.Values()
	if len(values) != 3 || values[0] != 2 || values[2] != 4 {
		t.Fatalf("values = %v", values)
	}
}

func TestFormatBytes(t *testing.T) {
	cases := map[uint64]string{
		0:         "0 B",
		1024:      "1.00 KiB",
		1536:      "1.50 KiB",
		10 << 20:  "10.0 MiB",
		200 << 20: "200 MiB",
	}
	for input, expected := range cases {
		if actual := FormatBytes(input); actual != expected {
			t.Errorf("FormatBytes(%d) = %q, want %q", input, actual, expected)
		}
	}
}

func TestSanitizeDisplayEscapesControls(t *testing.T) {
	actual := SanitizeDisplay("a\tb\x01c")
	if strings.ContainsRune(actual, '\x01') || strings.ContainsRune(actual, '\t') {
		t.Fatalf("control characters survived: %q", actual)
	}
}

func TestSortProcesses(t *testing.T) {
	records := []ProcessRecord{
		{Identity: ProcessIdentity{PID: 10}, Name: "beta", CPU: CPUUsage{Percent: 1}},
		{Identity: ProcessIdentity{PID: 20}, Name: "alpha", CPU: CPUUsage{Percent: 30}},
		{Identity: ProcessIdentity{PID: 30}, Name: "gamma", CPU: CPUUsage{Percent: 20}},
	}
	SortProcesses(records, "cpu", false)
	if records[0].Identity.PID != 20 || records[2].Identity.PID != 10 {
		t.Fatalf("CPU sort = %+v", records)
	}
	SortProcesses(records, "name", true)
	if records[0].Name != "alpha" || records[2].Name != "gamma" {
		t.Fatalf("name sort = %+v", records)
	}
}

func TestChartUnitFormatting(t *testing.T) {
	if got := FormatMebibytes(94 * 1024 * 1024); got != "94.0 MiB" {
		t.Fatalf("FormatMebibytes = %q", got)
	}
	if got := FormatBitRate(192500); got != "1.54 Mbit/s" {
		t.Fatalf("FormatBitRate = %q", got)
	}
	if got := FormatDiskRates(1024*1024, 0); got != "R 1.00 MiB/s · W 0 B/s" {
		t.Fatalf("FormatDiskRates = %q", got)
	}
	if got := FormatNetworkRates(192500, 7112.5); got != "RX 1.54 Mbit/s · TX 56.9 Kbit/s" {
		t.Fatalf("FormatNetworkRates = %q", got)
	}
}
