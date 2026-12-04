package models

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// FormatBytes renders a byte count using binary units.
func FormatBytes(value uint64) string {
	if value == 0 {
		return "0 B"
	}
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}
	number := float64(value)
	unit := 0
	for number >= 1024 && unit < len(units)-1 {
		number /= 1024
		unit++
	}
	if unit == 0 {
		return fmt.Sprintf("%d B", value)
	}
	if number >= 100 {
		return fmt.Sprintf("%.0f %s", number, units[unit])
	}
	if number >= 10 {
		return fmt.Sprintf("%.1f %s", number, units[unit])
	}
	return fmt.Sprintf("%.2f %s", number, units[unit])
}

// FormatBytesPerSecond renders a rate.
func FormatBytesPerSecond(value float64) string {
	if value <= 0 {
		return ""
	}
	return FormatBytes(uint64(value)) + "/s"
}

// FormatPercent renders a percentage with a single decimal place.
func FormatPercent(value float64) string {
	if value <= 0 {
		return ""
	}
	return fmt.Sprintf("%.1f", value)
}

// FormatDuration renders a duration compactly, e.g. "2d 03h 04m".
func FormatDuration(duration time.Duration) string {
	if duration <= 0 {
		return ""
	}
	days := int64(duration / (24 * time.Hour))
	duration -= time.Duration(days) * 24 * time.Hour
	hours := int64(duration / time.Hour)
	duration -= time.Duration(hours) * time.Hour
	minutes := int64(duration / time.Minute)
	seconds := int64((duration - time.Duration(minutes)*time.Minute) / time.Second)

	switch {
	case days > 0:
		return fmt.Sprintf("%dd %02dh %02dm", days, hours, minutes)
	case hours > 0:
		return fmt.Sprintf("%dh %02dm %02ds", hours, minutes, seconds)
	case minutes > 0:
		return fmt.Sprintf("%dm %02ds", minutes, seconds)
	default:
		return fmt.Sprintf("%ds", seconds)
	}
}

// FormatDurationShort renders CPU time without seconds noise for larger spans.
func FormatDurationShort(duration time.Duration) string {
	if duration <= 0 {
		return "0s"
	}
	if duration < time.Minute {
		return fmt.Sprintf("%.1fs", duration.Seconds())
	}
	return FormatDuration(duration)
}

// FormatAddress renders a hexadecimal address.
func FormatAddress(value uint64) string {
	return fmt.Sprintf("0x%x", value)
}

// SanitizeDisplay makes untrusted procfs text safe to display. Control
// characters are escaped rather than passed to the toolkit. GTK labels are
// always populated with plain text, never markup.
func SanitizeDisplay(value string) string {
	var builder strings.Builder
	for _, character := range value {
		switch {
		case character == '\t':
			builder.WriteString("\\t")
		case character < 0x20 || character == 0x7f:
			builder.WriteString("\\x")
			builder.WriteString(strconv.FormatInt(int64(character), 16))
		default:
			builder.WriteRune(character)
		}
	}
	return builder.String()
}

// ParseUint parses a procfs unsigned decimal field.
func ParseUint(value string) uint64 {
	parsed, _ := strconv.ParseUint(value, 10, 64)
	return parsed
}

// ParseInt parses a procfs signed decimal field.
func ParseInt(value string) int64 {
	parsed, _ := strconv.ParseInt(value, 10, 64)
	return parsed
}

// FormatMebibytes renders a byte count in MiB. Memory charts use this so the
// axis and the current-value readout share one explicit unit.
func FormatMebibytes(value uint64) string {
	return fmt.Sprintf("%.1f MiB", float64(value)/(1024*1024))
}

// FormatBytesPerSecondOrZero is the chart-friendly variant of
// FormatBytesPerSecond that renders an explicit zero instead of an empty
// string.
func FormatBytesPerSecondOrZero(value float64) string {
	if value <= 0 {
		return "0 B/s"
	}
	return FormatBytesPerSecond(value)
}

// FormatBitRate renders a byte rate as a network bit rate.
func FormatBitRate(bytesPerSecond float64) string {
	if bytesPerSecond <= 0 {
		return "0 bit/s"
	}
	bits := bytesPerSecond * 8
	switch {
	case bits >= 1e9:
		return fmt.Sprintf("%.2f Gbit/s", bits/1e9)
	case bits >= 1e6:
		return fmt.Sprintf("%.2f Mbit/s", bits/1e6)
	case bits >= 1e3:
		return fmt.Sprintf("%.1f Kbit/s", bits/1e3)
	default:
		return fmt.Sprintf("%.0f bit/s", bits)
	}
}

// FormatNetworkRates renders the two network series for a chart readout.
func FormatNetworkRates(receiveBytesPerSecond, sendBytesPerSecond float64) string {
	return fmt.Sprintf("RX %s · TX %s", FormatBitRate(receiveBytesPerSecond), FormatBitRate(sendBytesPerSecond))
}

// FormatDiskRates renders the two disk series for a chart readout.
func FormatDiskRates(readBytesPerSecond, writeBytesPerSecond float64) string {
	return fmt.Sprintf("R %s · W %s", FormatBytesPerSecondOrZero(readBytesPerSecond), FormatBytesPerSecondOrZero(writeBytesPerSecond))
}
