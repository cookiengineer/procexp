package procfs

import (
	"encoding/hex"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/cookiengineer/procexp/models"
)

// SocketRecord is one row from /proc/net/{tcp,tcp6,udp,udp6}. Byte counters
// are filled later by the netlink adapter; procfs itself only provides queues.
type SocketRecord struct {
	Protocol      string
	LocalAddress  string
	RemoteAddress string
	State         string
	UserID        uint32
	Inode         uint64
	ReceiveQueue  uint64
	SendQueue     uint64
	Retransmits   uint64
}

func (r *Reader) ReadSocketTable() ([]SocketRecord, error) {
	files := []struct {
		name     string
		protocol string
	}{
		{"tcp", "tcp"}, {"tcp6", "tcp6"}, {"udp", "udp"}, {"udp6", "udp6"},
	}
	result := make([]SocketRecord, 0)
	for _, file := range files {
		data, err := os.ReadFile(r.path("net", file.name))
		if err != nil {
			continue
		}
		result = append(result, parseSocketTable(string(data), file.protocol)...)
	}
	if data, err := os.ReadFile(r.path("net", "unix")); err == nil {
		result = append(result, parseUnixSocketTable(string(data))...)
	}
	return result, nil
}

func parseSocketTable(text string, protocol string) []SocketRecord {
	result := make([]SocketRecord, 0)
	lines := strings.Split(text, "\n")
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		localAddress, localPort := parseSocketAddress(fields[1])
		remoteAddress, remotePort := parseSocketAddress(fields[2])
		if localPort != "" {
			localAddress = net.JoinHostPort(localAddress, localPort)
		}
		if remotePort != "" {
			remoteAddress = net.JoinHostPort(remoteAddress, remotePort)
		}
		queues := strings.SplitN(fields[4], ":", 2)
		receiveQueue, sendQueue := uint64(0), uint64(0)
		if len(queues) == 2 {
			receiveQueue = models.ParseUint(queues[1])
			sendQueue = models.ParseUint(queues[0])
		}
		result = append(result, SocketRecord{
			Protocol:      protocol,
			LocalAddress:  localAddress,
			RemoteAddress: remoteAddress,
			State:         socketState(fields[3]),
			UserID:        uint32(models.ParseUint(fields[7])),
			Inode:         models.ParseUint(fields[9]),
			ReceiveQueue:  receiveQueue,
			SendQueue:     sendQueue,
			Retransmits:   models.ParseUint(fields[6]),
		})
	}
	return result
}

func parseUnixSocketTable(text string) []SocketRecord {
	result := make([]SocketRecord, 0)
	lines := strings.Split(text, "\n")
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 7 {
			continue
		}
		path := ""
		if len(fields) > 7 {
			path = strings.Join(fields[7:], " ")
		}
		result = append(result, SocketRecord{
			Protocol:     "unix",
			State:        unixSocketState(fields[3], fields[4]),
			LocalAddress: path,
			Inode:        models.ParseUint(fields[6]),
		})
	}
	return result
}

func unixSocketState(flags, socketType string) string {
	state := "unix"
	if strings.Contains(flags, "00010000") {
		state = "unix (listening)"
	}
	if socketType == "0001" {
		state = "unix stream"
	} else if socketType == "0002" {
		state = "unix datagram"
	}
	return state
}

func parseSocketAddress(value string) (string, string) {
	parts := strings.SplitN(value, ":", 2)
	if len(parts) != 2 {
		return value, ""
	}
	addressBytes, err := hex.DecodeString(parts[0])
	if err != nil {
		return parts[0], parts[1]
	}
	if len(addressBytes) == 4 {
		for left, right := 0, 3; left < right; left, right = left+1, right-1 {
			addressBytes[left], addressBytes[right] = addressBytes[right], addressBytes[left]
		}
	}
	if len(addressBytes) == 16 {
		for word := 0; word < 4; word++ {
			start := word * 4
			for left, right := start, start+3; left < right; left, right = left+1, right-1 {
				addressBytes[left], addressBytes[right] = addressBytes[right], addressBytes[left]
			}
		}
	}
	port, _ := strconv.ParseUint(parts[1], 16, 64)
	return net.IP(addressBytes).String(), formatPort(port)
}

func formatPort(port uint64) string {
	return strconv.FormatUint(port, 10)
}

func socketState(code string) string {
	switch strings.ToUpper(code) {
	case "01":
		return "ESTABLISHED"
	case "02":
		return "SYN_SENT"
	case "03":
		return "SYN_RECV"
	case "04":
		return "FIN_WAIT1"
	case "05":
		return "FIN_WAIT2"
	case "06":
		return "TIME_WAIT"
	case "07":
		return "CLOSE"
	case "08":
		return "CLOSE_WAIT"
	case "09":
		return "LAST_ACK"
	case "0A":
		return "LISTEN"
	case "0B":
		return "CLOSING"
	default:
		return code
	}
}
