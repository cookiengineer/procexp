// Package netlink reads TCP socket counters through SOCK_DIAG. This is the
// unprivileged way to obtain per-socket byte counters; process attribution is
// still done by matching socket inodes to /proc/<pid>/fd.
package netlink

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
)

const (
	netlinkSocketDiag = 4
	sockDiagByFamily  = 20
	nlmsgDone         = 3
	nlmsgError        = 2
	inetDiagInfo      = 2
)

type SocketCounters struct {
	Inode               uint64
	Family              uint8
	State               string
	LocalAddress        string
	RemoteAddress       string
	UserID              uint32
	ReceiveQueue        uint64
	SendQueue           uint64
	BytesReceived       uint64
	BytesSent           uint64
	Retransmits         uint64
	RTTMicroseconds     uint64
	CumulativeAvailable bool
}

// ReadTCP dumps TCP sockets in the current network namespace. IPv4 and IPv6 are
// queried separately because SOCK_DIAG requests are per address family.
func ReadTCP() ([]SocketCounters, error) {
	var result []SocketCounters
	for _, family := range []uint8{syscall.AF_INET, syscall.AF_INET6} {
		sockets, err := readFamily(family)
		if err != nil {
			return result, err
		}
		result = append(result, sockets...)
	}
	return result, nil
}

func readFamily(family uint8) ([]SocketCounters, error) {
	fileDescriptor, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW, netlinkSocketDiag)
	if err != nil {
		return nil, fmt.Errorf("open sock_diag netlink socket: %w", err)
	}
	defer syscall.Close(fileDescriptor)
	_ = syscall.SetsockoptTimeval(fileDescriptor, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 2})
	if err := syscall.Bind(fileDescriptor, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("bind sock_diag netlink socket: %w", err)
	}

	request := make([]byte, 16+56)
	binary.NativeEndian.PutUint32(request[0:4], uint32(len(request)))
	binary.NativeEndian.PutUint16(request[4:6], sockDiagByFamily)
	binary.NativeEndian.PutUint16(request[6:8], syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(request[8:12], 1)
	request[16] = family
	request[17] = syscall.IPPROTO_TCP
	request[18] = 2
	request[19] = 0
	binary.NativeEndian.PutUint32(request[20:24], 0xffffffff)
	copy(request[24:], make([]byte, 48))

	if err := syscall.Sendto(fileDescriptor, request, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("send sock_diag request: %w", err)
	}

	result := make([]SocketCounters, 0)
	buffer := make([]byte, 1<<20)
	for {
		count, _, err := syscall.Recvfrom(fileDescriptor, buffer, 0)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return result, fmt.Errorf("receive sock_diag response: %w", err)
		}
		offset := 0
		for offset+16 <= count {
			messageLength := int(binary.NativeEndian.Uint32(buffer[offset : offset+4]))
			messageType := binary.NativeEndian.Uint16(buffer[offset+4 : offset+6])
			if messageLength < 16 || offset+messageLength > count {
				break
			}
			payload := buffer[offset+16 : offset+messageLength]
			switch messageType {
			case nlmsgDone:
				return result, nil
			case nlmsgError:
				if len(payload) >= 4 {
					code := int32(binary.NativeEndian.Uint32(payload[0:4]))
					if code != 0 {
						return result, fmt.Errorf("sock_diag netlink error %d", -code)
					}
				}
				return result, nil
			case sockDiagByFamily:
				if socket, ok := parseDiagMessage(payload); ok {
					result = append(result, socket)
				}
			}
			offset += align4(messageLength)
		}
		if count == 0 {
			return result, nil
		}
	}
}

func parseDiagMessage(payload []byte) (SocketCounters, bool) {
	if len(payload) < 72 {
		return SocketCounters{}, false
	}
	diag := SocketCounters{
		Family:       payload[0],
		State:        tcpState(payload[1]),
		UserID:       binary.NativeEndian.Uint32(payload[64:68]),
		Inode:        uint64(binary.NativeEndian.Uint32(payload[68:72])),
		ReceiveQueue: uint64(binary.NativeEndian.Uint32(payload[56:60])),
		SendQueue:    uint64(binary.NativeEndian.Uint32(payload[60:64])),
	}
	sourcePort := binary.BigEndian.Uint16(payload[4:6])
	destinationPort := binary.BigEndian.Uint16(payload[6:8])
	diag.LocalAddress = net.JoinHostPort(formatAddress(payload[8:24], diag.Family), fmt.Sprintf("%d", sourcePort))
	diag.RemoteAddress = net.JoinHostPort(formatAddress(payload[24:40], diag.Family), fmt.Sprintf("%d", destinationPort))

	attributes := payload[72:]
	for offset := 0; offset+4 <= len(attributes); {
		attributeLength := int(binary.NativeEndian.Uint16(attributes[offset : offset+2]))
		attributeType := binary.NativeEndian.Uint16(attributes[offset+2 : offset+4])
		if attributeLength < 4 || offset+attributeLength > len(attributes) {
			break
		}
		if attributeType == inetDiagInfo {
			info := attributes[offset+4 : offset+attributeLength]
			if len(info) >= 208 {
				diag.Retransmits = uint64(info[2])
				diag.RTTMicroseconds = uint64(binary.NativeEndian.Uint32(info[68:72]))
				diag.BytesReceived = binary.NativeEndian.Uint64(info[128:136])
				diag.BytesSent = binary.NativeEndian.Uint64(info[200:208])
				diag.CumulativeAvailable = true
			}
		}
		offset += align4(attributeLength)
	}
	return diag, diag.Inode != 0
}

func formatAddress(data []byte, family uint8) string {
	if family == syscall.AF_INET {
		if len(data) < 4 {
			return ""
		}
		return net.IPv4(data[0], data[1], data[2], data[3]).String()
	}
	if len(data) < 16 {
		return ""
	}
	return net.IP(data[:16]).String()
}

func align4(value int) int {
	return (value + 3) &^ 3
}

func tcpState(state uint8) string {
	switch state {
	case 1:
		return "ESTABLISHED"
	case 2:
		return "SYN_SENT"
	case 3:
		return "SYN_RECV"
	case 4:
		return "FIN_WAIT1"
	case 5:
		return "FIN_WAIT2"
	case 6:
		return "TIME_WAIT"
	case 7:
		return "CLOSE"
	case 8:
		return "CLOSE_WAIT"
	case 9:
		return "LAST_ACK"
	case 10:
		return "LISTEN"
	case 11:
		return "CLOSING"
	default:
		return fmt.Sprintf("%d", state)
	}
}
