// Package network attributes Linux sockets to processes on a best-effort
// basis. Linux has no per-process network byte counter in procfs; socket
// inodes, procfs socket tables, and SOCK_DIAG TCP counters are the closest
// unprivileged sources.
package network

import (
	"sync"
	"time"

	"github.com/cookiengineer/procexp/adapters/netlink"
	"github.com/cookiengineer/procexp/adapters/procfs"
	"github.com/cookiengineer/procexp/models"
)

type socketRecord struct {
	Protocol      string
	State         string
	LocalAddress  string
	RemoteAddress string
	UserID        uint32
	Inode         uint64
	ReceiveQueue  uint64
	SendQueue     uint64
	Retransmits   uint64
	ReceiveBytes  uint64
	SendBytes     uint64
	ReceiveRate   float64
	SendRate      float64
	Cumulative    bool
}

type counterSnapshot struct {
	ReceiveBytes uint64
	SendBytes    uint64
}

type Service struct {
	reader *procfs.Reader

	mutex      sync.RWMutex
	records    map[uint64]socketRecord
	previous   map[uint64]counterSnapshot
	previousAt time.Time
	loaded     bool
}

func NewService(reader *procfs.Reader) *Service {
	return &Service{
		reader:   reader,
		records:  make(map[uint64]socketRecord),
		previous: make(map[uint64]counterSnapshot),
	}
}

// Refresh reloads the procfs socket table and TCP counters. UDP and UNIX
// sockets are listed from procfs but have no cumulative byte counters.
func (s *Service) Refresh() error {
	now := time.Now()
	records := make(map[uint64]socketRecord)
	procRecords, procErr := s.reader.ReadSocketTable()
	for _, record := range procRecords {
		if record.Inode == 0 {
			continue
		}
		records[record.Inode] = socketRecord{
			Protocol:      record.Protocol,
			State:         record.State,
			LocalAddress:  record.LocalAddress,
			RemoteAddress: record.RemoteAddress,
			UserID:        record.UserID,
			Inode:         record.Inode,
			ReceiveQueue:  record.ReceiveQueue,
			SendQueue:     record.SendQueue,
			Retransmits:   record.Retransmits,
		}
	}

	netlinkRecords, netlinkErr := netlink.ReadTCP()
	for _, record := range netlinkRecords {
		if record.Inode == 0 {
			continue
		}
		merged := records[record.Inode]
		merged.Inode = record.Inode
		merged.Protocol = "tcp"
		merged.State = record.State
		merged.LocalAddress = record.LocalAddress
		merged.RemoteAddress = record.RemoteAddress
		merged.UserID = record.UserID
		merged.ReceiveQueue = record.ReceiveQueue
		merged.SendQueue = record.SendQueue
		merged.Retransmits = record.Retransmits
		merged.ReceiveBytes = record.BytesReceived
		merged.SendBytes = record.BytesSent
		merged.Cumulative = record.CumulativeAvailable
		if previous, ok := s.previous[record.Inode]; ok && !s.previousAt.IsZero() {
			elapsed := now.Sub(s.previousAt).Seconds()
			if elapsed > 0 {
				if record.BytesReceived >= previous.ReceiveBytes {
					merged.ReceiveRate = float64(record.BytesReceived-previous.ReceiveBytes) / elapsed
				}
				if record.BytesSent >= previous.SendBytes {
					merged.SendRate = float64(record.BytesSent-previous.SendBytes) / elapsed
				}
			}
		}
		records[record.Inode] = merged
	}

	previous := make(map[uint64]counterSnapshot, len(netlinkRecords))
	for _, record := range netlinkRecords {
		previous[record.Inode] = counterSnapshot{ReceiveBytes: record.BytesReceived, SendBytes: record.BytesSent}
	}

	s.mutex.Lock()
	s.records = records
	s.previous = previous
	s.previousAt = now
	s.loaded = true
	s.mutex.Unlock()

	if netlinkErr != nil && procErr != nil {
		return netlinkErr
	}
	return nil
}

// SocketsForProcess reads the process fd table and joins it with the last
// socket snapshot.
func (s *Service) SocketsForProcess(identity models.ProcessIdentity) ([]models.SocketInfo, error) {
	inodes, err := s.reader.ReadSocketInodes(identity.PID)
	if err != nil {
		return nil, err
	}
	return s.SocketsForInodes(inodes), nil
}

func (s *Service) SocketsForInodes(inodes []uint64) []models.SocketInfo {
	s.mutex.RLock()
	defer s.mutex.RUnlock()
	result := make([]models.SocketInfo, 0, len(inodes))
	seen := make(map[uint64]bool)
	for _, inode := range inodes {
		if seen[inode] {
			continue
		}
		seen[inode] = true
		record, ok := s.records[inode]
		if !ok {
			result = append(result, models.SocketInfo{Inode: inode, Protocol: "unknown"})
			continue
		}
		result = append(result, models.SocketInfo{
			Protocol:              record.Protocol,
			State:                 record.State,
			LocalAddress:          record.LocalAddress,
			RemoteAddress:         record.RemoteAddress,
			Inode:                 record.Inode,
			UserID:                record.UserID,
			ReceiveQueue:          record.ReceiveQueue,
			SendQueue:             record.SendQueue,
			ReceiveBytes:          record.ReceiveBytes,
			SendBytes:             record.SendBytes,
			ReceiveBytesPerSecond: record.ReceiveRate,
			SendBytesPerSecond:    record.SendRate,
			Retransmits:           record.Retransmits,
			ReceiveRateAvailable:  record.Cumulative,
			SendRateAvailable:     record.Cumulative,
		})
	}
	return result
}

// TotalsForInodes sums cumulative TCP counters for the given socket inodes.
func (s *Service) TotalsForInodes(inodes []uint64) (receive, send uint64, available bool) {
	s.mutex.RLock()
	defer s.mutex.RUnlock()
	for _, inode := range inodes {
		record, ok := s.records[inode]
		if !ok || !record.Cumulative {
			continue
		}
		receive += record.ReceiveBytes
		send += record.SendBytes
		available = true
	}
	return receive, send, available
}

func (s *Service) Loaded() bool {
	s.mutex.RLock()
	defer s.mutex.RUnlock()
	return s.loaded
}
