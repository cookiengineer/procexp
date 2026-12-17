// Package protocol defines the framed wire format spoken between the procexp
// GUI and the remote procexp-probe agent over an SSH exec channel.
package protocol

import (
	"encoding/binary"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/cookiengineer/procexp/models"
)

// Version is bumped whenever the wire schema changes. The build hash is used
// as an additional check so a stale uploaded probe is never reused.
const Version = 1

// MaxFrameSize bounds a single protocol message to protect both sides from
// malformed or hostile lengths.
const MaxFrameSize = 128 << 20

const (
	KindHello           = "hello"
	KindSubscribe       = "subscribe"
	KindSnapshot        = "snapshot"
	KindRefresh         = "refresh"
	KindDetailsRequest  = "details-request"
	KindDetailsResponse = "details-response"
	KindActionRequest   = "action-request"
	KindActionResponse  = "action-response"
)

// Hello identifies the agent build and protocol.
type Hello struct {
	ProtocolVersion int
	BuildHash       string
	AgentVersion    string
	OS              string
	Arch            string
}

type Subscribe struct {
	IntervalNanos int64
}

type Refresh struct{}

type DetailsRequest struct {
	Identity  models.ProcessIdentity
	Record    models.ProcessRecord
	Parent    *models.ProcessRecord
	HasParent bool
}

type DetailsResponse struct {
	Details WireDetails
	Error   string
}

type ActionRequest struct {
	Identity models.ProcessIdentity
	Signal   int
}

type ActionResponse struct {
	Error string
}

// WireDetails mirrors models.ProcessDetails with error interfaces converted to
// strings, because gob cannot reliably encode interface-typed error values.
type WireDetails struct {
	Identity    models.ProcessIdentity
	Summary     models.ProcessSummary
	Threads     []models.ThreadInfo
	Files       models.FileHistory
	Libraries   models.LibraryGraph
	Environment models.EnvironmentDetails
	Sockets     []models.SocketInfo
	Security    models.SecurityDetails
	Memory      models.MemoryDetails

	ThreadsError     string
	FilesError       string
	LibrariesError   string
	EnvironmentError string
	SocketsError     string
	SecurityError    string
	MemoryError      string
}

// Message is the single envelope type for every frame.
type Message struct {
	Kind            string
	RequestID       uint64
	Hello           *Hello
	Subscribe       *Subscribe
	Refresh         *Refresh
	Snapshot        *models.Snapshot
	DetailsRequest  *DetailsRequest
	DetailsResponse *DetailsResponse
	ActionRequest   *ActionRequest
	ActionResponse  *ActionResponse
}

// Encode writes one length-prefixed gob message.
func Encode(writer io.Writer, message Message) error {
	var payload byteBuffer
	if err := gob.NewEncoder(&payload).Encode(&message); err != nil {
		return fmt.Errorf("encode message: %w", err)
	}
	if payload.Len() > MaxFrameSize {
		return fmt.Errorf("message too large: %d bytes", payload.Len())
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(payload.Len()))
	if _, err := writer.Write(header[:]); err != nil {
		return err
	}
	_, err := writer.Write(payload.Bytes())
	return err
}

// Decode reads one length-prefixed gob message.
func Decode(reader io.Reader) (Message, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return Message{}, err
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 {
		return Message{}, errors.New("empty protocol frame")
	}
	if length > MaxFrameSize {
		return Message{}, fmt.Errorf("protocol frame too large: %d bytes", length)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return Message{}, err
	}
	var message Message
	if err := gob.NewDecoder(&byteReader{data: payload}).Decode(&message); err != nil {
		return Message{}, fmt.Errorf("decode message: %w", err)
	}
	return message, nil
}

// Conn wraps a byte stream with thread-safe message writes.
type Conn struct {
	reader io.Reader
	writer io.Writer
	mu     sync.Mutex
}

func NewConn(reader io.Reader, writer io.Writer) *Conn {
	return &Conn{reader: reader, writer: writer}
}

func (c *Conn) Write(message Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Encode(c.writer, message)
}

func (c *Conn) Read() (Message, error) {
	return Decode(c.reader)
}

// byteBuffer and byteReader avoid copying through bytes.Buffer's extra helpers.
type byteBuffer struct {
	data []byte
}

func (b *byteBuffer) Write(p []byte) (int, error) {
	b.data = append(b.data, p...)
	return len(p), nil
}

func (b *byteBuffer) Bytes() []byte { return b.data }
func (b *byteBuffer) Len() int      { return len(b.data) }

type byteReader struct {
	data []byte
	pos  int
}

func (r *byteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}
