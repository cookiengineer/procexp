package remote

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cookiengineer/procexp/models"
	"github.com/cookiengineer/procexp/services/history"
	"github.com/cookiengineer/procexp/services/remote/protocol"
)

type ConnectOptions struct {
	Target       string
	User         string
	Port         string
	IdentityFile string
	KnownHosts   string
	Interval     time.Duration
	Prompter     Prompter
	Logger       *slog.Logger
	Version      string
}

// Connect establishes an SSH connection, starts (or reuses) the remote probe,
// and returns a Client implementing the UI source interfaces.
func Connect(ctx context.Context, options ConnectOptions) (*Client, error) {
	config := DefaultSSHConfig()
	config.Prompter = options.Prompter
	config.IdentityFile = options.IdentityFile
	config.KnownHosts = options.KnownHosts
	config.User = options.User
	config.Port = options.Port
	if options.Target != "" {
		if err := config.ApplyTarget(options.Target); err != nil {
			return nil, err
		}
	}
	if config.User == "" {
		return nil, errors.New("missing SSH username")
	}
	logger := ensureLogging(options.Logger)
	transport, err := connectSSH(ctx, config)
	if err != nil {
		return nil, err
	}
	interval := options.Interval
	if interval <= 0 {
		interval = time.Second
	}
	client, err := deployAndStartAgent(ctx, transport, config, interval, logger)
	if err != nil {
		_ = transport.Close()
		return nil, err
	}
	return client, nil
}

type Client struct {
	conn           *protocol.Conn
	stream         *sshStream
	closer         io.Closer
	logger         *slog.Logger
	target         string
	interval       time.Duration
	executablePath string
	hello          protocol.Hello

	latest       atomic.Pointer[models.Snapshot]
	recorder     *history.Recorder
	lastReceived atomic.Int64
	lastSeen     map[models.ProcessIdentity]time.Time

	closeOnce     sync.Once
	intentional   atomic.Bool
	closedCh      chan struct{}
	errorMu       sync.RWMutex
	connectionErr error

	pendingMu sync.Mutex
	pending   map[uint64]chan protocol.Message
	nextID    atomic.Uint64
}

func newClient(closer io.Closer, stream *sshStream, conn *protocol.Conn, hello protocol.Hello, executablePath, target string, interval time.Duration, logger *slog.Logger) (*Client, error) {
	if hello.ProtocolVersion != protocol.Version {
		return nil, fmt.Errorf("remote probe protocol version %d does not match %d", hello.ProtocolVersion, protocol.Version)
	}
	if interval <= 0 {
		interval = time.Second
	}
	client := &Client{
		conn:           conn,
		stream:         stream,
		closer:         closer,
		logger:         ensureLogging(logger),
		target:         target,
		interval:       interval,
		executablePath: executablePath,
		hello:          hello,
		recorder:       history.New(180),
		lastSeen:       make(map[models.ProcessIdentity]time.Time),
		closedCh:       make(chan struct{}),
		pending:        make(map[uint64]chan protocol.Message),
	}
	empty := &models.Snapshot{SampledAt: time.Now(), Processes: map[models.ProcessIdentity]models.ProcessRecord{}}
	client.latest.Store(empty)
	if err := conn.Write(protocol.Message{
		Kind:      protocol.KindSubscribe,
		Subscribe: &protocol.Subscribe{IntervalNanos: int64(interval)},
	}); err != nil {
		_ = stream.Close()
		_ = closer.Close()
		return nil, fmt.Errorf("subscribe to remote probe: %w", err)
	}
	go client.readLoop()
	return client, nil
}

func (c *Client) Target() string { return c.target }

func (c *Client) readLoop() {
	for {
		message, err := c.conn.Read()
		if err != nil {
			if c.intentional.Load() {
				c.shutdown(nil)
				return
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				err = errors.New("remote probe connection closed")
			}
			if c.stream != nil {
				_ = c.stream.Close()
			}
			if c.closer != nil {
				_ = c.closer.Close()
			}
			c.shutdown(err)
			return
		}
		switch message.Kind {
		case protocol.KindSnapshot:
			if message.Snapshot != nil {
				c.acceptSnapshot(message.Snapshot)
			}
		case protocol.KindDetailsResponse, protocol.KindActionResponse:
			c.pendingMu.Lock()
			channel, ok := c.pending[message.RequestID]
			if ok {
				delete(c.pending, message.RequestID)
			}
			c.pendingMu.Unlock()
			if ok {
				select {
				case channel <- message:
				default:
				}
			}
		}
	}
}

func (c *Client) acceptSnapshot(snapshot *models.Snapshot) {
	if snapshot.Processes == nil {
		snapshot.Processes = map[models.ProcessIdentity]models.ProcessRecord{}
	}
	if snapshot.SampledAt.IsZero() {
		snapshot.SampledAt = time.Now()
	}
	c.latest.Store(snapshot)
	c.lastReceived.Store(time.Now().UnixNano())
	sampledAt := snapshot.SampledAt
	for identity := range snapshot.Processes {
		c.lastSeen[identity] = sampledAt
	}
	c.recorder.Append(sampledAt, snapshot.Processes, snapshot.System)
	c.recorder.Prune(snapshot.Processes, c.lastSeen, sampledAt, 10*time.Second)
	for identity, seen := range c.lastSeen {
		if _, ok := snapshot.Processes[identity]; !ok && sampledAt.Sub(seen) > 10*time.Second {
			delete(c.lastSeen, identity)
		}
	}
}

func (c *Client) shutdown(err error) {
	if err != nil {
		c.errorMu.Lock()
		if c.connectionErr == nil {
			c.connectionErr = err
		}
		c.errorMu.Unlock()
	}
	c.closeOnce.Do(func() { close(c.closedCh) })
}

func (c *Client) ConnectionError() error {
	c.errorMu.RLock()
	defer c.errorMu.RUnlock()
	return c.connectionErr
}

func (c *Client) LastReceived() time.Time {
	value := c.lastReceived.Load()
	if value == 0 {
		return time.Time{}
	}
	return time.Unix(0, value)
}

func (c *Client) Snapshot() *models.Snapshot {
	return c.latest.Load()
}

func (c *Client) History(identity models.ProcessIdentity) *models.ProcessHistory {
	return c.recorder.History(identity)
}

func (c *Client) SystemHistory() *models.SystemHistory {
	return c.recorder.SystemHistory()
}

func (c *Client) SampleOnce() {
	_ = c.conn.Write(protocol.Message{Kind: protocol.KindRefresh, Refresh: &protocol.Refresh{}})
}

func (c *Client) request(ctx context.Context, message protocol.Message) (protocol.Message, error) {
	id := c.nextID.Add(1)
	message.RequestID = id
	responseCh := make(chan protocol.Message, 1)
	c.pendingMu.Lock()
	select {
	case <-c.closedCh:
		c.pendingMu.Unlock()
		return protocol.Message{}, c.closedError()
	default:
		c.pending[id] = responseCh
	}
	c.pendingMu.Unlock()
	if err := c.conn.Write(message); err != nil {
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return protocol.Message{}, fmt.Errorf("write remote request: %w", err)
	}
	select {
	case <-ctx.Done():
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return protocol.Message{}, ctx.Err()
	case <-c.closedCh:
		return protocol.Message{}, c.closedError()
	case response := <-responseCh:
		return response, nil
	}
}

func (c *Client) closedError() error {
	c.errorMu.RLock()
	defer c.errorMu.RUnlock()
	if c.connectionErr != nil {
		return c.connectionErr
	}
	return errors.New("remote connection closed")
}

func (c *Client) Load(ctx context.Context, record models.ProcessRecord, parent *models.ProcessRecord) models.ProcessDetails {
	request := protocol.DetailsRequest{
		Identity:  record.Identity,
		Record:    record,
		Parent:    parent,
		HasParent: parent != nil,
	}
	response, err := c.request(ctx, protocol.Message{
		Kind:           protocol.KindDetailsRequest,
		DetailsRequest: &request,
	})
	if err != nil {
		return failedDetails(record, err)
	}
	if response.DetailsResponse == nil {
		return failedDetails(record, errors.New("empty details response"))
	}
	if response.DetailsResponse.Error != "" {
		return failedDetails(record, errors.New(response.DetailsResponse.Error))
	}
	details := protocol.DecodeDetails(response.DetailsResponse.Details)
	if details.Identity.PID == 0 {
		details.Identity = record.Identity
	}
	return details
}

func failedDetails(record models.ProcessRecord, err error) models.ProcessDetails {
	result := models.ProcessDetails{
		Identity:         record.Identity,
		Summary:          models.ProcessSummary{Record: record},
		ThreadsError:     err,
		FilesError:       err,
		LibrariesError:   err,
		EnvironmentError: err,
		SocketsError:     err,
		SecurityError:    err,
		MemoryError:      err,
	}
	result.Files = models.FileHistory{Reason: err.Error()}
	result.Libraries = models.LibraryGraph{Reason: err.Error()}
	result.Environment = models.EnvironmentDetails{Reason: err.Error()}
	result.Memory = models.MemoryDetails{Reason: err.Error()}
	result.Security = models.SecurityDetails{Reason: err.Error()}
	return result
}

func (c *Client) Send(identity models.ProcessIdentity, signal syscall.Signal) error {
	request := protocol.ActionRequest{Identity: identity, Signal: int(signal)}
	response, err := c.request(context.Background(), protocol.Message{
		Kind:          protocol.KindActionRequest,
		ActionRequest: &request,
	})
	if err != nil {
		return err
	}
	if response.ActionResponse == nil {
		return errors.New("empty action response")
	}
	if response.ActionResponse.Error != "" {
		return errors.New(response.ActionResponse.Error)
	}
	return nil
}

func (c *Client) Terminate(identity models.ProcessIdentity) error {
	return c.Send(identity, syscall.SIGTERM)
}

func (c *Client) Kill(identity models.ProcessIdentity) error {
	return c.Send(identity, syscall.SIGKILL)
}

func (c *Client) Suspend(identity models.ProcessIdentity) error {
	return c.Send(identity, syscall.SIGSTOP)
}

func (c *Client) Resume(identity models.ProcessIdentity) error {
	return c.Send(identity, syscall.SIGCONT)
}

// Close terminates the remote probe session and the SSH connection.
func (c *Client) Close() error {
	c.intentional.Store(true)
	var err error
	if c.stream != nil {
		err = c.stream.Close()
	}
	if c.closer != nil {
		if closeErr := c.closer.Close(); err == nil {
			err = closeErr
		}
	}
	c.shutdown(nil)
	return err
}
