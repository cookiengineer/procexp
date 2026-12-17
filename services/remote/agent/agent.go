// Package agent implements the remote probe side of the procexp protocol. It
// reuses the local procfs, monitor, details, network, and action services.
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/cookiengineer/procexp/adapters/elf"
	"github.com/cookiengineer/procexp/adapters/procfs"
	"github.com/cookiengineer/procexp/services/actions"
	"github.com/cookiengineer/procexp/services/details"
	"github.com/cookiengineer/procexp/services/filehistory"
	"github.com/cookiengineer/procexp/services/monitor"
	"github.com/cookiengineer/procexp/services/network"
	"github.com/cookiengineer/procexp/services/remote/protocol"
)

type Options struct {
	Interval  time.Duration
	BuildHash string
	Version   string
	Logger    *slog.Logger
}

// Run speaks the agent protocol on r and w until the stream closes or ctx is
// cancelled. It always writes protocol frames to w and logs only to Logger.
func Run(ctx context.Context, r io.Reader, w io.Writer, options Options) error {
	if options.Interval <= 0 {
		options.Interval = time.Second
	}
	if options.Logger == nil {
		options.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if options.BuildHash == "" {
		options.BuildHash = ExecutableHash()
	}
	reader, err := procfs.NewReader("/proc")
	if err != nil {
		return fmt.Errorf("open procfs: %w", err)
	}
	config := monitor.DefaultConfig()
	config.Interval = options.Interval
	networkService := network.NewService(reader)
	fileTracker := filehistory.NewTracker()
	sampler := monitor.New(config, reader, networkService, fileTracker, options.Logger)
	elfReader := elf.NewReader()
	detailService := details.NewService(reader, elfReader, fileTracker, networkService)
	actionService := actions.New(reader)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	conn := protocol.NewConn(r, w)

	hello := protocol.Hello{
		ProtocolVersion: protocol.Version,
		BuildHash:       options.BuildHash,
		AgentVersion:    options.Version,
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
	}
	if err := conn.Write(protocol.Message{Kind: protocol.KindHello, Hello: &hello}); err != nil {
		return fmt.Errorf("write hello: %w", err)
	}

	var wg sync.WaitGroup
	intervalUpdates := make(chan time.Duration, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		sampleLoop(runCtx, conn, sampler, options.Interval, intervalUpdates, cancel, options.Logger)
	}()

	detailsSemaphore := make(chan struct{}, 4)
	for {
		message, readErr := conn.Read()
		if readErr != nil {
			cancel()
			wg.Wait()
			if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
				return nil
			}
			return readErr
		}
		switch message.Kind {
		case protocol.KindSubscribe:
			if message.Subscribe != nil && message.Subscribe.IntervalNanos > 0 {
				interval := time.Duration(message.Subscribe.IntervalNanos)
				if interval < 100*time.Millisecond {
					interval = 100 * time.Millisecond
				}
				select {
				case intervalUpdates <- interval:
				default:
					<-intervalUpdates
					intervalUpdates <- interval
				}
			}
		case protocol.KindRefresh:
			sampler.SampleOnce()
			snapshot := sampler.Snapshot()
			if err := conn.Write(protocol.Message{Kind: protocol.KindSnapshot, Snapshot: snapshot}); err != nil {
				options.Logger.Debug("agent snapshot write failed", "error", err)
			}
		case protocol.KindDetailsRequest:
			request := message.DetailsRequest
			if request == nil {
				continue
			}
			wg.Add(1)
			go func(id uint64, req protocol.DetailsRequest) {
				defer wg.Done()
				select {
				case detailsSemaphore <- struct{}{}:
					defer func() { <-detailsSemaphore }()
				case <-runCtx.Done():
					return
				}
				loaded := detailService.Load(runCtx, req.Record, req.Parent)
				response := protocol.DetailsResponse{Details: protocol.EncodeDetails(loaded)}
				if err := conn.Write(protocol.Message{
					Kind:            protocol.KindDetailsResponse,
					RequestID:       id,
					DetailsResponse: &response,
				}); err != nil {
					options.Logger.Debug("agent details write failed", "error", err)
				}
			}(message.RequestID, *request)
		case protocol.KindActionRequest:
			request := message.ActionRequest
			if request == nil {
				continue
			}
			wg.Add(1)
			go func(id uint64, req protocol.ActionRequest) {
				defer wg.Done()
				signal, ok := allowedSignal(req.Signal)
				var response protocol.ActionResponse
				if !ok {
					response.Error = fmt.Sprintf("signal %d is not allowed", req.Signal)
				} else if err := actionService.Send(req.Identity, signal); err != nil {
					response.Error = err.Error()
				}
				if err := conn.Write(protocol.Message{
					Kind:           protocol.KindActionResponse,
					RequestID:      id,
					ActionResponse: &response,
				}); err != nil {
					options.Logger.Debug("agent action write failed", "error", err)
				}
			}(message.RequestID, *request)
		}
	}
}

func sampleLoop(ctx context.Context, conn *protocol.Conn, sampler *monitor.Monitor, interval time.Duration, intervalUpdates <-chan time.Duration, cancel context.CancelFunc, logger *slog.Logger) {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case next := <-intervalUpdates:
			interval = next
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(interval)
		case <-timer.C:
			sampler.SampleOnce()
			snapshot := sampler.Snapshot()
			if err := conn.Write(protocol.Message{Kind: protocol.KindSnapshot, Snapshot: snapshot}); err != nil {
				logger.Debug("agent snapshot write failed", "error", err)
				cancel()
				return
			}
			timer.Reset(interval)
		}
	}
}

func allowedSignal(value int) (syscall.Signal, bool) {
	switch syscall.Signal(value) {
	case syscall.SIGTERM, syscall.SIGKILL, syscall.SIGSTOP, syscall.SIGCONT:
		return syscall.Signal(value), true
	default:
		return 0, false
	}
}

// ExecutableHash returns the SHA-256 of the running probe executable. The
// client uses this value to verify that an uploaded probe matches its build.
func ExecutableHash() string {
	executable, err := os.Executable()
	if err != nil {
		return ""
	}
	file, err := os.Open(executable)
	if err != nil {
		return ""
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return ""
	}
	return hex.EncodeToString(hash.Sum(nil))
}
