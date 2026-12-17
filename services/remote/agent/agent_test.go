package agent

import (
	"context"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/cookiengineer/procexp/models"
	"github.com/cookiengineer/procexp/services/remote/protocol"
)

func TestAgentPipeRoundTrip(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	toAgentReader, toAgentWriter := io.Pipe()
	fromAgentReader, fromAgentWriter := io.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, toAgentReader, fromAgentWriter, Options{
			Interval:  200 * time.Millisecond,
			BuildHash: "test-build",
			Version:   "test",
			Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
	}()
	defer func() {
		cancel()
		_ = toAgentWriter.Close()
		_ = fromAgentReader.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("agent did not stop")
		}
	}()

	conn := protocol.NewConn(fromAgentReader, toAgentWriter)
	helloMessage, err := conn.Read()
	if err != nil {
		t.Fatalf("read hello: %v", err)
	}
	if helloMessage.Hello == nil || helloMessage.Hello.BuildHash != "test-build" || helloMessage.Hello.ProtocolVersion != protocol.Version {
		t.Fatalf("hello = %+v", helloMessage)
	}
	if err := conn.Write(protocol.Message{Kind: protocol.KindSubscribe, Subscribe: &protocol.Subscribe{IntervalNanos: int64(200 * time.Millisecond)}}); err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	var snapshot *models.Snapshot
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		message, readErr := conn.Read()
		if readErr != nil {
			t.Fatalf("read snapshot: %v", readErr)
		}
		if message.Kind == protocol.KindSnapshot && message.Snapshot != nil {
			snapshot = message.Snapshot
			break
		}
	}
	if snapshot == nil || len(snapshot.Processes) == 0 {
		t.Fatal("no snapshot received from agent")
	}
	identity := models.ProcessIdentity{PID: int32(os.Getpid())}
	record, ok := snapshot.ProcessByPID(identity.PID)
	if !ok {
		t.Fatalf("agent snapshot does not contain test process %d", identity.PID)
	}
	identity = record.Identity

	if err := conn.Write(protocol.Message{
		Kind:      protocol.KindDetailsRequest,
		RequestID: 7,
		DetailsRequest: &protocol.DetailsRequest{
			Identity: identity,
			Record:   record,
		},
	}); err != nil {
		t.Fatalf("write details request: %v", err)
	}
	for {
		message, readErr := conn.Read()
		if readErr != nil {
			t.Fatalf("read details response: %v", readErr)
		}
		if message.Kind == protocol.KindDetailsResponse && message.RequestID == 7 {
			if message.DetailsResponse == nil || message.DetailsResponse.Error != "" {
				t.Fatalf("details response = %+v", message.DetailsResponse)
			}
			decoded := protocol.DecodeDetails(message.DetailsResponse.Details)
			if decoded.Identity != identity || decoded.Summary.Record.Identity != identity {
				t.Fatalf("decoded identity = %+v, want %+v", decoded.Identity, identity)
			}
			break
		}
	}

	// Signal 9 is allowed; a bogus identity must be rejected without killing
	// anything because the agent re-verifies start time first.
	if err := conn.Write(protocol.Message{
		Kind:      protocol.KindActionRequest,
		RequestID: 8,
		ActionRequest: &protocol.ActionRequest{
			Identity: models.ProcessIdentity{PID: identity.PID, StartTimeTicks: identity.StartTimeTicks + 999999},
			Signal:   15,
		},
	}); err != nil {
		t.Fatalf("write action request: %v", err)
	}
	for {
		message, readErr := conn.Read()
		if readErr != nil {
			t.Fatalf("read action response: %v", readErr)
		}
		if message.Kind == protocol.KindActionResponse && message.RequestID == 8 {
			if message.ActionResponse == nil || message.ActionResponse.Error == "" {
				t.Fatalf("expected action identity error, got %+v", message.ActionResponse)
			}
			break
		}
	}
}
