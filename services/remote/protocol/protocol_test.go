package protocol

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/cookiengineer/procexp/models"
)

func TestFramedRoundTrip(t *testing.T) {
	identity := models.ProcessIdentity{PID: 42, StartTimeTicks: 1234}
	snapshot := &models.Snapshot{
		SampledAt: time.Unix(1700000000, 500),
		Processes: map[models.ProcessIdentity]models.ProcessRecord{
			identity: {
				Identity:  identity,
				Name:      "demo",
				StartedAt: time.Unix(1699990000, 0),
			},
		},
		Roots:    []models.ProcessIdentity{identity},
		System:   models.SystemStats{ProcessCount: 1},
		Warnings: []string{"restricted"},
	}
	var buffer bytes.Buffer
	conn := NewConn(&buffer, &buffer)
	if err := conn.Write(Message{Kind: KindSnapshot, Snapshot: snapshot}); err != nil {
		t.Fatalf("write: %v", err)
	}
	decoded, err := conn.Read()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if decoded.Kind != KindSnapshot || decoded.Snapshot == nil {
		t.Fatalf("decoded = %+v", decoded)
	}
	record := decoded.Snapshot.Processes[identity]
	if record.Name != "demo" || !decoded.Snapshot.SampledAt.Equal(snapshot.SampledAt) {
		t.Fatalf("record = %+v", record)
	}
}

func TestDetailsErrorRoundTrip(t *testing.T) {
	original := models.ProcessDetails{
		Identity:     models.ProcessIdentity{PID: 7},
		FilesError:   errors.New("permission denied"),
		ThreadsError: nil,
		Memory:       models.MemoryDetails{Available: true},
	}
	encoded := EncodeDetails(original)
	if encoded.FilesError != "permission denied" || encoded.ThreadsError != "" {
		t.Fatalf("encoded = %+v", encoded)
	}
	decoded := DecodeDetails(encoded)
	if decoded.FilesError == nil || decoded.FilesError.Error() != "permission denied" {
		t.Fatalf("decoded error = %v", decoded.FilesError)
	}
	if decoded.ThreadsError != nil {
		t.Fatalf("threads error = %v", decoded.ThreadsError)
	}
}

func TestDecodeRejectsOversizedFrame(t *testing.T) {
	var buffer bytes.Buffer
	buffer.Write([]byte{0x7f, 0xff, 0xff, 0xff})
	if _, err := Decode(&buffer); err == nil {
		t.Fatal("expected oversized frame error")
	}
}
