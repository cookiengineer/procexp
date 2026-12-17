package remote

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cookiengineer/procexp/models"
)

// Run with PROCEXP_TEST_SSH=cookiengineer@hydratwo go test ./services/remote -run TestIntegration -v
func TestIntegrationRemoteSession(t *testing.T) {
	target := os.Getenv("PROCEXP_TEST_SSH")
	if target == "" {
		t.Skip("PROCEXP_TEST_SSH not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	client, err := Connect(ctx, ConnectOptions{
		Target:   target,
		Interval: 300 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()

	deadline := time.Now().Add(10 * time.Second)
	var snapshot *models.Snapshot
	for time.Now().Before(deadline) {
		snapshot = client.Snapshot()
		if snapshot != nil && len(snapshot.Processes) > 0 && snapshot.SampledAt.After(time.Now().Add(-5*time.Second)) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if snapshot == nil || len(snapshot.Processes) == 0 {
		t.Fatalf("no remote snapshot received")
	}
	t.Logf("target=%s sampled=%s processes=%d", client.Target(), snapshot.SampledAt, len(snapshot.Processes))
	if client.ConnectionError() != nil {
		t.Fatalf("connection error: %v", client.ConnectionError())
	}

	// Find a process owned by the remote user and load details for it.
	var chosen models.ProcessRecord
	found := false
	for _, record := range snapshot.Processes {
		if strings.HasPrefix(record.Name, "probe-linux") || strings.Contains(record.CommandLine, "-agent") {
			chosen = record
			found = true
			break
		}
	}
	if !found {
		for _, record := range snapshot.Processes {
			if record.Name != "" && record.CommandLine != "" {
				chosen = record
				found = true
				break
			}
		}
	}
	if !found {
		t.Fatal("no process to inspect")
	}
	loadCtx, loadCancel := context.WithTimeout(ctx, 10*time.Second)
	defer loadCancel()
	details := client.Load(loadCtx, chosen, nil)
	if details.Identity != chosen.Identity {
		t.Fatalf("details identity = %+v, want %+v", details.Identity, chosen.Identity)
	}
	if details.Summary.Record.Identity != chosen.Identity {
		t.Fatalf("details summary identity = %+v", details.Summary.Record.Identity)
	}
	if details.SecurityError != nil {
		t.Fatalf("security details error: %v", details.SecurityError)
	}
	t.Logf("details pid=%d name=%s threads=%d files=%d securityAvailable=%v",
		chosen.Identity.PID, chosen.Name, len(details.Threads), len(details.Files.Current), details.Security.Available)

	// Verify the history recorder is populated from snapshots.
	if client.SystemHistory() == nil || len(client.SystemHistory().CPUPercent.Samples) == 0 {
		t.Fatal("system history not populated")
	}

	// Spawn a uniquely tagged sleep process on the remote host and exercise
	// suspend, resume, and kill through the agent.
	spawn := exec.Command("ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", target, "sleep 137")
	if err := spawn.Start(); err != nil {
		t.Fatalf("spawn remote sleep: %v", err)
	}
	defer func() { _ = spawn.Process.Kill() }()
	var targetRecord models.ProcessRecord
	foundProcess := false
	waitDeadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(waitDeadline) && !foundProcess {
		latest := client.Snapshot()
		for _, record := range latest.Processes {
			if strings.HasPrefix(record.Name, "sleep") && strings.Contains(record.CommandLine, "137") {
				targetRecord = record
				foundProcess = true
				break
			}
		}
		if !foundProcess {
			time.Sleep(150 * time.Millisecond)
		}
	}
	if !foundProcess {
		t.Fatal("spawned remote sleep process not found")
	}
	if err := client.Suspend(targetRecord.Identity); err != nil {
		t.Fatalf("suspend: %v", err)
	}
	if err := client.Resume(targetRecord.Identity); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if err := client.Kill(targetRecord.Identity); err != nil {
		t.Fatalf("kill: %v", err)
	}
	gone := false
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !gone {
		if _, stillThere := client.Snapshot().Processes[targetRecord.Identity]; !stillThere {
			gone = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !gone {
		t.Fatal("killed remote process still present in snapshot")
	}
	if err := client.Send(targetRecord.Identity, syscall.SIGTERM); err == nil {
		t.Fatal("expected error signalling exited process")
	}
}
