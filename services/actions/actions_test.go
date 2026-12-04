package actions

import (
	"errors"
	"os"
	"syscall"
	"testing"

	"github.com/cookiengineer/procexp/adapters/procfs"
	"github.com/cookiengineer/procexp/models"
)

func TestSendRejectsReusedPIDIdentity(t *testing.T) {
	reader, err := procfs.NewReader("/proc")
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	service := New(reader)
	identity := models.ProcessIdentity{PID: int32(os.Getpid()), StartTimeTicks: 1}
	err = service.Send(identity, syscall.SIGCONT)
	if !errors.Is(err, ErrIdentityChanged) {
		t.Fatalf("error = %v, want ErrIdentityChanged", err)
	}
}
