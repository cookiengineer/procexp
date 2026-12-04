// Package actions provides safe process-control operations. Every operation
// re-reads the process start time first so that a reused PID is never signalled.
package actions

import (
	"fmt"
	"syscall"

	"github.com/cookiengineer/procexp/adapters/procfs"
	"github.com/cookiengineer/procexp/models"
)

type Service struct {
	reader *procfs.Reader
}

func New(reader *procfs.Reader) *Service {
	return &Service{reader: reader}
}

var ErrIdentityChanged = fmt.Errorf("process identity changed or process exited")

func (s *Service) Send(identity models.ProcessIdentity, signal syscall.Signal) error {
	stat, err := s.reader.ReadProcessStat(identity.PID)
	if err != nil {
		return fmt.Errorf("verify process: %w", err)
	}
	if stat.Identity != identity {
		return ErrIdentityChanged
	}
	if err := syscall.Kill(int(identity.PID), signal); err != nil {
		return fmt.Errorf("signal %s: %w", signalName(signal), err)
	}
	return nil
}

func (s *Service) Terminate(identity models.ProcessIdentity) error {
	return s.Send(identity, syscall.SIGTERM)
}

func (s *Service) Kill(identity models.ProcessIdentity) error {
	return s.Send(identity, syscall.SIGKILL)
}

func (s *Service) Suspend(identity models.ProcessIdentity) error {
	return s.Send(identity, syscall.SIGSTOP)
}

func (s *Service) Resume(identity models.ProcessIdentity) error {
	return s.Send(identity, syscall.SIGCONT)
}

func signalName(signal syscall.Signal) string {
	switch signal {
	case syscall.SIGTERM:
		return "SIGTERM"
	case syscall.SIGKILL:
		return "SIGKILL"
	case syscall.SIGSTOP:
		return "SIGSTOP"
	case syscall.SIGCONT:
		return "SIGCONT"
	default:
		return fmt.Sprintf("%d", signal)
	}
}
