package protocol

import (
	"errors"

	"github.com/cookiengineer/procexp/models"
)

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func errorFromString(message string) error {
	if message == "" {
		return nil
	}
	return errors.New(message)
}

// EncodeDetails converts the local detail model into the wire form.
func EncodeDetails(details models.ProcessDetails) WireDetails {
	return WireDetails{
		Identity:         details.Identity,
		Summary:          details.Summary,
		Threads:          details.Threads,
		Files:            details.Files,
		Libraries:        details.Libraries,
		Environment:      details.Environment,
		Sockets:          details.Sockets,
		Security:         details.Security,
		Memory:           details.Memory,
		ThreadsError:     errorString(details.ThreadsError),
		FilesError:       errorString(details.FilesError),
		LibrariesError:   errorString(details.LibrariesError),
		EnvironmentError: errorString(details.EnvironmentError),
		SocketsError:     errorString(details.SocketsError),
		SecurityError:    errorString(details.SecurityError),
		MemoryError:      errorString(details.MemoryError),
	}
}

// DecodeDetails converts the wire form back into the local detail model.
func DecodeDetails(details WireDetails) models.ProcessDetails {
	return models.ProcessDetails{
		Identity:         details.Identity,
		Summary:          details.Summary,
		Threads:          details.Threads,
		Files:            details.Files,
		Libraries:        details.Libraries,
		Environment:      details.Environment,
		Sockets:          details.Sockets,
		Security:         details.Security,
		Memory:           details.Memory,
		ThreadsError:     errorFromString(details.ThreadsError),
		FilesError:       errorFromString(details.FilesError),
		LibrariesError:   errorFromString(details.LibrariesError),
		EnvironmentError: errorFromString(details.EnvironmentError),
		SocketsError:     errorFromString(details.SocketsError),
		SecurityError:    errorFromString(details.SecurityError),
		MemoryError:      errorFromString(details.MemoryError),
	}
}
