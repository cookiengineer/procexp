package procfs

import (
	"errors"
	"fmt"
	"os"
)

// ErrorKind classifies procfs failures so the UI can decide whether a field is
// missing because of permissions, because the process exited, or because the
// kernel does not support the file.
type ErrorKind uint8

const (
	ErrorUnknown ErrorKind = iota
	ErrorPermission
	ErrorProcessGone
	ErrorMalformed
	ErrorNotSupported
)

type Error struct {
	Op   string
	Path string
	Kind ErrorKind
	Err  error
}

func (e *Error) Error() string {
	if e.Path == "" {
		return fmt.Sprintf("%s: %v", e.Op, e.Err)
	}
	return fmt.Sprintf("%s %s: %v", e.Op, e.Path, e.Err)
}

func (e *Error) Unwrap() error {
	return e.Err
}

func ClassifyError(op, path string, err error) error {
	if err == nil {
		return nil
	}
	kind := ErrorUnknown
	switch {
	case errors.Is(err, os.ErrPermission):
		kind = ErrorPermission
	case errors.Is(err, os.ErrNotExist):
		kind = ErrorProcessGone
	case errors.Is(err, os.ErrInvalid):
		kind = ErrorMalformed
	}
	return &Error{Op: op, Path: path, Kind: kind, Err: err}
}

func IsPermissionDenied(err error) bool {
	var procError *Error
	return errors.As(err, &procError) && procError.Kind == ErrorPermission
}

func IsProcessGone(err error) bool {
	var procError *Error
	return errors.As(err, &procError) && procError.Kind == ErrorProcessGone
}
