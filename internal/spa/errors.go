package spa

import (
	"errors"
	"fmt"

	"github.com/efefdev/kapand/internal/model"
)

// Sentinel rejection reasons; Verify wraps exactly one in a *VerifyError.
var (
	ErrMalformed       = errors.New("spa: malformed packet")
	ErrDecrypt         = errors.New("spa: packet does not decrypt")
	ErrUnknownClient   = errors.New("spa: unknown client key")
	ErrStale           = errors.New("spa: timestamp outside the accepted window")
	ErrReplay          = errors.New("spa: replayed packet")
	ErrReplayCacheFull = errors.New("spa: replay cache full")
	ErrNotProtected    = errors.New("spa: port is not protected")
	ErrNotPermitted    = errors.New("spa: port not allowed for this client")
	ErrBindMismatch    = errors.New("spa: bind address does not match source address")
	ErrBindRequired    = errors.New("spa: bind address required")
)

// VerifyError is the error type Verify returns. Client and Port are zero until known.
type VerifyError struct {
	Err    error
	Client string // client name; "" before the key was recognised
	Port   model.PortSpec
	Detail string // human-readable specifics, may be ""
}

func (e *VerifyError) Error() string {
	s := e.Err.Error()
	if e.Detail != "" {
		s += ": " + e.Detail
	}
	if e.Client != "" {
		s += " (client " + e.Client + ")"
	}
	return s
}

func (e *VerifyError) Unwrap() error { return e.Err }

func verr(kind error, format string, args ...any) *VerifyError {
	return &VerifyError{Err: kind, Detail: fmt.Sprintf(format, args...)}
}
