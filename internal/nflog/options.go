package nflog

import (
	"errors"
	"log/slog"
)

// Options configure Listen.
type Options struct {
	// Group is the NFLOG group number the nftables rule logs to.
	Group uint16
	// MaxPayload is the largest UDP payload accepted; 0 means 1024.
	MaxPayload int
	// Logger receives rate-limited operational messages. nil discards them.
	Logger *slog.Logger
	// OnReady, if set, is called once after the group is bound.
	OnReady func()
}

const defaultMaxPayload = 1024

const maxUDPPayload = 65507

// ErrPermission means binding the NFLOG group was refused; the daemon needs
// CAP_NET_ADMIN (run as root, or grant the capability to the service).
var ErrPermission = errors.New("nflog: permission denied: binding an NFLOG group needs CAP_NET_ADMIN")

func (o Options) maxPayload() (int, error) {
	switch {
	case o.MaxPayload == 0:
		return defaultMaxPayload, nil
	case o.MaxPayload < 0 || o.MaxPayload > maxUDPPayload:
		return 0, errors.New("nflog: MaxPayload out of range")
	}
	return o.MaxPayload, nil
}

func (o Options) logger() *slog.Logger {
	if o.Logger != nil {
		return o.Logger
	}
	return slog.New(slog.DiscardHandler)
}
