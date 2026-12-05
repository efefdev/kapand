// Package ipc is the local control channel between the kapand daemon and the kapan CLI/TUI.
// It runs over a Unix socket (default /run/kapand/kapand.sock, mode 0660); anyone who can connect may issue every operation.
//
// # Wire protocol (version 1)
//
// Each message is one JSON object on a single line ending in a newline. Client lines are at most 64 KiB,
// at most 32 connections are served at once (at most 16 of them subscribed) and a connection that is not
// subscribed and silent for 30 s is closed; exceeding a line or connection limit yields an error response and a
// close, exceeding the subscriber limit an error response only. Unknown request fields are ignored; an unknown "op" is an error.
// Every request gets exactly one response, in order, and the connection stays usable after an error:
//
//	{"v":1, "ok":true,  ...op specific fields}
//	{"v":1, "ok":false, "error":"message"}
//
// Operations ("addr" is an IP literal, "port" is "tcp/22" or "udp/53"; a bare "22" means tcp/22):
//
//	{"op":"hello"}, {"op":"reload"}                       -> ok
//	{"op":"status"}                                       -> ok plus "status" (model.Status)
//	{"op":"revoke","addr":"203.0.113.7","port":"tcp/22"} -> ok
//	{"op":"subscribe"}                                    -> ok, then one event line per event
//
// After subscribing the connection is one-way: each line is {"event":{"time","kind","addr","port","client","detail"}}
// (events.Event; unset fields are omitted). Slow subscribers silently lose events and are disconnected after
// 10 s without reading. Nothing is replayed; use "status" for current state.
package ipc

import (
	"context"
	"errors"
	"net/netip"

	"github.com/efefdev/kapand/internal/model"
)

const protocolVersion = 1

// Backend is implemented by the daemon.
type Backend interface {
	Status(ctx context.Context) (model.Status, error)
	Revoke(ctx context.Context, addr netip.Addr, port model.PortSpec) error
	Reload(ctx context.Context) error
}

// Sentinel errors returned (wrapped) by Dial and the Client methods.
var (
	// ErrNotRunning means the socket is missing or nothing listens on it.
	ErrNotRunning = errors.New("kapand is not running")
	// ErrPermission means the socket exists but this user may not use it.
	ErrPermission = errors.New("permission denied for the kapand socket (add your user to the kapand group, or use sudo)")
)

const (
	opHello     = "hello"
	opStatus    = "status"
	opRevoke    = "revoke"
	opReload    = "reload"
	opSubscribe = "subscribe"
)

type request struct {
	Op   string `json:"op"`
	Addr string `json:"addr,omitempty"`
	Port string `json:"port,omitempty"`
}

type response struct {
	V      int           `json:"v"`
	OK     bool          `json:"ok"`
	Error  string        `json:"error,omitempty"`
	Status *model.Status `json:"status,omitempty"`
}
