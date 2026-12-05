//go:build linux

// Package fw is kapand's nftables layer. It owns one table (family inet) and never touches any other.
// A prerouting base chain passes everything except protected ports, which a guard chain accepts only for granted tuples.
package fw

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/google/nftables"
	"golang.org/x/sys/unix"

	"github.com/efefdev/kapand/internal/model"
)

// MaxGrantTTL bounds a single grant; some older kernels mishandle element timeouts beyond 2^31 ms.
const MaxGrantTTL = 7 * 24 * time.Hour

// MaxGrants is the capacity of each allow set (IPv4 and IPv6 separately), bounding the cost of knocks from many source addresses.
const MaxGrants = 65536

var maxGrants uint32 = MaxGrants

// ErrClosed is returned by every method after Close.
var ErrClosed = errors.New("fw: firewall closed")

// ErrSetFull is returned by Grant when the allow set already holds
// MaxGrants live grants for the address family.
var ErrSetFull = errors.New("fw: too many active grants")

func isSetFull(err error) bool {
	return errors.Is(err, unix.ENFILE) || errors.Is(err, unix.ENOSPC)
}

// Firewall manages kapand's table. It is safe for concurrent use.
type Firewall struct {
	spec *normalized
	log  *slog.Logger

	mu     sync.RWMutex
	closed bool
}

// New validates spec. It does not touch the kernel; call Apply for that.
func New(spec Spec, log *slog.Logger) (*Firewall, error) {
	n, err := spec.normalize()
	if err != nil {
		return nil, fmt.Errorf("fw: %w", err)
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Firewall{spec: n, log: log.With("table", n.table)}, nil
}

// newConn returns a fresh non-lasting connection per operation, because a Conn keeps its first serialisation error forever.
func newConn() (*nftables.Conn, error) {
	c, err := nftables.New()
	if err != nil {
		return nil, fmt.Errorf("fw: netlink: %w", err)
	}
	return c, nil
}

func tableExists(c *nftables.Conn, name string) (bool, error) {
	_, err := c.ListTableOfFamily(name, nftables.TableFamilyINet)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	return false, fmt.Errorf("fw: list table %s: %w", name, err)
}

// Apply installs the table, or atomically replaces it, in one netlink batch so protected ports are never open and the table is never half built.
// Grants whose port is still protected are carried over with their remaining lifetime.
func (f *Firewall) Apply() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return ErrClosed
	}
	c, err := newConn()
	if err != nil {
		return err
	}
	exists, err := tableExists(c, f.spec.table)
	if err != nil {
		return err
	}

	var carried []carriedGrant
	var dropped nftables.CounterObj
	if exists {
		carried = f.carryGrants(c)
		if obj, err := c.GetObject(&nftables.CounterObj{Table: inetTable(f.spec.table), Name: counterDrop}); err == nil {
			if co, ok := obj.(*nftables.CounterObj); ok {
				dropped = *co
			}
		}
	}

	if err := buildRuleset(c, f.spec, carried, dropped); err != nil {
		return fmt.Errorf("fw: build ruleset: %w", err)
	}
	if err := c.Flush(); err != nil {
		return fmt.Errorf("fw: apply table %s: %w", f.spec.table, err)
	}
	f.log.Info("nftables ruleset applied",
		"replaced", exists,
		"protected", len(f.spec.protected),
		"trusted", f.spec.trusted,
		"static_prefixes", len(f.spec.static4)+len(f.spec.static6),
		"grants_carried", len(carried))
	return nil
}

// carryGrants returns the grants that stay valid under the new spec. A read failure is logged and costs the grants,
// never the apply: live connections survive through the conntrack rule.
func (f *Firewall) carryGrants(c *nftables.Conn) []carriedGrant {
	var out []carriedGrant
	for _, name := range []string{setAllow4, setAllow6} {
		elems, err := c.GetSetElements(setRef(f.spec.table, name))
		read := time.Now()
		if err != nil {
			f.log.Warn("cannot read existing grants; they will not survive the reload", "set", name, "err", err)
			continue
		}
		for _, e := range elems {
			addr, port, err := decodeAllowKey(e.Key)
			if err != nil {
				f.log.Warn("ignoring malformed grant element", "set", name, "err", err)
				continue
			}
			if !f.spec.isProtected(port) {
				f.log.Info("dropping grant for a port that is no longer protected", "addr", addr, "port", port)
				continue
			}
			left := e.Expires - time.Since(read)
			if e.Expires == 0 || left < time.Millisecond {
				continue
			}
			out = append(out, carriedGrant{set: name, key: e.Key, timeout: left.Truncate(time.Millisecond)})
		}
	}
	return out
}

func (f *Firewall) checkGrantArgs(addr netip.Addr, port model.PortSpec) (netip.Addr, error) {
	if !addr.IsValid() {
		return netip.Addr{}, errors.New("fw: invalid address")
	}
	// IPv4 clients of dual-stack sockets arrive as ::ffff:a.b.c.d but must land in the IPv4 set.
	addr = addr.Unmap().WithZone("")
	if addr.IsUnspecified() {
		return netip.Addr{}, fmt.Errorf("fw: refusing to grant the unspecified address %v", addr)
	}
	if !f.spec.isProtected(port) {
		return netip.Addr{}, fmt.Errorf("fw: port %v is not protected", port)
	}
	return addr, nil
}

// Grant opens port for addr for ttl. Refreshing extends the grant to ttl from now but never shortens it.
func (f *Firewall) Grant(addr netip.Addr, port model.PortSpec, ttl time.Duration) error {
	addr, err := f.checkGrantArgs(addr, port)
	if err != nil {
		return err
	}
	ttl = ttl.Truncate(time.Millisecond)
	if ttl < time.Millisecond || ttl > MaxGrantTTL {
		return fmt.Errorf("fw: grant ttl %v out of range (1ms-%v)", ttl, MaxGrantTTL)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return ErrClosed
	}
	name, key := allowKey(addr, port)
	set := setRef(f.spec.table, name)
	left, found, err := lookupElement(f.spec.table, name, key)
	if err != nil {
		return fmt.Errorf("fw: read %s: %w", name, err)
	}
	if found && left >= ttl {
		f.log.Debug("grant already lasts longer", "addr", addr, "port", port, "left", left, "ttl", ttl)
		return nil
	}

	add := func(replace bool) error {
		c, err := newConn()
		if err != nil {
			return err
		}
		if replace {
			// An add without NLM_F_EXCL behaves differently across kernels, so a refresh is an atomic delete plus add.
			if err := c.SetDeleteElements(set, []nftables.SetElement{{Key: key}}); err != nil {
				return err
			}
		}
		if err := c.SetAddElements(set, []nftables.SetElement{{Key: key, Timeout: ttl}}); err != nil {
			return err
		}
		return c.Flush()
	}
	err = add(found)
	if found && errors.Is(err, unix.ENOENT) {
		// The element expired after the read and the batch was rejected; add it.
		err = add(false)
	}
	if isSetFull(err) {
		f.log.Warn("allow set full; grant refused", "set", name, "max", maxGrants, "addr", addr, "port", port)
		return fmt.Errorf("%w (%d per address family)", ErrSetFull, maxGrants)
	}
	if err != nil {
		return fmt.Errorf("fw: grant %v %v: %w", addr, port, err)
	}
	f.log.Debug("grant set", "addr", addr, "port", port, "ttl", ttl, "refreshed", found)
	return nil
}

// Revoke closes port for addr. It is not an error if there is no such grant.
func (f *Firewall) Revoke(addr netip.Addr, port model.PortSpec) error {
	_, err := f.RevokeGrant(addr, port)
	return err
}

// RevokeGrant closes port for addr and reports whether a live grant existed.
func (f *Firewall) RevokeGrant(addr netip.Addr, port model.PortSpec) (existed bool, err error) {
	if !addr.IsValid() {
		return false, errors.New("fw: invalid address")
	}
	addr = addr.Unmap().WithZone("")

	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return false, ErrClosed
	}
	c, err := newConn()
	if err != nil {
		return false, err
	}
	name, key := allowKey(addr, port)
	if err := c.SetDeleteElements(setRef(f.spec.table, name), []nftables.SetElement{{Key: key}}); err != nil {
		return false, fmt.Errorf("fw: revoke: %w", err)
	}
	// The kernel rejects deleting an absent or expired element with ENOENT.
	switch err := c.Flush(); {
	case err == nil:
		f.log.Debug("grant revoked", "addr", addr, "port", port)
		return true, nil
	case errors.Is(err, unix.ENOENT):
		return false, nil
	default:
		return false, fmt.Errorf("fw: revoke %v %v: %w", addr, port, err)
	}
}

// Intact reports whether the table exists and is still what Apply installed. Grants are not read.
// (false, nil) means missing or altered; an error means the state could not be determined.
func (f *Firewall) Intact() (bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.closed {
		return false, ErrClosed
	}
	c, err := newConn()
	if err != nil {
		return false, err
	}
	exists, err := tableExists(c, f.spec.table)
	if err != nil || !exists {
		return false, err
	}
	diffs, err := inspectTable(c, f.spec)
	if err != nil {
		// The table may have vanished between reads; that is "not intact", not a fault.
		if exists, err2 := tableExists(c, f.spec.table); err2 == nil && !exists {
			return false, nil
		}
		return false, fmt.Errorf("fw: inspect table %s: %w", f.spec.table, err)
	}
	if len(diffs) > 0 {
		f.log.Debug("table altered", "diffs", diffs)
		return false, nil
	}
	return true, nil
}

// Grants reads the current grants back from the kernel. Client is left empty because the kernel does not know it.
func (f *Firewall) Grants() ([]model.Grant, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.closed {
		return nil, ErrClosed
	}
	c, err := newConn()
	if err != nil {
		return nil, err
	}
	var out []model.Grant
	for _, name := range []string{setAllow4, setAllow6} {
		elems, err := c.GetSetElements(setRef(f.spec.table, name))
		now := time.Now()
		if err != nil {
			return nil, fmt.Errorf("fw: read %s: %w", name, err)
		}
		for _, e := range elems {
			addr, port, err := decodeAllowKey(e.Key)
			if err != nil {
				return nil, fmt.Errorf("fw: %s: %w", name, err)
			}
			g := model.Grant{Addr: addr, Port: port}
			if e.Expires > 0 {
				g.Expires = now.Add(e.Expires).Truncate(time.Millisecond)
			}
			out = append(out, g)
		}
	}
	slices.SortFunc(out, func(a, b model.Grant) int {
		if c := a.Addr.Compare(b.Addr); c != 0 {
			return c
		}
		return comparePortSpec(a.Port, b.Port)
	})
	return out, nil
}

// Dropped returns the number of packets the guard chain dropped on
// protected ports. The count survives Apply but not Remove.
func (f *Firewall) Dropped() (uint64, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.closed {
		return 0, ErrClosed
	}
	c, err := newConn()
	if err != nil {
		return 0, err
	}
	obj, err := c.GetObject(&nftables.CounterObj{Table: inetTable(f.spec.table), Name: counterDrop})
	if err != nil {
		return 0, fmt.Errorf("fw: read counter %s: %w", counterDrop, err)
	}
	co, ok := obj.(*nftables.CounterObj)
	if !ok {
		return 0, fmt.Errorf("fw: counter %s has unexpected type %T", counterDrop, obj)
	}
	return co.Packets, nil
}

// Remove deletes the table. It is not an error if it does not exist.
func (f *Firewall) Remove() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return ErrClosed
	}
	if err := RemoveTable(f.spec.table); err != nil {
		return err
	}
	f.log.Info("nftables table removed")
	return nil
}

// Close releases the Firewall. It leaves the table in place: the kernel
// keeps enforcing it, and grants keep expiring on their own.
func (f *Firewall) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

// TableExists reports whether the inet table name exists.
func TableExists(name string) (bool, error) {
	if err := validTableName(name); err != nil {
		return false, fmt.Errorf("fw: %w", err)
	}
	c, err := newConn()
	if err != nil {
		return false, err
	}
	return tableExists(c, name)
}

// RemoveTable deletes the inet table name; it is not an error if it does not exist. It needs no Spec.
func RemoveTable(name string) error {
	if err := validTableName(name); err != nil {
		return fmt.Errorf("fw: %w", err)
	}
	c, err := newConn()
	if err != nil {
		return err
	}
	// Create-if-missing then delete in one batch, so no racy existence check is needed.
	t := inetTable(name)
	c.AddTable(t)
	c.DelTable(t)
	if err := c.Flush(); err != nil {
		return fmt.Errorf("fw: remove table %s: %w", name, err)
	}
	return nil
}

// Table returns the table name the Firewall manages.
func (f *Firewall) Table() string { return f.spec.table }
