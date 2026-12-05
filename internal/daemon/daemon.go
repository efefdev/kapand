//go:build linux

// Package daemon wires kapand's parts together: firewall, NFLOG knock intake,
// SPA verification, tarpit and the control socket.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/efefdev/kapand/internal/alert"
	"github.com/efefdev/kapand/internal/config"
	"github.com/efefdev/kapand/internal/events"
	"github.com/efefdev/kapand/internal/fw"
	"github.com/efefdev/kapand/internal/ipc"
	"github.com/efefdev/kapand/internal/keys"
	"github.com/efefdev/kapand/internal/model"
	"github.com/efefdev/kapand/internal/nflog"
	"github.com/efefdev/kapand/internal/spa"
	"github.com/efefdev/kapand/internal/tarpit"
)

// Options configures Run.
type Options struct {
	ConfigPath string
	Version    string
	Logger     *slog.Logger
}

// rejectEventGap bounds how often a rejected knock becomes a bus event; anyone can send garbage to the SPA port.
const rejectEventGap = 250 * time.Millisecond

// maxGrantsPerClient caps grants per key: a key holder chooses the source addresses and could fill the kernel set.
const maxGrantsPerClient = 256

// guardInterval is how often the firewall table is checked; it bounds exposure if something else deletes it.
const guardInterval = 3 * time.Second

// noiseGap is the minimum time between log lines or events about one client; a replayer chooses the packet rate.
const noiseGap = 10 * time.Second

type grantKey struct {
	addr netip.Addr
	port model.PortSpec
}

// owner records which client holds a grant, for status and the per-client cap.
type owner struct {
	client  string
	expires time.Time
}

// throttle lets one message per key through every noiseGap and counts the rest.
type throttle struct {
	mu      sync.Mutex
	last    map[string]time.Time
	skipped map[string]int
}

func newThrottle() *throttle {
	return &throttle{last: make(map[string]time.Time), skipped: make(map[string]int)}
}

func (t *throttle) allow(key string) (ok bool, skipped int) {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if last, seen := t.last[key]; seen && now.Sub(last) < noiseGap {
		t.skipped[key]++
		return false, 0
	}
	skipped = t.skipped[key]
	t.last[key], t.skipped[key] = now, 0
	return true, skipped
}

type daemon struct {
	log     *slog.Logger
	version string
	cfgPath string
	started time.Time
	bus     *events.Bus

	verifier *spa.Verifier
	tarpit   *tarpit.Tarpit // nil when the tarpit is disabled

	noise *throttle

	// reloadMu serialises reloads from SIGHUP and the control socket.
	reloadMu sync.Mutex

	// mu guards the fields below and every use of fw, so a grant cannot land in a table being replaced.
	mu        sync.Mutex
	cfg       *config.Config
	fw        *fw.Firewall
	owners    map[grantKey]owner
	perClient map[string]int // live grants per client name
	lastPrune time.Time

	spaPort      atomic.Uint32
	received     atomic.Uint64
	accepted     atomic.Uint64
	rejected     atomic.Uint64
	replayed     atomic.Uint64
	lastRejectEv atomic.Int64 // unix nanoseconds of the last SPARejected event
}

// Run starts the daemon and blocks until ctx is cancelled or a component fails.
// The firewall table is deliberately left in place on exit so protected ports fail closed.
func Run(ctx context.Context, o Options) error {
	log := o.Logger
	if log == nil {
		log = slog.Default()
	}

	cfg, err := config.Load(o.ConfigPath)
	if err != nil {
		return err
	}
	serverKey, err := keys.LoadPrivateKey(cfg.SPA.ServerKeyFile)
	if err != nil {
		return fmt.Errorf("server key: %w (run `kapan init` to create one)", err)
	}
	store, err := keys.LoadDir(cfg.SPA.KeysDir)
	if err != nil {
		return fmt.Errorf("client keys: %w", err)
	}
	if store.Len() == 0 {
		log.Warn("no client keys enrolled: nobody can open a protected port", "keys_dir", cfg.SPA.KeysDir)
	}
	if len(cfg.Protected) == 0 {
		log.Warn("no protected ports configured")
	}

	firewall, err := fw.New(fw.SpecFromConfig(cfg), log)
	if err != nil {
		return fmt.Errorf("firewall: %w", err)
	}
	if err := firewall.Apply(); err != nil {
		firewall.Close()
		return fmt.Errorf("firewall: %w", err)
	}

	d := &daemon{
		log:       log,
		version:   o.Version,
		cfgPath:   o.ConfigPath,
		started:   time.Now(),
		bus:       events.New(),
		verifier:  spa.NewVerifier(serverKey, store, spaOptions(cfg)),
		noise:     newThrottle(),
		cfg:       cfg,
		fw:        firewall,
		owners:    make(map[grantKey]owner),
		perClient: make(map[string]int),
	}
	d.spaPort.Store(uint32(cfg.SPA.Port))
	defer func() {
		d.mu.Lock()
		d.fw.Close()
		d.mu.Unlock()
	}()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	errc := make(chan error, 4)
	// A component that fails takes the daemon down so systemd restarts it.
	start := func(name string, fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fn(); err != nil && ctx.Err() == nil {
				errc <- fmt.Errorf("%s: %w", name, err)
			}
		}()
	}

	// Subscribe before the started event so the alerter sees it.
	alerter := alert.New(cfg.Alert, log)
	alertDone := make(chan struct{})
	if alerter.Enabled() {
		go func() {
			defer close(alertDone)
			alerter.Run(ctx, d.bus)
		}()
		// Best-effort wait for the subscription.
		time.Sleep(50 * time.Millisecond)
	} else {
		close(alertDone)
	}

	listening := make(chan struct{})
	start("nflog", func() error {
		return nflog.Listen(ctx, nflog.Options{
			Group:      cfg.SPA.NFLogGroup,
			MaxPayload: spa.PacketSize, // longer packets cannot be knocks
			Logger:     log,
			OnReady:    func() { close(listening) },
		}, d.handlePacket)
	})

	if cfg.Tarpit.Enabled {
		d.tarpit = tarpit.New(cfg.Tarpit, d.bus, log)
		start("tarpit", func() error { return d.tarpit.Run(ctx) })
	}

	control := ipc.NewServer(cfg.IPC.Socket, d, d.bus, log)
	start("ipc", func() error { return control.Run(ctx) })

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				if err := d.Reload(ctx); err != nil {
					log.Error("reload failed; keeping the previous configuration", "err", err)
				}
			}
		}
	}()

	waiting := []<-chan struct{}{listening, control.Ready()}
	if d.tarpit != nil {
		waiting = append(waiting, d.tarpit.Ready())
	}
	for _, ready := range waiting {
		select {
		case <-ready:
		case err := <-errc:
			cancel()
			wg.Wait()
			return err
		case <-ctx.Done():
			wg.Wait()
			return nil
		}
	}
	// A component that failed to bind closes its ready channel just before
	// reporting the error; give that error a moment to arrive.
	select {
	case err := <-errc:
		cancel()
		wg.Wait()
		return err
	case <-time.After(100 * time.Millisecond):
	}

	log.Info("kapand started",
		"version", o.Version,
		"spa_port", cfg.SPA.Port,
		"protected", portList(protectedPorts(cfg)),
		"clients", store.Len(),
		"tarpit", cfg.Tarpit.Enabled)
	d.bus.Publish(events.Event{Kind: events.DaemonStarted, Detail: "version " + o.Version})
	sdNotify("READY=1")
	go d.guard(ctx)

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errc:
		log.Error("component failed; shutting down", "err", runErr)
		d.bus.Publish(events.Event{Kind: events.Error, Detail: runErr.Error()})
	}

	sdNotify("STOPPING=1")
	d.bus.Publish(events.Event{Kind: events.DaemonStopping, Detail: "protected ports stay closed while kapand is down"})
	cancel()
	wg.Wait()
	<-alertDone
	log.Info("kapand stopped")
	return runErr
}

func spaOptions(cfg *config.Config) spa.Options {
	return spa.Options{
		TimeWindow:    cfg.SPA.TimeWindow.D(),
		DefaultGrant:  cfg.SPA.DefaultGrant.D(),
		MaxGrant:      cfg.SPA.MaxGrant.D(),
		RequireBindIP: cfg.SPA.RequireBindIP,
		Protected:     protectedPorts(cfg),
	}
}

func protectedPorts(cfg *config.Config) []model.PortSpec {
	ports := make([]model.PortSpec, 0, len(cfg.Protected))
	for _, p := range cfg.Protected {
		ports = append(ports, p.Port)
	}
	return ports
}

func portList(ports []model.PortSpec) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = p.String()
	}
	return strings.Join(s, ",")
}

// handlePacket verifies one datagram from the SPA port; it never replies to the sender.
func (d *daemon) handlePacket(p nflog.Packet) {
	if uint32(p.DstPort) != d.spaPort.Load() {
		return // another rule logging to our group
	}
	d.received.Add(1)

	dec, err := d.verifier.Verify(p.Src, p.Payload)
	if err != nil {
		d.reject(p.Src, err)
		return
	}

	now := time.Now()
	key := grantKey{dec.Addr, dec.Port}
	d.mu.Lock()
	d.pruneOwnersLocked(now)
	prev, held := d.owners[key]
	refresh := held && prev.client == dec.Client
	overCap := !refresh && d.perClient[dec.Client] >= maxGrantsPerClient
	if !overCap {
		err = d.fw.Grant(dec.Addr, dec.Port, dec.TTL)
		if err == nil {
			if held {
				d.perClient[prev.client]--
			}
			expires := now.Add(dec.TTL)
			if refresh && prev.expires.After(expires) {
				expires = prev.expires // the firewall never shortens a grant
			}
			d.owners[key] = owner{client: dec.Client, expires: expires}
			d.perClient[dec.Client]++
		}
	}
	d.mu.Unlock()

	if overCap {
		d.rejected.Add(1)
		if ok, skipped := d.noise.allow("cap:" + dec.Client); ok {
			d.log.Warn("knock refused: client holds too many grants", "client", dec.Client, "addr", dec.Addr, "limit", maxGrantsPerClient, "suppressed", skipped)
			d.bus.Publish(events.Event{Kind: events.Error, Addr: dec.Addr, Port: dec.Port, Client: dec.Client,
				Detail: fmt.Sprintf("client already holds %d grants; knocks from new addresses are refused until some expire", maxGrantsPerClient)})
		}
		return
	}
	if err != nil {
		d.rejected.Add(1)
		if ok, skipped := d.noise.allow("grantfail"); ok {
			d.log.Error("valid knock but the firewall grant failed", "client", dec.Client, "addr", dec.Addr, "port", dec.Port, "err", err, "suppressed", skipped)
			d.bus.Publish(events.Event{Kind: events.Error, Addr: dec.Addr, Port: dec.Port, Client: dec.Client, Detail: "firewall grant failed: " + err.Error()})
		}
		return
	}

	d.accepted.Add(1)
	d.log.Info("port opened", "client", dec.Client, "addr", dec.Addr, "port", dec.Port, "ttl", dec.TTL)
	d.bus.Publish(events.Event{Kind: events.GrantIssued, Addr: dec.Addr, Port: dec.Port, Client: dec.Client, Detail: "for " + dec.TTL.String()})
}

func (d *daemon) reject(src netip.Addr, err error) {
	d.rejected.Add(1)
	var ve *spa.VerifyError
	errors.As(err, &ve)
	client, port := "", model.PortSpec{}
	if ve != nil {
		client, port = ve.Client, ve.Port
	}

	if errors.Is(err, spa.ErrReplay) {
		// An authentic packet seen twice is a captured knock being replayed; throttled per client.
		d.replayed.Add(1)
		if ok, skipped := d.noise.allow("replay:" + client); ok {
			detail := "authentic packet received twice"
			if skipped > 0 {
				detail += fmt.Sprintf(" (%d more since the last report)", skipped)
			}
			d.log.Warn("replayed knock", "client", client, "addr", src, "port", port, "suppressed", skipped)
			d.bus.Publish(events.Event{Kind: events.SPAReplay, Addr: src, Port: port, Client: client, Detail: detail})
		}
		return
	}

	if client != "" {
		// A known key was refused (stale clock, disallowed port): throttled like replays.
		if ok, skipped := d.noise.allow("reject:" + client); ok {
			d.log.Info("knock rejected", "client", client, "addr", src, "port", port, "reason", err, "suppressed", skipped)
		}
	} else {
		d.log.Debug("knock rejected", "addr", src, "reason", err)
	}

	now := time.Now().UnixNano()
	last := d.lastRejectEv.Load()
	if now-last < int64(rejectEventGap) || !d.lastRejectEv.CompareAndSwap(last, now) {
		return
	}
	d.bus.Publish(events.Event{Kind: events.SPARejected, Addr: src, Port: port, Client: client, Detail: rejectReason(err)})
}

func rejectReason(err error) string {
	switch {
	case errors.Is(err, spa.ErrMalformed):
		return "malformed"
	case errors.Is(err, spa.ErrDecrypt):
		return "not a valid knock"
	case errors.Is(err, spa.ErrUnknownClient):
		return "unknown key"
	case errors.Is(err, spa.ErrStale):
		return "timestamp outside the window (check the client's clock)"
	case errors.Is(err, spa.ErrNotProtected):
		return "port is not protected"
	case errors.Is(err, spa.ErrNotPermitted):
		return "key may not open this port"
	case errors.Is(err, spa.ErrBindMismatch):
		return "bound address does not match the source"
	case errors.Is(err, spa.ErrBindRequired):
		return "bound address required"
	case errors.Is(err, spa.ErrReplayCacheFull):
		return "replay cache full"
	}
	return "rejected"
}

// Status implements ipc.Backend.
func (d *daemon) Status(ctx context.Context) (model.Status, error) {
	d.mu.Lock()
	cfg := d.cfg
	grants, err := d.fw.Grants()
	var dropped uint64
	if err == nil {
		dropped, err = d.fw.Dropped()
	}
	if err == nil {
		for i := range grants {
			grants[i].Client = d.owners[grantKey{grants[i].Addr, grants[i].Port}].client
		}
	}
	d.mu.Unlock()
	if err != nil {
		return model.Status{}, fmt.Errorf("reading firewall state: %w", err)
	}
	sort.Slice(grants, func(i, j int) bool { return grants[i].Expires.Before(grants[j].Expires) })

	st := model.Status{
		Version:   d.version,
		Started:   d.started,
		Now:       time.Now(),
		Protected: protectedPorts(cfg),
		Grants:    grants,
		Counters: model.Counters{
			SPAReceived:    d.received.Load(),
			SPAAccepted:    d.accepted.Load(),
			SPARejected:    d.rejected.Load(),
			SPAReplayed:    d.replayed.Load(),
			DroppedPackets: dropped,
		},
	}
	if d.tarpit != nil {
		ts := d.tarpit.Stats()
		st.Tarpit = d.tarpit.Conns()
		st.TarpitMax = cfg.Tarpit.MaxConns
		st.Counters.TarpitAccepted = ts.Accepted
		st.Counters.TarpitRefused = ts.Refused
		st.Counters.TarpitBytesSent = ts.BytesSent
		st.Counters.TarpitSeconds = ts.HeldSeconds
	}
	return st, nil
}

// Revoke implements ipc.Backend; established connections stay open.
func (d *daemon) Revoke(ctx context.Context, addr netip.Addr, port model.PortSpec) error {
	// Zones are free-form text and never part of a grant key.
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() || addr.IsUnspecified() {
		return errors.New("invalid address")
	}
	key := grantKey{addr, port}
	d.mu.Lock()
	existed, err := d.fw.RevokeGrant(addr, port)
	client := d.owners[key].client
	d.dropOwnerLocked(key)
	d.mu.Unlock()
	if err != nil {
		return err
	}
	if !existed {
		return fmt.Errorf("there is no grant for %s on %s", addr, port)
	}
	d.log.Info("grant revoked", "addr", addr, "port", port, "client", client)
	d.bus.Publish(events.Event{Kind: events.GrantRevoked, Addr: addr, Port: port, Client: client})
	return nil
}

// Reload implements ipc.Backend; everything is validated before applying, so a bad file changes nothing.
func (d *daemon) Reload(ctx context.Context) error {
	d.reloadMu.Lock()
	defer d.reloadMu.Unlock()

	cfg, err := config.Load(d.cfgPath)
	if err != nil {
		return err
	}
	store, err := keys.LoadDir(cfg.SPA.KeysDir)
	if err != nil {
		return fmt.Errorf("client keys: %w", err)
	}

	d.mu.Lock()
	old := d.cfg
	d.mu.Unlock()
	restart := needsRestart(old, cfg)

	// Restart-only sections keep their running values.
	applied := *cfg
	applied.SPA.Port, applied.SPA.NFLogGroup = old.SPA.Port, old.SPA.NFLogGroup
	applied.SPA.ServerKeyFile = old.SPA.ServerKeyFile
	applied.Firewall.Table = old.Firewall.Table
	applied.Tarpit, applied.IPC, applied.Alert = old.Tarpit, old.IPC, old.Alert

	next, err := fw.New(fw.SpecFromConfig(&applied), d.log)
	if err != nil {
		return fmt.Errorf("firewall: %w", err)
	}
	// The handle is swapped under the lock so a grant cannot land in the table being replaced.
	d.mu.Lock()
	if err := next.Apply(); err != nil {
		d.mu.Unlock()
		next.Close()
		return fmt.Errorf("firewall: %w", err)
	}
	prev := d.fw
	d.fw, d.cfg = next, &applied
	d.mu.Unlock()
	prev.Close()

	d.verifier.SetOptions(spaOptions(&applied))
	d.verifier.SetStore(store)

	detail := fmt.Sprintf("%d client keys, %d protected ports", store.Len(), len(applied.Protected))
	if len(restart) > 0 {
		detail += "; restart kapand to apply changes to: " + strings.Join(restart, ", ")
		d.log.Warn("some changes need a restart", "sections", restart)
	}
	d.log.Info("configuration reloaded", "clients", store.Len(), "protected", portList(protectedPorts(&applied)))
	d.bus.Publish(events.Event{Kind: events.ConfigReloaded, Detail: detail})
	return nil
}

// needsRestart lists differing config keys that cannot be applied at run time.
func needsRestart(a, b *config.Config) []string {
	var s []string
	if a.SPA.Port != b.SPA.Port {
		s = append(s, "spa.port")
	}
	if a.SPA.NFLogGroup != b.SPA.NFLogGroup {
		s = append(s, "spa.nflog_group")
	}
	if a.SPA.ServerKeyFile != b.SPA.ServerKeyFile {
		s = append(s, "spa.server_key_file")
	}
	if a.Firewall.Table != b.Firewall.Table {
		s = append(s, "firewall.table")
	}
	if !reflect.DeepEqual(a.Tarpit, b.Tarpit) {
		s = append(s, "tarpit")
	}
	if a.IPC != b.IPC {
		s = append(s, "ipc")
	}
	if !reflect.DeepEqual(a.Alert, b.Alert) {
		s = append(s, "alert")
	}
	return s
}

// pruneOwnersLocked forgets expired grants at most once a second. d.mu must be held.
func (d *daemon) pruneOwnersLocked(now time.Time) {
	if now.Sub(d.lastPrune) < time.Second {
		return
	}
	d.lastPrune = now
	for k, o := range d.owners {
		if now.After(o.expires) {
			d.dropOwnerLocked(k)
		}
	}
}

func (d *daemon) dropOwnerLocked(k grantKey) {
	o, ok := d.owners[k]
	if !ok {
		return
	}
	delete(d.owners, k)
	if d.perClient[o.client]--; d.perClient[o.client] <= 0 {
		delete(d.perClient, o.client)
	}
}

// guard reinstalls the firewall table if something else removes it (for example `flush ruleset`).
// The watchdog is fed only after a successful table check.
func (d *daemon) guard(ctx context.Context) {
	t := time.NewTicker(guardInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}

		restored := false
		d.mu.Lock()
		intact, err := d.fw.Intact()
		if err == nil && !intact {
			if err = d.fw.Apply(); err == nil {
				restored = true
				// Grants went with the old table.
				d.owners = make(map[grantKey]owner)
				d.perClient = make(map[string]int)
			}
		}
		d.mu.Unlock()

		if err != nil {
			if ok, skipped := d.noise.allow("guard"); ok {
				d.log.Error("cannot verify or restore the firewall table; protected ports may be exposed", "err", err, "suppressed", skipped)
				d.bus.Publish(events.Event{Kind: events.Error, Detail: "cannot verify or restore the firewall table; protected ports may be exposed: " + err.Error()})
			}
			continue // no watchdog ping
		}
		if restored {
			d.log.Error("the firewall table was removed or changed by something else and has been reinstalled",
				"exposed_for_up_to", guardInterval, "hint", "look for `flush ruleset` in nftables.conf; run `kapan doctor`")
			d.bus.Publish(events.Event{Kind: events.Error,
				Detail: fmt.Sprintf("firewall table was removed or changed by something else and has been reinstalled; protected ports may have been reachable for up to %s and open grants were lost. Run `kapan doctor`", guardInterval)})
		}
		sdNotify("WATCHDOG=1")
	}
}
