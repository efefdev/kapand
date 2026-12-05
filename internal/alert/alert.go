// Package alert forwards selected kapand events to a webhook and/or a Telegram bot.
// It hands events to a single worker through a bounded queue, so a slow endpoint never stalls publishers.
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/efefdev/kapand/internal/config"
	"github.com/efefdev/kapand/internal/events"
)

// DefaultKinds is used when config.Alert.Events is empty.
var DefaultKinds = []events.Kind{events.SPAReplay, events.TarpitPressure, events.DaemonStarted, events.DaemonStopping, events.Error}

var allKinds = []events.Kind{
	events.DaemonStarted, events.DaemonStopping, events.GrantIssued, events.GrantRevoked,
	events.SPARejected, events.SPAReplay, events.TarpitOpened, events.TarpitClosed,
	events.TarpitPressure, events.ConfigReloaded, events.Error,
}

var titles = map[events.Kind]string{
	events.SPAReplay:      "Replayed knock detected",
	events.TarpitPressure: "Tarpit is filling up",
	events.DaemonStarted:  "Daemon started",
	events.DaemonStopping: "Daemon stopping",
	events.GrantIssued:    "Port opened",
	events.GrantRevoked:   "Grant revoked",
	events.SPARejected:    "Knock rejected",
	events.Error:          "Error",
}

const (
	subscriptionBuffer = 256
	queueSize          = 64
	maxCooldownEntries = 10000
	flushTimeout       = 3 * time.Second
	httpTimeout        = 10 * time.Second
	maxResponseDrain   = 4 << 10
	dropWarnInterval   = time.Minute
	telegramAPI        = "https://api.telegram.org"
	redacted           = "<redacted>"
)

var defaultRetryDelays = []time.Duration{time.Second, 3 * time.Second}

// cooldownKey keys events that name a client on the client, not the address: replay-flood source addresses
// are spoofable and would let one client bypass the cooldown with distinct keys.
type cooldownKey struct {
	kind   events.Kind
	client string
	addr   netip.Addr
}

// Alerter sends selected events to the configured sinks.
type Alerter struct {
	log          *slog.Logger
	host         string
	kinds        map[events.Kind]bool
	cooldown     time.Duration
	webhookURL   string
	botToken     string
	chatID       string
	client       *http.Client
	telegramBase string
	retryDelays  []time.Duration
	scrubber     *strings.Replacer

	mu   sync.Mutex
	last map[cooldownKey]time.Time

	// Touched only by the serve goroutine.
	dropped     int
	lastDropLog time.Time
}

// New builds an Alerter from the alert config; a nil logger falls back to slog.Default.
func New(cfg config.Alert, log *slog.Logger) *Alerter {
	if log == nil {
		log = slog.Default()
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown"
	}

	list := DefaultKinds
	var custom []events.Kind
	for _, name := range cfg.Events {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		k := events.Kind(name)
		if !isKnownKind(k) {
			log.Warn("unknown alert event kind; it will never match", "kind", name)
		}
		custom = append(custom, k)
	}
	if len(custom) > 0 {
		list = custom
	}
	kinds := make(map[events.Kind]bool, len(list))
	for _, k := range list {
		kinds[k] = true
	}

	a := &Alerter{
		log:          log,
		host:         host,
		kinds:        kinds,
		cooldown:     cfg.Cooldown.D(),
		webhookURL:   cfg.Webhook.URL,
		botToken:     cfg.Telegram.BotToken,
		chatID:       cfg.Telegram.ChatID,
		client:       &http.Client{Timeout: httpTimeout},
		telegramBase: telegramAPI,
		retryDelays:  defaultRetryDelays,
		last:         make(map[cooldownKey]time.Time),
	}
	a.scrubber = newScrubber(a.webhookURL, a.botToken)
	if a.botToken != "" && a.chatID == "" {
		log.Warn("telegram bot_token is set but chat_id is empty; telegram alerts will be rejected")
	}
	return a
}

// Enabled reports whether a webhook URL or a Telegram bot token is configured.
func (a *Alerter) Enabled() bool {
	return a.webhookURL != "" || a.botToken != ""
}

// Run subscribes to bus and sends matching events until ctx is done, flushing queued alerts for up to three seconds.
func (a *Alerter) Run(ctx context.Context, bus *events.Bus) {
	sub := bus.Subscribe(subscriptionBuffer)
	defer sub.Close()
	a.serve(ctx, sub.C)
}

// serve never waits on a sink: when the queue is full the alert is dropped.
func (a *Alerter) serve(ctx context.Context, in <-chan events.Event) {
	// The worker has its own context so queued alerts can still go out during the shutdown flush.
	workCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	queue := make(chan events.Event, queueSize)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for e := range queue {
			if workCtx.Err() != nil {
				continue
			}
			a.notify(workCtx, e)
		}
	}()

	shutdown := func() {
		// Bounded by the subscription size so a flood cannot keep this loop running.
		n := len(in)
	pending:
		for i := 0; i < n; i++ {
			select {
			case e, ok := <-in:
				if !ok {
					break pending
				}
				a.enqueue(e, queue)
			default:
				break pending
			}
		}
		close(queue)
		timer := time.NewTimer(flushTimeout)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			a.log.Warn("alert flush timed out; abandoning queued alerts")
		}
	}

	for {
		select {
		case <-ctx.Done():
			shutdown()
			return
		case e, ok := <-in:
			if !ok {
				shutdown()
				return
			}
			a.enqueue(e, queue)
		}
	}
}

func (a *Alerter) enqueue(e events.Event, queue chan<- events.Event) {
	now := time.Now()
	if !a.due(e, now) {
		return
	}
	select {
	case queue <- e:
		a.markSent(e, now)
	default:
		a.noteDropped(now)
	}
}

func (a *Alerter) due(e events.Event, now time.Time) bool {
	if !a.kinds[e.Kind] {
		return false
	}
	if a.cooldown <= 0 {
		return true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	last, ok := a.last[keyOf(e)]
	return !ok || now.Sub(last) >= a.cooldown
}

func (a *Alerter) markSent(e events.Event, now time.Time) {
	if a.cooldown <= 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, t := range a.last {
		if now.Sub(t) >= a.cooldown {
			delete(a.last, k)
		}
	}
	if len(a.last) >= maxCooldownEntries {
		clear(a.last)
	}
	a.last[keyOf(e)] = now
}

func (a *Alerter) noteDropped(now time.Time) {
	a.dropped++
	if now.Sub(a.lastDropLog) < dropWarnInterval {
		return
	}
	a.log.Warn("alert queue full, dropping alerts", "dropped", a.dropped)
	a.dropped = 0
	a.lastDropLog = now
}

func (a *Alerter) notify(ctx context.Context, e events.Event) {
	text := Format(e, a.host)
	if a.webhookURL != "" {
		a.sendWebhook(ctx, e, text)
	}
	if a.botToken != "" {
		a.sendTelegram(ctx, text)
	}
}

type webhookPayload struct {
	Text  string       `json:"text"`
	Host  string       `json:"host"`
	Event events.Event `json:"event"`
}

func (a *Alerter) sendWebhook(ctx context.Context, e events.Event, text string) {
	body, err := json.Marshal(webhookPayload{Text: text, Host: a.host, Event: e})
	if err != nil {
		a.log.Error("alert: encode webhook payload", "err", err)
		return
	}
	a.deliver(ctx, "webhook", safeOrigin(a.webhookURL), func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.webhookURL, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		return req, nil
	})
}

func (a *Alerter) sendTelegram(ctx context.Context, text string) {
	form := url.Values{"chat_id": {a.chatID}, "text": {text}}.Encode()
	endpoint := a.telegramBase + "/bot" + a.botToken + "/sendMessage"
	a.deliver(ctx, "telegram", safeOrigin(a.telegramBase), func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req, nil
	})
}

// deliver makes up to 1+len(retryDelays) attempts. target is the sink's scheme://host, the only part of its URL
// that may be logged; errors are rebuilt from it (see safeError) and scrubbed as a second defence.
func (a *Alerter) deliver(ctx context.Context, sink, target string, build func(context.Context) (*http.Request, error)) {
	for attempt := 0; ; attempt++ {
		err := safeError(target, a.post(ctx, build))
		if err == nil {
			return
		}
		if attempt >= len(a.retryDelays) {
			a.log.Error("alert delivery failed", "sink", sink, "attempts", attempt+1,
				"err", a.scrubber.Replace(err.Error()))
			return
		}
		a.log.Warn("alert delivery failed, retrying", "sink", sink, "attempt", attempt+1,
			"err", a.scrubber.Replace(err.Error()))
		timer := time.NewTimer(a.retryDelays[attempt])
		select {
		case <-ctx.Done():
			timer.Stop()
			a.log.Error("alert delivery abandoned", "sink", sink, "reason", ctx.Err().Error())
			return
		case <-timer.C:
		}
	}
}

func (a *Alerter) post(ctx context.Context, build func(context.Context) (*http.Request, error)) error {
	req, err := build(ctx)
	if err != nil {
		return err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseDrain))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	return nil
}

// safeOrigin never returns userinfo, path or query: webhook tokens live there.
func safeOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "<invalid url>"
	}
	return u.Scheme + "://" + u.Hostname()
}

// safeError rebuilds err so it cannot carry the request URL: net/http embeds the full URL in transport errors
// and string replacement cannot catch every rendering, so only the underlying error is kept.
func safeError(target string, err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s %s: %w", ue.Op, target, ue.Err)
	}
	return err
}

// Format returns the human-readable message for e.
func Format(e events.Event, host string) string {
	title, ok := titles[e.Kind]
	if !ok {
		title = string(e.Kind)
	}
	head := fmt.Sprintf("[kapand@%s] %s", host, title)

	var parts []string
	if e.Addr.IsValid() {
		parts = append(parts, "address "+e.Addr.String())
	}
	if e.Port.Port != 0 {
		parts = append(parts, "port "+e.Port.String())
	}
	if e.Client != "" {
		parts = append(parts, "client "+e.Client)
	}
	if e.Detail != "" {
		parts = append(parts, e.Detail)
	}
	if len(parts) == 0 {
		return head
	}
	return head + "\n" + strings.Join(parts, ", ")
}

// newScrubber returns a replacer that removes the Telegram token and the webhook URL's path and query from
// logged errors, since net/http errors embed the full request URL.
func newScrubber(webhookURL, token string) *strings.Replacer {
	var pairs []string
	if webhookURL != "" {
		safe := "<invalid url>"
		u, err := url.Parse(webhookURL)
		if err == nil && u.Host != "" {
			safe = u.Scheme + "://" + u.Host
			// Redacted() is how net/http renders a URL with a password.
			pairs = append(pairs, u.String(), safe, u.Redacted(), safe)
			if pw, ok := u.User.Password(); ok && pw != "" {
				// Other renderings mask the password as "***".
				masked := strings.Replace(u.String(), u.User.String(), u.User.Username()+":***", 1)
				pairs = append(pairs, masked, safe, pw, redacted)
			}
		}
		pairs = append(pairs, webhookURL, safe)
	}
	if token != "" {
		pairs = append(pairs, token, redacted, url.PathEscape(token), redacted)
	}
	return strings.NewReplacer(pairs...)
}

func isKnownKind(k events.Kind) bool {
	for _, known := range allKinds {
		if k == known {
			return true
		}
	}
	return false
}

func keyOf(e events.Event) cooldownKey {
	if e.Client != "" {
		return cooldownKey{kind: e.Kind, client: e.Client}
	}
	return cooldownKey{kind: e.Kind, addr: e.Addr}
}
