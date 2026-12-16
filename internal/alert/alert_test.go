package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/efefdev/kapand/internal/config"
	"github.com/efefdev/kapand/internal/events"
	"github.com/efefdev/kapand/internal/model"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newTestAlerter(t *testing.T, cfg config.Alert, buf *syncBuffer) *Alerter {
	t.Helper()
	log := slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	a := New(cfg, log)
	a.retryDelays = []time.Duration{time.Millisecond, time.Millisecond}
	return a
}

func event(kind events.Kind, addr string) events.Event {
	e := events.Event{Kind: kind, Detail: "test"}
	if addr != "" {
		e.Addr = netip.MustParseAddr(addr)
	}
	return e
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func startServe(t *testing.T, a *Alerter) (chan events.Event, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	in := make(chan events.Event, SubscriptionBuffer)
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.serve(ctx, in)
	}()
	stop := func() {
		cancel()
		<-done
	}
	t.Cleanup(stop)
	return in, stop
}

type received struct {
	Text  string       `json:"text"`
	Host  string       `json:"host"`
	Event events.Event `json:"event"`
}

type recordingServer struct {
	*httptest.Server
	mu   sync.Mutex
	reqs []received
}

func newRecordingServer(t *testing.T) *recordingServer {
	t.Helper()
	rs := &recordingServer{}
	rs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body received
		_ = json.NewDecoder(r.Body).Decode(&body)
		rs.mu.Lock()
		rs.reqs = append(rs.reqs, body)
		rs.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(rs.Close)
	return rs
}

func (rs *recordingServer) received() []received {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return append([]received(nil), rs.reqs...)
}

func (rs *recordingServer) count() int { return len(rs.received()) }

func TestEnabled(t *testing.T) {
	tests := []struct {
		name string
		cfg  config.Alert
		want bool
	}{
		{"nothing configured", config.Alert{}, false},
		{"webhook url", config.Alert{Webhook: config.Webhook{URL: "http://h.example/x"}}, true},
		{"telegram token", config.Alert{Telegram: config.Telegram{BotToken: "1:abc", ChatID: "9"}}, true},
		{"chat id only", config.Alert{Telegram: config.Telegram{ChatID: "9"}}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := New(tc.cfg, slog.New(slog.NewTextHandler(&syncBuffer{}, nil)))
			if got := a.Enabled(); got != tc.want {
				t.Fatalf("Enabled() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDefaultKindFilter(t *testing.T) {
	a := New(config.Alert{}, slog.New(slog.NewTextHandler(&syncBuffer{}, nil)))
	isDefault := map[events.Kind]bool{}
	for _, k := range DefaultKinds {
		isDefault[k] = true
	}
	for _, k := range events.Kinds() {
		if got := a.kinds[k]; got != isDefault[k] {
			t.Errorf("kind %s: accepted = %v, want %v", k, got, isDefault[k])
		}
	}
}

func TestCustomKindFilter(t *testing.T) {
	cfg := config.Alert{Events: []string{"grant_issued", " spa_rejected ", ""}}
	a := New(cfg, slog.New(slog.NewTextHandler(&syncBuffer{}, nil)))
	if !a.kinds[events.GrantIssued] || !a.kinds[events.SPARejected] {
		t.Fatalf("configured kinds not accepted: %v", a.kinds)
	}
	for _, k := range []events.Kind{events.Error, events.SPAReplay, events.DaemonStarted} {
		if a.kinds[k] {
			t.Errorf("kind %s should not be accepted with a custom list", k)
		}
	}
}

func TestCooldownSuppressesRepeat(t *testing.T) {
	a := New(config.Alert{Cooldown: config.Duration(time.Hour)}, slog.New(slog.NewTextHandler(&syncBuffer{}, nil)))
	now := time.Now()
	first := event(events.SPAReplay, "203.0.113.1")
	if !a.due(first, now) {
		t.Fatal("first event should be due")
	}
	a.markSent(first, now)
	if a.due(first, now.Add(time.Second)) {
		t.Error("identical event inside cooldown should be suppressed")
	}
	if !a.due(event(events.SPAReplay, "203.0.113.2"), now.Add(time.Second)) {
		t.Error("different address should not be suppressed")
	}
	if !a.due(first, now.Add(time.Hour)) {
		t.Error("event after cooldown should be due again")
	}
}

func TestCooldownZeroSendsEverything(t *testing.T) {
	srv := newRecordingServer(t)
	buf := &syncBuffer{}
	a := newTestAlerter(t, config.Alert{Webhook: config.Webhook{URL: srv.URL}}, buf)
	in, _ := startServe(t, a)
	in <- event(events.Error, "203.0.113.5")
	in <- event(events.Error, "203.0.113.5")
	waitFor(t, 5*time.Second, "two deliveries", func() bool { return srv.count() == 2 })
}

func TestCooldownThroughServe(t *testing.T) {
	srv := newRecordingServer(t)
	buf := &syncBuffer{}
	a := newTestAlerter(t, config.Alert{
		Cooldown: config.Duration(time.Hour),
		Webhook:  config.Webhook{URL: srv.URL},
	}, buf)
	in, _ := startServe(t, a)
	in <- event(events.SPAReplay, "203.0.113.1")
	in <- event(events.SPAReplay, "203.0.113.1")
	in <- event(events.SPAReplay, "203.0.113.2")
	waitFor(t, 5*time.Second, "two deliveries", func() bool { return srv.count() == 2 })
	time.Sleep(50 * time.Millisecond)
	got := srv.received()
	if len(got) != 2 {
		t.Fatalf("got %d deliveries, want 2", len(got))
	}
	if got[0].Event.Addr.String() != "203.0.113.1" || got[1].Event.Addr.String() != "203.0.113.2" {
		t.Fatalf("unexpected addresses: %v, %v", got[0].Event.Addr, got[1].Event.Addr)
	}
}

func TestWebhookPayload(t *testing.T) {
	srv := newRecordingServer(t)
	buf := &syncBuffer{}
	a := newTestAlerter(t, config.Alert{Webhook: config.Webhook{URL: srv.URL}}, buf)
	e := events.Event{
		Kind:   events.SPAReplay,
		Addr:   netip.MustParseAddr("198.51.100.7"),
		Port:   model.PortSpec{Proto: model.TCP, Port: 22},
		Client: "laptop",
		Detail: "seen twice",
	}
	a.notify(context.Background(), e)
	got := srv.received()
	if len(got) != 1 {
		t.Fatalf("got %d requests, want 1", len(got))
	}
	body := got[0]
	if body.Text != Format(e, a.host) {
		t.Errorf("text = %q, want %q", body.Text, Format(e, a.host))
	}
	if body.Host != a.host {
		t.Errorf("host = %q, want %q", body.Host, a.host)
	}
	if body.Event.Kind != e.Kind || body.Event.Addr != e.Addr || body.Event.Port != e.Port ||
		body.Event.Client != e.Client || body.Event.Detail != e.Detail {
		t.Errorf("event = %+v, want %+v", body.Event, e)
	}
}

func TestWebhookContentType(t *testing.T) {
	var ctype atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctype.Store(r.Header.Get("Content-Type"))
	}))
	defer srv.Close()
	a := newTestAlerter(t, config.Alert{Webhook: config.Webhook{URL: srv.URL}}, &syncBuffer{})
	a.notify(context.Background(), event(events.Error, ""))
	if got, _ := ctype.Load().(string); got != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", got)
	}
}

func TestTelegramPayload(t *testing.T) {
	const token = "123456:ABC-test"
	var (
		mu     sync.Mutex
		path   string
		chatID string
		text   string
		ctype  string
		method string
		hits   int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		defer mu.Unlock()
		hits++
		method, path, ctype = r.Method, r.URL.Path, r.Header.Get("Content-Type")
		chatID, text = r.PostForm.Get("chat_id"), r.PostForm.Get("text")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	a := newTestAlerter(t, config.Alert{Telegram: config.Telegram{BotToken: token, ChatID: "-1009"}}, &syncBuffer{})
	a.telegramBase = srv.URL
	e := event(events.DaemonStarted, "")
	a.notify(context.Background(), e)

	mu.Lock()
	defer mu.Unlock()
	if hits != 1 {
		t.Fatalf("got %d requests, want 1", hits)
	}
	if method != http.MethodPost {
		t.Errorf("method = %s, want POST", method)
	}
	if want := "/bot" + token + "/sendMessage"; path != want {
		t.Errorf("path = %q, want %q", path, want)
	}
	if chatID != "-1009" {
		t.Errorf("chat_id = %q, want -1009", chatID)
	}
	if text != Format(e, a.host) {
		t.Errorf("text = %q, want %q", text, Format(e, a.host))
	}
	if !strings.HasPrefix(ctype, "application/x-www-form-urlencoded") {
		t.Errorf("Content-Type = %q", ctype)
	}
}

func TestRetryRecoversAfterTwoFailures(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&hits, 1) <= 2 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	a := newTestAlerter(t, config.Alert{Webhook: config.Webhook{URL: srv.URL}}, &syncBuffer{})
	a.notify(context.Background(), event(events.Error, ""))
	if n := atomic.LoadInt32(&hits); n != 3 {
		t.Fatalf("requests = %d, want 3", n)
	}
}

func TestRetryGivesUpAfterThreeAttempts(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	buf := &syncBuffer{}
	a := newTestAlerter(t, config.Alert{Webhook: config.Webhook{URL: srv.URL}}, buf)
	a.notify(context.Background(), event(events.Error, ""))
	if n := atomic.LoadInt32(&hits); n != 3 {
		t.Fatalf("requests = %d, want 3", n)
	}
	if !strings.Contains(buf.String(), "alert delivery failed") {
		t.Fatalf("expected a failure log, got: %s", buf.String())
	}
}

func TestRetryStopsWhenContextDone(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	a := newTestAlerter(t, config.Alert{Webhook: config.Webhook{URL: srv.URL}}, &syncBuffer{})
	a.retryDelays = []time.Duration{time.Hour, time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	a.notify(ctx, event(events.Error, ""))
	if n := atomic.LoadInt32(&hits); n != 1 {
		t.Fatalf("requests = %d, want 1 (no retries after cancel)", n)
	}
}

func TestSecretsNeverLogged(t *testing.T) {
	const token = "987654:TOPSECRET-token"
	const hookSecret = "hooksecretvalue"

	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closed.URL
	closed.Close()

	buf := &syncBuffer{}
	a := newTestAlerter(t, config.Alert{
		Webhook:  config.Webhook{URL: closedURL + "/hook?key=" + hookSecret},
		Telegram: config.Telegram{BotToken: token, ChatID: "1"},
	}, buf)
	a.telegramBase = closedURL
	a.notify(context.Background(), event(events.Error, ""))

	logs := buf.String()
	if strings.Contains(logs, "TOPSECRET") {
		t.Fatalf("telegram token leaked into logs:\n%s", logs)
	}
	if strings.Contains(logs, hookSecret) {
		t.Fatalf("webhook query string leaked into logs:\n%s", logs)
	}
	if !strings.Contains(logs, "connection refused") {
		t.Fatalf("expected the underlying error in logs:\n%s", logs)
	}
}

func TestSecretsNeverLoggedWithUserinfo(t *testing.T) {
	const token = "987654:TOPSECRET-token"
	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	host := strings.TrimPrefix(closed.URL, "http://")
	closedURL := closed.URL
	closed.Close()

	buf := &syncBuffer{}
	a := newTestAlerter(t, config.Alert{
		Webhook:  config.Webhook{URL: "http://alice:hunter2pw@" + host + "/services/PATHSECRET?token=QUERYSECRET"},
		Telegram: config.Telegram{BotToken: token, ChatID: "1"},
	}, buf)
	a.telegramBase = closedURL
	a.notify(context.Background(), event(events.Error, ""))

	logs := buf.String()
	for _, secret := range []string{"hunter2pw", "PATHSECRET", "QUERYSECRET", "TOPSECRET", "/services", "/bot", "alice"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("%q leaked into logs:\n%s", secret, logs)
		}
	}
	if !strings.Contains(logs, "alert delivery failed") {
		t.Fatalf("expected failure logs:\n%s", logs)
	}
}

func TestScrubberRedactedUserinfo(t *testing.T) {
	s := newScrubber("https://alice:hunter2pw@hooks.example.com/p/SECRET?t=Q", "")
	u, _ := url.Parse("https://alice:hunter2pw@hooks.example.com/p/SECRET?t=Q")
	for _, in := range []string{
		`Post "https://alice:***@hooks.example.com/p/SECRET?t=Q": EOF`,
		`Post "` + u.Redacted() + `": EOF`,
		`Post "` + u.String() + `": EOF`,
	} {
		out := s.Replace(in)
		if strings.Contains(out, "SECRET") || strings.Contains(out, "?t=Q") || strings.Contains(out, "hunter2pw") {
			t.Fatalf("form survived: %s -> %s", in, out)
		}
	}
}

func TestCooldownKeyedOnClientForSpoofableAddresses(t *testing.T) {
	a := New(config.Alert{Cooldown: config.Duration(time.Hour)}, slog.New(slog.NewTextHandler(&syncBuffer{}, nil)))
	now := time.Now()
	replay := func(addr, client string) events.Event {
		e := event(events.SPAReplay, addr)
		e.Client = client
		return e
	}
	a.markSent(replay("203.0.113.1", "laptop"), now)
	if a.due(replay("198.51.100.9", "laptop"), now.Add(time.Second)) {
		t.Error("same client from another (spoofed) address must stay inside the cooldown")
	}
	if !a.due(replay("203.0.113.1", "phone"), now.Add(time.Second)) {
		t.Error("a different client should have its own cooldown")
	}
	a.markSent(event(events.TarpitPressure, "203.0.113.1"), now)
	if a.due(event(events.TarpitPressure, "203.0.113.1"), now.Add(time.Second)) {
		t.Error("same address without client should be suppressed")
	}
	if !a.due(event(events.TarpitPressure, "203.0.113.2"), now.Add(time.Second)) {
		t.Error("different address without client should not be suppressed")
	}
}

func TestScrubber(t *testing.T) {
	s := newScrubber("https://hooks.example.com/x?key=QSECRET", "123:TOKEN-ABC")
	in := `Post "https://api.telegram.org/bot123:TOKEN-ABC/sendMessage": dial tcp refused; ` +
		`Post "https://hooks.example.com/x?key=QSECRET": EOF`
	out := s.Replace(in)
	if strings.Contains(out, "TOKEN-ABC") || strings.Contains(out, "QSECRET") {
		t.Fatalf("secret survived scrubbing: %s", out)
	}
	if !strings.Contains(out, "https://hooks.example.com") {
		t.Fatalf("webhook scheme and host should remain: %s", out)
	}
}

func TestFormat(t *testing.T) {
	tests := []struct {
		name string
		e    events.Event
		host string
		want string
	}{
		{
			name: "all fields",
			e: events.Event{
				Kind: events.SPAReplay, Addr: netip.MustParseAddr("203.0.113.9"),
				Port:   model.PortSpec{Proto: model.TCP, Port: 22},
				Client: "alice", Detail: "replay of seq 7",
			},
			host: "h1",
			want: "[kapand@h1] Replayed knock detected\naddress 203.0.113.9, port tcp/22, client alice, replay of seq 7",
		},
		{
			name: "kind only",
			e:    events.Event{Kind: events.DaemonStarted},
			host: "h2",
			want: "[kapand@h2] Daemon started",
		},
		{
			name: "unknown kind uses the kind string",
			e:    events.Event{Kind: events.Kind("mystery")},
			host: "h3",
			want: "[kapand@h3] mystery",
		},
		{
			name: "grant issued title",
			e:    events.Event{Kind: events.GrantIssued, Client: "bob"},
			host: "h4",
			want: "[kapand@h4] Port opened\nclient bob",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Format(tc.e, tc.host); got != tc.want {
				t.Fatalf("Format() =\n%q\nwant\n%q", got, tc.want)
			}
		})
	}
}

func TestFullQueueDoesNotBlockRun(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseFn := func() { releaseOnce.Do(func() { close(release) }) }

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(releaseFn) // runs before srv.Close, so the handler can return

	buf := &syncBuffer{}
	a := newTestAlerter(t, config.Alert{Webhook: config.Webhook{URL: srv.URL}}, buf)
	in, stop := startServe(t, a)

	for i := 0; i < 1000; i++ {
		e := events.Event{Kind: events.Error, Addr: netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})}
		select {
		case in <- e:
		case <-time.After(2 * time.Second):
			t.Fatalf("serve stopped reading after %d events", i)
		}
	}
	waitFor(t, 5*time.Second, "queue-full warning", func() bool {
		return strings.Contains(buf.String(), "alert queue full")
	})

	stopped := make(chan struct{})
	go func() {
		stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(flushTimeout + 3*time.Second):
		t.Fatal("serve did not return after cancel while the worker was blocked")
	}
}

func TestRunReturnsOnCancel(t *testing.T) {
	srv := newRecordingServer(t)
	a := newTestAlerter(t, config.Alert{Webhook: config.Webhook{URL: srv.URL}}, &syncBuffer{})
	bus := events.New()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		a.Run(ctx, bus.Subscribe(SubscriptionBuffer))
		close(done)
	}()

	waitFor(t, 5*time.Second, "delivery through the bus", func() bool {
		bus.Publish(event(events.DaemonStarted, ""))
		return srv.count() > 0
	})

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after context cancel")
	}
}

func TestShutdownFlushesQueuedAlerts(t *testing.T) {
	srv := newRecordingServer(t)
	a := newTestAlerter(t, config.Alert{Webhook: config.Webhook{URL: srv.URL}}, &syncBuffer{})
	in, stop := startServe(t, a)

	in <- event(events.DaemonStopping, "")
	stop()
	if n := srv.count(); n != 1 {
		t.Fatalf("delivered %d alerts during flush, want 1", n)
	}
}

func TestEveryKindHasTitle(t *testing.T) {
	for _, k := range events.Kinds() {
		if titles[k] == "" {
			t.Errorf("no title for %q", k)
		}
	}
	for k := range titles {
		if !k.Valid() {
			t.Errorf("title for unknown kind %q", k)
		}
	}
}
