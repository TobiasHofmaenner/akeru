package observe

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/state"
)

var (
	clock   = time.Date(2030, 1, 2, 3, 4, 5, 678_000_000, time.UTC)
	holding = state.Snapshot{State: state.Holding, Pair: state.Pair{Epoch: 1_900_000_000_123}}
	locked  = state.Snapshot{State: state.Locked, Pair: state.Pair{Epoch: 1_900_000_000_123, Locked: true}}
	node1   = netip.MustParseAddr("192.0.2.11")
)

func newObserver(log io.Writer, s state.Snapshot) *Observer {
	return New(slog.New(slog.NewJSONHandler(log, nil)), func() time.Time { return clock }, "v1.2.3", "c0ffee", Sources{
		Snapshot: func() state.Snapshot { return s },
		Peers: func() map[string]int {
			return map[string]int{"Empty": 0, "Holding": 1, "Locked": 0, "unreachable": 2}
		},
		Expiry: func() map[string]time.Time {
			return map[string]time.Time{"tls.crt": time.Unix(1_950_000_000, 0), "ca.crt": time.Unix(2_000_000_000, 0)}
		},
		Dropped: func() uint64 { return 7 },
	})
}

func TestAuditEvent(t *testing.T) {
	tests := []struct {
		name  string
		state state.Snapshot
		event Event
		want  map[string]any
	}{
		{
			name:  "successful request",
			state: holding,
			event: Event{Operation: OpUnseal, Result: ResultOK, Node: "node-1", Source: node1},
			want: map[string]any{
				"level": "INFO", "operation": "unseal", "result": "ok", "node": "node-1", "source": "192.0.2.11", "fingerprint": "",
				"pair": map[string]any{"epoch": 1_900_000_000_123.0, "locked": false},
			},
		},
		{
			name:  "refused connection from an IPv4-mapped address",
			state: holding,
			event: Event{
				Operation: OpConnection, Result: ResultRefused, Reason: ReasonAddress,
				Source: netip.MustParseAddr("::ffff:192.0.2.99"), Err: errors.New("not in the\n\"inventory\""),
			},
			want: map[string]any{
				"level": "WARN", "operation": "connection", "result": "refused", "node": "", "source": "192.0.2.99", "fingerprint": "",
				"reason": "address", "error": "not in the\n\"inventory\"",
				"pair": map[string]any{"epoch": 1_900_000_000_123.0, "locked": false},
			},
		},
		{
			name:  "lock by a client",
			state: locked,
			event: Event{Operation: OpLock, Result: ResultOK, Source: netip.MustParseAddr("2001:db8::1"), Fingerprint: "abcd"},
			want: map[string]any{
				"level": "INFO", "operation": "lock", "result": "ok", "node": "", "source": "2001:db8::1", "fingerprint": "abcd",
				"pair": map[string]any{"epoch": 1_900_000_000_123.0, "locked": true},
			},
		},
		{
			name:  "failure without an address",
			state: holding,
			event: Event{Operation: OpKeyReceived, Result: ResultFailed, Node: "node-2", Err: errors.New("timeout")},
			want: map[string]any{
				"level": "WARN", "operation": "key-received", "result": "failed", "node": "node-2", "source": "", "fingerprint": "",
				"error": "timeout",
				"pair":  map[string]any{"epoch": 1_900_000_000_123.0, "locked": false},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var log bytes.Buffer
			newObserver(&log, tt.state).Record(tt.event)

			if n := strings.Count(log.String(), "\n"); n != 1 {
				t.Fatalf("%d lines, want 1: %s", n, log.String())
			}
			var got map[string]any
			if err := json.Unmarshal(log.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			tt.want["msg"] = "audit"
			tt.want["time"] = "2030-01-02T03:04:05.678Z"
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %v\nwant %v", got, tt.want)
			}
		})
	}
}

func TestAuditIgnoresLevel(t *testing.T) {
	var log bytes.Buffer
	o := newObserver(&log, holding)
	o.log = slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelError}))
	o.Record(Event{Operation: OpSeal, Result: ResultOK, Node: "node-1", Source: node1})
	if log.Len() == 0 {
		t.Error("the event is missing in a log that shows only errors")
	}
}

// readLog returns the lines of a log.
func readLog(t *testing.T, log *bytes.Buffer) []map[string]any {
	t.Helper()
	var lines []map[string]any
	for line := range bytes.Lines(log.Bytes()) {
		var fields map[string]any
		if err := json.Unmarshal(line, &fields); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, fields)
	}
	return lines
}

// Refusals and failures are written once per reason and source until the next Flush, which tells how many are missing.
func TestRepeatedLines(t *testing.T) {
	stranger, other := netip.MustParseAddr("192.0.2.99"), netip.MustParseAddr("192.0.2.98")
	refused := Event{Operation: OpConnection, Result: ResultRefused, Reason: ReasonAddress, Source: stranger, Err: errors.New("first")}
	mapped, limit, otherSource := refused, refused, refused
	mapped.Source = netip.AddrFrom16(stranger.As16())
	limit.Reason, otherSource.Source = ReasonLimit, other
	failed := Event{Operation: OpKeyReceived, Result: ResultFailed, Node: "node-2", Source: node1}
	released := Event{Operation: OpUnseal, Result: ResultOK, Node: "node-1", Source: node1}

	var log bytes.Buffer
	o := newObserver(&log, holding)
	for range 5 {
		for _, e := range []Event{refused, mapped, limit, otherSource, failed, released} {
			o.Record(e)
		}
	}
	lines := readLog(t, &log)
	if want := 4 + 5; len(lines) != want { // each kind once, and every released passphrase
		t.Fatalf("%d lines, want %d", len(lines), want)
	}
	if lines[0]["error"] != "first" || lines[0]["omitted"] != nil {
		t.Errorf("the first line is not complete: %v", lines[0])
	}

	log.Reset()
	o.Flush()
	got := make(map[string]float64)
	for _, l := range readLog(t, &log) {
		if l["level"] != "WARN" || l["msg"] != "audit" {
			t.Errorf("got %v", l)
		}
		got[fmt.Sprint(l["operation"], " ", l["result"], " ", l["reason"], " ", l["node"], " ", l["source"])] = l["omitted"].(float64)
	}
	want := map[string]float64{
		"connection refused address  192.0.2.99":      9,
		"connection refused limit  192.0.2.99":        4,
		"connection refused address  192.0.2.98":      4,
		"key-received failed <nil> node-2 192.0.2.11": 4,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}

	log.Reset()
	o.Flush()
	if log.Len() > 0 {
		t.Errorf("nothing was left out since the last call, but it wrote %s", log.String())
	}
	o.Record(refused)
	if len(readLog(t, &log)) != 1 {
		t.Error("the refusal is not written again")
	}
	requests := parse(t, string(o.metrics()))["akeru_rejected_connections_total counter"][`{reason="address"}`]
	if requests != 16 {
		t.Errorf("the metric counts %v refusals, want all 16", requests)
	}
}

// Neither the log nor the memory grows with the number of unknown addresses. Nodes keep their own lines.
func TestManyStrangers(t *testing.T) {
	var log bytes.Buffer
	o := newObserver(&log, holding)
	const strangers = 10_000
	for range 2 {
		for i := range strangers {
			source := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 14: byte(i >> 8), 15: byte(i)})
			o.Record(Event{Operation: OpConnection, Result: ResultRefused, Reason: ReasonAddress, Source: source})
		}
	}
	o.Record(Event{Operation: OpConnection, Result: ResultRefused, Reason: ReasonLimit, Node: "node-1", Source: node1})
	if n := len(o.repeats.omitted); n > maxStrangers+2 {
		t.Errorf("%d entries", n)
	}
	written := readLog(t, &log)
	if len(written) != maxStrangers+2 {
		t.Errorf("%d lines", len(written))
	}
	if last := written[len(written)-1]; last["node"] != "node-1" {
		t.Errorf("the line of the node is missing, the last one is %v", last)
	}

	log.Reset()
	o.Flush()
	var omitted float64
	for _, l := range readLog(t, &log) {
		omitted += l["omitted"].(float64)
	}
	if want := float64(2*strangers - maxStrangers - 1); omitted != want {
		t.Errorf("%v lines left out, want %v", omitted, want)
	}
}

func TestLongErrors(t *testing.T) {
	var log bytes.Buffer
	newObserver(&log, holding).Record(Event{
		Operation: OpConnection, Result: ResultRefused, Reason: ReasonHandshake, Err: errors.New(strings.Repeat("\x00\u00e9", 100_000)),
	})
	if log.Len() > 3000 {
		t.Errorf("the line has %d bytes", log.Len())
	}
	if text := Text(errors.New(strings.Repeat("a", maxText))); len(text) != maxText {
		t.Errorf("a text of the largest length was cut to %q", text)
	}
	// The cut is in the middle of a character of two bytes.
	if text := Text(errors.New("a" + strings.Repeat("\u00e9", maxText))); text != "a"+strings.Repeat("\u00e9", (maxText-1)/2)+" [cut]" {
		t.Errorf("got %q", text)
	}
}

func TestMetrics(t *testing.T) {
	o := newObserver(io.Discard, holding)
	for _, e := range []Event{
		{Operation: OpSeal, Result: ResultOK, Node: "node-1", Source: node1},
		{Operation: OpUnseal, Result: ResultOK, Node: "node-1", Source: node1},
		{Operation: OpUnseal, Result: ResultOK, Node: "node-1", Source: node1},
		{Operation: OpUnseal, Result: ResultRefused, Node: "node-2", Source: netip.MustParseAddr("192.0.2.12")},
		{Operation: OpUnlock, Result: ResultOK, Source: netip.MustParseAddr("192.0.2.50")},
		{Operation: OpKeySent, Result: ResultOK, Node: "node-2"},
		{Operation: OpKeyReceived, Result: ResultFailed, Node: "node-3"},
		{Operation: OpConnection, Result: ResultRefused, Reason: ReasonLimit, Node: "node-1", Source: node1},
	} {
		o.Record(e)
	}

	want := map[string]map[string]float64{
		"akeru_state gauge": {
			`{state="Empty"}`: 0, `{state="Holding"}`: 1, `{state="Locked"}`: 0,
		},
		"akeru_epoch_seconds gauge": {"": 1_900_000_000.123},
		"akeru_peers gauge": {
			`{state="Empty"}`: 0, `{state="Holding"}`: 1, `{state="Locked"}`: 0, `{state="unreachable"}`: 2,
		},
		"akeru_certificate_expiry_timestamp_seconds gauge": {
			`{name="ca.crt"}`: 2_000_000_000, `{name="tls.crt"}`: 1_950_000_000,
		},
		"akeru_build_info gauge":                {`{version="v1.2.3",config="c0ffee"}`: 1},
		"akeru_log_lines_dropped_total counter": {"": 7},
		"akeru_requests_total counter": {
			`{node="node-1",operation="seal",result="ok"}`:        1,
			`{node="node-1",operation="unseal",result="ok"}`:      2,
			`{node="node-2",operation="unseal",result="refused"}`: 1,
			`{node="",operation="unlock",result="ok"}`:            1,
		},
		"akeru_rejected_connections_total counter": {
			`{reason="address"}`: 0, `{reason="certificate"}`: 0, `{reason="handshake"}`: 0, `{reason="limit"}`: 1,
		},
		"akeru_last_unseal_timestamp_seconds gauge": {`{node="node-1"}`: float64(clock.UnixMilli()) / 1000},
		"akeru_key_transfers_total counter": {
			`{direction="received",result="failed"}`: 1, `{direction="received",result="ok"}`: 0,
			`{direction="received",result="refused"}`: 0, `{direction="sent",result="failed"}`: 0,
			`{direction="sent",result="ok"}`: 1, `{direction="sent",result="refused"}`: 0,
		},
	}
	got := parse(t, string(o.metrics()))
	for name := range want {
		if !reflect.DeepEqual(got[name], want[name]) {
			t.Errorf("%s:\ngot  %v\nwant %v", name, got[name], want[name])
		}
		delete(got, name)
	}
	if len(got) != 0 {
		t.Errorf("metrics that the design does not list: %v", got)
	}
}

// An alert on a metric that does not exist never fires, and nobody notices that.
func TestMetricNames(t *testing.T) {
	read := func(name string) string {
		data, err := os.ReadFile("../../" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	exported := make(map[string]bool) // name and type
	names := make(map[string]bool)
	for metric := range parse(t, string(newObserver(io.Discard, holding).metrics())) {
		exported[metric] = true
		name, _, _ := strings.Cut(metric, " ")
		names[name] = true
	}
	used := regexp.MustCompile(`akeru_[a-z_]+`).FindAllString(read("deploy/alerts/akeru.yaml"), -1)
	if len(used) == 0 {
		t.Error("found no metric in the alert rules")
	}
	for _, name := range used {
		if !names[name] {
			t.Errorf("the alert rules use %s, which is not exported", name)
		}
	}

	documented := make(map[string]bool)
	for _, row := range regexp.MustCompile("(?m)^\\| `(akeru_[a-z_]+)` \\| (gauge|counter) \\|").FindAllStringSubmatch(read("docs/design.md"), -1) {
		documented[row[1]+" "+row[2]] = true
	}
	if !maps.Equal(exported, documented) {
		t.Errorf("exported are  %v\nsection 8.7 of the design lists %v", exported, documented)
	}
}

func TestMetricsState(t *testing.T) {
	for _, s := range []state.State{state.Empty, state.Holding, state.Locked} {
		got := parse(t, string(newObserver(io.Discard, state.Snapshot{State: s}).metrics()))
		for label, value := range got["akeru_state gauge"] {
			if (value == 1) != (label == `{state="`+string(s)+`"}`) {
				t.Errorf("in state %s: akeru_state%s is %v", s, label, value)
			}
		}
	}
}

// Many different strangers must not make the output grow.
func TestUnlistedAddressesCreateNoSeries(t *testing.T) {
	o := newObserver(io.Discard, holding)
	refuse := func(i int) {
		source := netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
		o.Record(Event{Operation: OpConnection, Result: ResultRefused, Reason: ReasonAddress, Source: source})
		o.Record(Event{Operation: OpStatus, Result: ResultRefused, Source: source, Fingerprint: fmt.Sprint(i)})
	}
	refuse(0)
	before := parse(t, string(o.metrics()))
	for i := range 200 {
		refuse(i)
	}
	after := parse(t, string(o.metrics()))
	for name := range before {
		if len(before[name]) != len(after[name]) {
			t.Errorf("%s has %d series, before %d", name, len(after[name]), len(before[name]))
		}
	}
	if got := after["akeru_rejected_connections_total counter"][`{reason="address"}`]; got != 201 {
		t.Errorf("%v rejected connections, want 201", got)
	}
}

func TestLabelsEscape(t *testing.T) {
	const value = "back\\slash \"quote\"\nline \\n"
	text := labels("name", value, "other", "plain")
	if want := `{name="back\\slash \"quote\"\nline \\n",other="plain"}`; text != want {
		t.Fatalf("got %s, want %s", text, want)
	}
	got, err := parseLabels(text)
	if err != nil {
		t.Fatal(err)
	}
	if got["name"] != value || got["other"] != "plain" {
		t.Errorf("read back as %q", got)
	}
}

func TestConcurrentUse(t *testing.T) {
	o := newObserver(io.Discard, holding)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				o.Record(Event{Operation: OpUnseal, Result: ResultOK, Node: "node-1", Source: node1})
				o.metrics()
			}
		})
	}
	wg.Wait()
	got := parse(t, string(o.metrics()))["akeru_requests_total counter"][`{node="node-1",operation="unseal",result="ok"}`]
	if got != 400 {
		t.Errorf("%v requests counted, want 400", got)
	}
}

func TestHandler(t *testing.T) {
	tests := []struct {
		method, path string
		state        state.State
		wantStatus   int
		wantBody     string // empty: not compared
	}{
		{"GET", "/livez", state.Empty, 200, "ok\n"},
		{"GET", "/livez", state.Locked, 200, "ok\n"},
		{"GET", "/readyz", state.Empty, 503, "Empty\n"},
		{"GET", "/readyz", state.Holding, 200, "Holding\n"},
		{"GET", "/readyz", state.Locked, 200, "Locked\n"},
		{"GET", "/metrics", state.Empty, 200, ""},
		{"POST", "/metrics", state.Holding, 405, ""},
		{"GET", "/", state.Holding, 404, ""},
		{"GET", "/v1/key", state.Holding, 404, ""},
		{"GET", "/debug/pprof/", state.Holding, 404, ""},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprint(tt.method, tt.path, tt.state), func(t *testing.T) {
			w := httptest.NewRecorder()
			h := newObserver(io.Discard, state.Snapshot{State: tt.state}).handler()
			h.ServeHTTP(w, httptest.NewRequest(tt.method, tt.path, nil))
			if w.Code != tt.wantStatus {
				t.Errorf("status %d, want %d", w.Code, tt.wantStatus)
			}
			if tt.wantBody != "" && w.Body.String() != tt.wantBody {
				t.Errorf("body %q, want %q", w.Body, tt.wantBody)
			}
		})
	}
}

func TestServe(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- newObserver(io.Discard, holding).Serve(ctx, l) }()

	client := http.Client{Transport: &http.Transport{}, Timeout: 10 * time.Second}
	resp, err := client.Get("http://" + l.Addr().String() + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/plain; version=0.0.4; charset=utf-8" {
		t.Errorf("content type %q", ct)
	}
	parse(t, string(body))

	cancel()
	if err := <-done; err != nil {
		t.Errorf("Serve returned %v after the end of its context", err)
	}
	if c, err := net.Dial("tcp", l.Addr().String()); err == nil {
		_ = c.Close()
		t.Error("the port is still open")
	}
}

func TestServeRefusesLargeHeaders(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = newObserver(io.Discard, holding).Serve(t.Context(), l) }()

	req, err := http.NewRequest("GET", "http://"+l.Addr().String()+"/livez", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Large", strings.Repeat("a", 4*maxHeaderBytes))
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("status %d", resp.StatusCode)
	}
}

func TestServeListenerFails(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	if err := newObserver(io.Discard, holding).Serve(t.Context(), l); !errors.Is(err, net.ErrClosed) {
		t.Errorf("got %v, want the error of the listener", err)
	}
}
