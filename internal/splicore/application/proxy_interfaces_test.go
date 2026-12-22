package application_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/ike-sh/Splicore/internal/splicore/application"
	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/client"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/engine/native"
	"github.com/ike-sh/Splicore/internal/splicore/nodeimport"
	httpproxy "github.com/ike-sh/Splicore/internal/splicore/protocol/http"
	"github.com/ike-sh/Splicore/internal/splicore/protocol/proxy"
	"github.com/ike-sh/Splicore/internal/splicore/protocol/socks5"
	"github.com/ike-sh/Splicore/internal/splicore/registry"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func enableProxyInterfaces(t *testing.T, s *application.Service, journal ...string) {
	t.Helper()
	r, e := registry.NewOutbounds(native.SOCKS5OutboundFactory{}, native.HTTPOutboundFactory{})
	if e != nil {
		t.Fatal(e)
	}
	if e = s.EnableClientRuntime(context.Background(), r, journal...); e != nil {
		t.Fatal(e)
	}
}

// Explicit echo I/O keeps the stdlib TCP splice pipe pool out of this fixture's
// descriptor accounting. All accepted targets are joined before test cleanup.
func phase20Echo(t *testing.T) access.Endpoint {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				b := make([]byte, 32768)
				for {
					n, e := c.Read(b)
					if n > 0 {
						if socks5.WriteFull(c, b[:n]) != nil {
							return
						}
					}
					if e != nil {
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() { _ = l.Close(); wg.Wait() })
	return access.Endpoint{Host: "127.0.0.1", Port: uint16(l.Addr().(*net.TCPAddr).Port)}
}
func proxyAuthInput(password string) *application.CredentialInput {
	b, _ := json.Marshal(map[string]string{"username": "synthetic", "password": password})
	return &application.CredentialInput{Kind: access.UsernamePassword, Value: string(b)}
}
func createProxyListener(t *testing.T, s *application.Service, kind string, auth bool) (client.LocalInbound, identity.ID) {
	t.Helper()
	i := client.LocalInbound{Name: "Phase20 " + kind, Kind: kind, Listen: access.Endpoint{Host: "127.0.0.1", Port: freePort(t)}, Auth: auth}
	result := clientApply(t, s, application.ClientMutation{Resource: "local-inbound", Action: "create", LocalInbound: &i})
	i.ID = result.ID
	if !auth {
		return i, ""
	}
	state, e := s.ClientStatus(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	reqid, _ := identity.NewID()
	a, _, e := s.CreateAccount(context.Background(), "Phase20 synthetic account", state.State.Revision, identity.Actor{Principal: "local-test", RequestID: reqid})
	if e != nil {
		t.Fatal(e)
	}
	result = clientApply(t, s, application.ClientMutation{Resource: "local-binding", Action: "create", Binding: &access.Binding{AccountID: a.ID, InboundID: i.ID, Enabled: true}, Credential: proxyAuthInput("fixture")})
	return i, result.ID
}
func phase20Stream(t *testing.T, i client.LocalInbound, target access.Endpoint, password string) {
	t.Helper()
	c, e := net.DialTimeout("tcp", net.JoinHostPort(i.Listen.Host, fmt.Sprint(i.Listen.Port)), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	var pair *socks5.Credentials
	if i.Auth {
		pair = &socks5.Credentials{Username: "synthetic", Password: password}
	}
	var reader io.Reader = c
	if i.Kind == "http" {
		r, e := httpproxy.Connect(c, target, pair)
		if e != nil {
			t.Fatal("HTTP CONNECT", e)
		}
		reader = r
	} else {
		if _, e = socks5.ClientHandshake(c, socks5.Connect, target, pair); e != nil {
			t.Fatal("SOCKS CONNECT", e)
		}
	}
	payload := []byte("Phase20 actual payload")
	if e = socks5.WriteFull(c, payload); e != nil {
		t.Fatal(e)
	}
	b := make([]byte, len(payload))
	if _, e = io.ReadFull(reader, b); e != nil || !bytes.Equal(b, payload) {
		t.Fatal("payload integrity", e)
	}
}
func phase20LocalUDP(t *testing.T, i client.LocalInbound, target access.Endpoint) {
	t.Helper()
	control, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", i.Listen.Port), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer control.Close()
	_ = control.SetDeadline(time.Now().Add(3 * time.Second))
	var pair *socks5.Credentials
	if i.Auth {
		pair = &socks5.Credentials{Username: "synthetic", Password: "fixture"}
	}
	bind, e := socks5.ClientHandshake(control, socks5.UDPAssociate, access.Endpoint{Host: "0.0.0.0"}, pair)
	if e != nil {
		t.Fatal(e)
	}
	udp, e := net.DialTimeout("udp", net.JoinHostPort(bind.Host, fmt.Sprint(bind.Port)), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	_ = udp.SetDeadline(time.Now().Add(3 * time.Second))
	frame, e := socks5.EncodePacket(target, []byte("Phase20 UDP payload"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = udp.Write(frame); e != nil {
		t.Fatal(e)
	}
	b := make([]byte, 2048)
	n, e := udp.Read(b)
	if e != nil {
		t.Fatal("UDP response", e)
	}
	dst, p, e := socks5.ParsePacket(b[:n])
	if e != nil || dst != target || string(p) != "Phase20 UDP payload" {
		t.Fatal("UDP payload integrity", e)
	}
}

type phase20Resources struct{ Goroutines, FDs, Listeners, Sessions, UDPWorkers int }

type phase20ResourceAvailability struct{ FDs, Status, StackComplete bool }

type phase20ResourceFailure struct {
	Check                   string
	Baseline, Actual, Limit int
}

type phase20CategoryCount struct {
	Category string
	Count    int
}

const phase20GoroutineStackSize = 128 << 10

type phase20GoroutineSample struct {
	origin              time.Time
	stack               []byte
	before, after       int
	beginNS, endNS      int64
	observed, truncated bool
}

// The first count is the only count returned to the resource assertion.
// The stack and the second count bracket a diagnostic, not an atomic census.
func phase20ObserveGoroutineCount(sample *phase20GoroutineSample, num func() int, stack func([]byte, bool) int, since func(time.Time) time.Duration) int {
	before := num()
	if sample == nil {
		return before
	}
	sample.before = before
	sample.beginNS = since(sample.origin).Nanoseconds()
	n := stack(sample.stack, true)
	sample.endNS = since(sample.origin).Nanoseconds()
	sample.after = num()
	sample.truncated = n == len(sample.stack)
	sample.stack = sample.stack[:n]
	sample.observed = true
	return before
}

// Only execution frames are classified. In particular, a created-by line for
// Manager.accept must not make its session goroutine a listener.
var phase20NearCategories = [...]string{
	"testing", "sql_opener", "sql_tx_wait", "sql_rows_wait", "echo_accept", "echo_connection",
	"client_listener", "client_session", "client_udp", "runtime_background", "unknown",
}

const (
	phase20SQLTxWait   = 2
	phase20SQLRowsWait = 3
)

func phase20NearCategory(frame string) int {
	const app = "github.com/ike-sh/Splicore/internal/splicore/application_test."
	const manager = "github.com/ike-sh/Splicore/internal/splicore/clientruntime.(*Manager)."
	switch frame {
	case "testing.tRunner", "testing.(*T).Run":
		return 0
	case "database/sql.(*DB).connectionOpener", "database/sql.(*DB).connectionOpener-fm":
		return 1
	// Before the watcher first runs, Go 1.26 can report only its launch wrapper.
	case "database/sql.(*Tx).awaitDone", "database/sql.(*DB).beginDC.gowrap1":
		return phase20SQLTxWait
	case "database/sql.(*Rows).awaitDone", "database/sql.(*Rows).initContextClose.gowrap1":
		return phase20SQLRowsWait
	case app + "phase20Echo.func1":
		return 4
	case app + "phase20Echo.func1.1":
		return 5
	case manager + "accept":
		return 6
	case manager + "serve":
		return 7
	case manager + "serveUDP", "github.com/ike-sh/Splicore/internal/splicore/engine/native.(*socksPacket).watch":
		return 8
	case "runtime.forcegchelper", "runtime.bgsweep", "runtime.bgscavenge", "runtime.runFinalizers", "runtime.runCleanups", "runtime.gcBgMarkWorker":
		return 9
	}
	if strings.HasPrefix(frame, manager+"serveUDP.func") {
		return 8
	}
	if strings.HasPrefix(frame, manager+"serveStream.func") {
		return 7
	}
	return len(phase20NearCategories) - 1
}

type phase20ParsedGoroutines struct {
	counts   [len(phase20NearCategories)]int
	captured int
	complete bool
}

func phase20ParseNearGoroutines(stack []byte, truncated bool) phase20ParsedGoroutines {
	result := phase20ParsedGoroutines{complete: !truncated && bytes.HasSuffix(stack, []byte{'\n'})}
	seen := map[uint64]bool{}
	unknown := len(phase20NearCategories) - 1
	for block := range strings.SplitSeq(strings.TrimSpace(string(stack)), "\n\n") {
		header, body, found := strings.Cut(block, "\n")
		id, state, br := strings.Cut(strings.TrimPrefix(header, "goroutine "), " [")
		gid, err := strconv.ParseUint(id, 10, 64)
		if !strings.HasPrefix(header, "goroutine ") || !br || len(state) <= 2 || !strings.HasSuffix(state, "]:") ||
			err != nil || gid == 0 || id[0] == '0' || seen[gid] {
			result.complete = false
			continue
		}
		seen[gid] = true
		category, frames := unknown, 0
		for line := range strings.SplitSeq(body, "\n") {
			if strings.Contains(line, "stack unavailable") || strings.HasPrefix(line, "...") {
				result.complete = false
				continue
			}
			if strings.HasPrefix(line, "created by ") || strings.HasPrefix(line, "\t") || line == "" {
				continue
			}
			if i := strings.LastIndexByte(line, '('); i > 0 && strings.HasSuffix(line, ")") {
				frames++
				if category == unknown {
					category = phase20NearCategory(line[:i])
				}
			} else {
				result.complete = false
			}
		}
		if !found || frames == 0 {
			result.complete = false
		}
		result.captured++
		result.counts[category]++
	}
	return result
}

func phase20LogGoroutineSample(t *testing.T, stage string, round int, sample *phase20GoroutineSample) {
	if !sample.observed {
		return
	}
	parsed := phase20ParseNearGoroutines(sample.stack, sample.truncated)
	var counts strings.Builder
	for i, name := range phase20NearCategories {
		fmt.Fprintf(&counts, " %s=%d", name, parsed.counts[i])
	}
	t.Logf("phase20_lifecycle stage=%s round=%d event=goroutine_sample result=observed num_before=%d num_after=%d stack_begin_ns=%d stack_end_ns=%d captured=%d truncated=%t parse_complete=%t%s",
		stage, round, sample.before, sample.after, sample.beginNS, sample.endNS, parsed.captured, sample.truncated, parsed.complete, counts.String())
}

// ClientStatus reads SQLite in a transaction. Rollback and Rows.Close cancel
// database/sql watchers without joining them. Wait only for those frames in
// this serial fixture, within the existing idle budget. Never poll the total
// count, subtract workers, or resample a failed assertion.
func phase20WaitSQL(deadline time.Time, scratch []byte, stack func([]byte, bool) int) (int, string) {
	initial := 0
	for first := true; ; first = false {
		n := stack(scratch, true)
		sample := phase20ParseNearGoroutines(scratch[:n], n == len(scratch))
		if !sample.complete {
			return initial, "incomplete"
		}
		pending := sample.counts[phase20SQLTxWait] + sample.counts[phase20SQLRowsWait]
		if first {
			initial = pending
		}
		if !time.Now().Before(deadline) {
			return initial, "timeout"
		}
		if pending == 0 {
			return initial, "ok"
		}
		runtime.Gosched()
	}
}

func phase20RequireSQLIdle(t *testing.T, stage string, round int, deadline time.Time, scratch []byte) {
	t.Helper()
	pending, result := phase20WaitSQL(deadline, scratch, runtime.Stack)
	t.Logf("phase20_lifecycle stage=%s round=%d event=sql_cleanup result=%s initial_watchers=%d", stage, round, result, pending)
	if result != "ok" {
		t.Fatal("SQL watcher cleanup", result)
	}
}

func phase20SampleObserved(s *application.Service, sample *phase20GoroutineSample) (phase20Resources, phase20ResourceAvailability) {
	r := phase20Resources{Goroutines: phase20ObserveGoroutineCount(sample, runtime.NumGoroutine, runtime.Stack, time.Since)}
	availability := phase20ResourceAvailability{}
	fd, e := os.ReadDir("/proc/self/fd")
	if e == nil {
		r.FDs = len(fd)
		availability.FDs = true
	}
	state, e := s.ClientStatus(context.Background())
	if e == nil {
		availability.Status = true
		r.Sessions = len(state.Sessions)
		if state.Health == "healthy" {
			r.Listeners = len(state.LocalStats)
		}
	}
	stack := make([]byte, 1<<20)
	n := runtime.Stack(stack, true)
	availability.StackComplete = n < len(stack)
	r.UDPWorkers = bytes.Count(stack[:n], []byte("proxy_outbound.go")) + bytes.Count(stack[:n], []byte("clientruntime.(*Manager).serveUDP.func"))
	return r, availability
}

func phase20Sample(s *application.Service) phase20Resources {
	r, _ := phase20SampleObserved(s, nil)
	return r
}

func phase20LogResources(t *testing.T, stage string, round int, event, result string, stopped bool, r phase20Resources, availability phase20ResourceAvailability) {
	t.Helper()
	t.Logf("phase20_lifecycle stage=%s round=%d event=%s result=%s stopped=%t goroutines=%d fds=%d listeners=%d sessions=%d udp_workers=%d fds_known=%t status_known=%t stack_complete=%t",
		stage, round, event, result, stopped, r.Goroutines, r.FDs, r.Listeners, r.Sessions, r.UDPWorkers,
		availability.FDs, availability.Status, availability.StackComplete)
}

func phase20LogResourcePair(t *testing.T, start phase20Resources, startAvailability phase20ResourceAvailability, end phase20Resources, endAvailability phase20ResourceAvailability) {
	t.Helper()
	t.Logf("phase20_lifecycle stage=final round=25 event=resource_check result=observed baseline_goroutines=%d baseline_fds=%d baseline_listeners=%d baseline_sessions=%d baseline_udp_workers=%d baseline_fds_known=%t baseline_status_known=%t baseline_stack_complete=%t final_goroutines=%d final_fds=%d final_listeners=%d final_sessions=%d final_udp_workers=%d final_fds_known=%t final_status_known=%t final_stack_complete=%t",
		start.Goroutines, start.FDs, start.Listeners, start.Sessions, start.UDPWorkers,
		startAvailability.FDs, startAvailability.Status, startAvailability.StackComplete,
		end.Goroutines, end.FDs, end.Listeners, end.Sessions, end.UDPWorkers,
		endAvailability.FDs, endAvailability.Status, endAvailability.StackComplete)
}

func phase20RuntimeAction(t *testing.T, s *application.Service, stage string, round int, action string) {
	t.Helper()
	event := "runtime_" + action
	mutation := application.ClientMutation{Resource: "runtime", Action: action}
	document, _ := json.Marshal(mutation)
	plan, err := s.PlanClient(context.Background(), document)
	if err != nil {
		t.Logf("phase20_lifecycle stage=%s round=%d event=%s result=plan_error", stage, round, event)
		t.Fatal("plan", err)
	}
	_, err = s.ApplyClient(context.Background(), application.ApplyRequest{Document: document, Digest: plan.Digest, Revision: plan.Revision})
	if err != nil {
		t.Logf("phase20_lifecycle stage=%s round=%d event=%s result=apply_error", stage, round, event)
		t.Fatal("apply", err)
	}
}

func phase20IdleResult(err error) string {
	if err == nil {
		return "ok"
	}
	return "error"
}

func phase20StoppedFailures(start, end phase20Resources) []phase20ResourceFailure {
	var failures []phase20ResourceFailure
	if end.FDs != start.FDs {
		failures = append(failures, phase20ResourceFailure{"fds", start.FDs, end.FDs, start.FDs})
	}
	if end.Sessions != 0 {
		failures = append(failures, phase20ResourceFailure{"sessions", 0, end.Sessions, 0})
	}
	if end.UDPWorkers != 0 {
		failures = append(failures, phase20ResourceFailure{"udp_workers", 0, end.UDPWorkers, 0})
	}
	return failures
}

func phase20FinalGoroutineExceeded(start, end phase20Resources) bool {
	return end.Goroutines > start.Goroutines+1
}

func phase20FinalFailure(start, end phase20Resources) phase20ResourceFailure {
	return phase20ResourceFailure{"goroutines", start.Goroutines, end.Goroutines, start.Goroutines + 1}
}

func phase20LogFailure(t *testing.T, round int, failure phase20ResourceFailure) {
	t.Helper()
	t.Logf("phase20_lifecycle stage=assertion round=%d event=failure result=fail check=%s baseline=%d actual=%d limit=%d",
		round, failure.Check, failure.Baseline, failure.Actual, failure.Limit)
}

func phase20GoroutineCategory(block string) string {
	switch {
	case strings.Contains(block, "application_test.phase20Echo.func1.1"):
		return "echo_connection"
	case strings.Contains(block, "application_test.phase20Echo.func1"):
		return "echo_accept"
	case strings.Contains(block, "clientruntime.(*Manager).accept"):
		return "client_listener"
	case strings.Contains(block, "clientruntime.(*Manager).serveUDP"):
		return "client_udp"
	case strings.Contains(block, "database/sql.(*DB).connectionOpener"):
		return "sql"
	case strings.Contains(block, "testing.tRunner"), strings.Contains(block, "testing.(*T).Run"):
		return "testing"
	case strings.Contains(block, "runtime.forcegchelper"), strings.Contains(block, "runtime.bgsweep"),
		strings.Contains(block, "runtime.bgscavenge"), strings.Contains(block, "runtime.runfinq"),
		strings.Contains(block, "runtime.cleanup"):
		return "runtime_background"
	default:
		return "unknown"
	}
}

func phase20GoroutineCategories(stack []byte) []phase20CategoryCount {
	counts := map[string]int{}
	for _, block := range strings.Split(strings.TrimSpace(string(stack)), "\n\n") {
		if strings.HasPrefix(block, "goroutine ") {
			counts[phase20GoroutineCategory(block)]++
		}
	}
	categories := []string{"testing", "sql", "echo_accept", "echo_connection", "client_listener", "client_udp", "runtime_background", "unknown"}
	result := make([]phase20CategoryCount, 0, len(categories))
	for _, category := range categories {
		result = append(result, phase20CategoryCount{category, counts[category]})
	}
	return result
}

func phase20LogGoroutineCategories(t *testing.T) {
	t.Helper()
	stack := make([]byte, 1<<20)
	n := runtime.Stack(stack, true)
	truncated := n == len(stack)
	categories := phase20GoroutineCategories(stack[:n])
	captured := 0
	for _, category := range categories {
		captured += category.Count
	}
	t.Logf("phase20_lifecycle stage=classification round=25 event=goroutine_snapshot result=observed captured=%d truncated=%t", captured, truncated)
	for _, category := range categories {
		t.Logf("phase20_lifecycle stage=classification round=25 event=goroutine_category result=observed category=%s count=%d", category.Category, category.Count)
	}
}

func phase20FDCategory(target string) string {
	switch {
	case strings.HasPrefix(target, "socket:"):
		return "socket"
	case strings.HasPrefix(target, "pipe:"):
		return "pipe"
	case strings.HasPrefix(target, "anon_inode:"):
		return "anon_inode"
	case strings.HasPrefix(target, "/"):
		return "file"
	default:
		return "unknown"
	}
}

func phase20LogFDCategories(t *testing.T) {
	t.Helper()
	counts := map[string]int{}
	result := "observed"
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		result = "unavailable"
	} else {
		for _, fd := range fds {
			target, readErr := os.Readlink("/proc/self/fd/" + fd.Name())
			if readErr != nil {
				counts["unknown"]++
				continue
			}
			counts[phase20FDCategory(target)]++
		}
	}
	for _, category := range []string{"socket", "pipe", "anon_inode", "file", "unknown"} {
		t.Logf("phase20_lifecycle stage=warmup round=0 event=fd_category result=%s category=%s count=%d", result, category, counts[category])
	}
}
func TestPhase20ProxyLifetimeAuthRotation25(t *testing.T) {
	ctx := context.Background()
	s, store := setupProtocols(t, filepath.Join(t.TempDir(), "state", "state.db"), nil, registry.NativeCore)
	defer stop(t, s, store)
	var baselineSample, stoppedSample, finalSample phase20GoroutineSample
	origin := time.Now()
	for _, sample := range []*phase20GoroutineSample{&baselineSample, &stoppedSample, &finalSample} {
		sample.origin = origin
		sample.stack = make([]byte, phase20GoroutineStackSize)
	}
	// Keep parsing and diagnostics logging out of the measurement window.
	// This also emits the observed prefix if a lifecycle assertion calls Fatal.
	defer func() {
		phase20LogGoroutineSample(t, "baseline", 0, &baselineSample)
		phase20LogGoroutineSample(t, "stopped", 25, &stoppedSample)
		phase20LogGoroutineSample(t, "final", 25, &finalSample)
	}()
	enableProxyInterfaces(t, s)
	echo := phase20Echo(t)
	var listeners []client.LocalInbound
	var bindings []identity.ID
	for _, kind := range []string{"socks5", "http", "mixed"} {
		i, b := createProxyListener(t, s, kind, true)
		listeners = append(listeners, i)
		bindings = append(bindings, b)
	}
	phase20RuntimeAction(t, s, "setup", 0, "stop")
	start, startAvailability := phase20SampleObserved(s, nil)
	t.Log("phase20_lifecycle stage=setup round=0 event=runtime_stop result=ok")
	peak := start
	for cycle := range 26 {
		stage := "round"
		if cycle == 0 {
			stage = "warmup"
		}
		phase20RuntimeAction(t, s, stage, cycle, "start")
		t.Logf("phase20_lifecycle stage=%s round=%d event=runtime_start result=ok", stage, cycle)
		for j, i := range listeners {
			for range 8 {
				phase20Stream(t, i, echo, "fixture")
			}
			clientApply(t, s, application.ClientMutation{Resource: "local-binding", Action: "rotate", ID: bindings[j], Credential: proxyAuthInput("rotated-fixture")})
			phase20Stream(t, i, echo, "rotated-fixture")
			c, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", i.Listen.Port), time.Second)
			if e != nil {
				t.Fatal(e)
			}
			_ = c.SetDeadline(time.Now().Add(time.Second))
			pair := &socks5.Credentials{Username: "synthetic", Password: "wrong-fixture"}
			if i.Kind == "http" {
				_, e = httpproxy.Connect(c, echo, pair)
			} else {
				_, e = socks5.ClientHandshake(c, socks5.Connect, echo, pair)
			}
			_ = c.Close()
			if e == nil {
				t.Logf("phase20_lifecycle stage=%s round=%d event=failure result=fail check=wrong_auth", stage, cycle)
				t.Fatal("wrong auth accepted")
			}
			clientApply(t, s, application.ClientMutation{Resource: "local-binding", Action: "rotate", ID: bindings[j], Credential: proxyAuthInput("fixture")})
		}
		current, currentAvailability := phase20SampleObserved(s, nil)
		phase20LogResources(t, stage, cycle, "running_sample", "observed", false, current, currentAvailability)
		peak.Goroutines = max(peak.Goroutines, current.Goroutines)
		peak.FDs = max(peak.FDs, current.FDs)
		peak.Listeners = max(peak.Listeners, current.Listeners)
		peak.Sessions = max(peak.Sessions, current.Sessions)
		phase20RuntimeAction(t, s, stage, cycle, "stop")
		wait, cancel := context.WithTimeout(ctx, 3*time.Second)
		idleDeadline, _ := wait.Deadline()
		idleErr := s.WaitClientIdle(wait)
		if idleErr != nil {
			cancel()
			t.Logf("phase20_lifecycle stage=%s round=%d event=runtime_stop result=ok", stage, cycle)
			t.Logf("phase20_lifecycle stage=%s round=%d event=idle_wait result=%s", stage, cycle, phase20IdleResult(idleErr))
			t.Logf("phase20_lifecycle stage=assertion round=%d event=failure result=fail check=idle", cycle)
			t.Fatal(idleErr)
		}
		cancel()
		var near *phase20GoroutineSample
		switch cycle {
		case 0:
			phase20RequireSQLIdle(t, "baseline", 0, idleDeadline, baselineSample.stack)
			near = &baselineSample
		case 25:
			near = &stoppedSample
		}
		end, endAvailability := phase20SampleObserved(s, near)
		t.Logf("phase20_lifecycle stage=%s round=%d event=runtime_stop result=ok", stage, cycle)
		t.Logf("phase20_lifecycle stage=%s round=%d event=idle_wait result=%s", stage, cycle, phase20IdleResult(idleErr))
		phase20LogResources(t, stage, cycle, "stopped_sample", "observed", true, end, endAvailability)
		if cycle == 0 {
			phase20LogResources(t, "warmup", 0, "complete", "ok", true, end, endAvailability)
			phase20LogFDCategories(t)
			start = end
			startAvailability = endAvailability
			peak = end
			continue
		}
		if end.FDs != start.FDs || end.Sessions != 0 || end.UDPWorkers != 0 {
			for _, failure := range phase20StoppedFailures(start, end) {
				phase20LogFailure(t, cycle, failure)
			}
			t.Fatalf("resource residue start=%+v end=%+v", start, end)
		}
		t.Logf("phase20_lifecycle stage=round round=%d event=resource_check result=ok", cycle)
		if cycle == 25 {
			// The stopped sample itself called ClientStatus after its count.
			phase20RequireSQLIdle(t, "final", 25, idleDeadline, finalSample.stack)
		}
	}
	end, endAvailability := phase20SampleObserved(s, &finalSample)
	phase20LogResourcePair(t, start, startAvailability, end, endAvailability)
	if phase20FinalGoroutineExceeded(start, end) {
		phase20LogFailure(t, 25, phase20FinalFailure(start, end))
		phase20LogGoroutineCategories(t)
		t.Fatalf("goroutine residue start=%+v end=%+v", start, end)
	}
	t.Logf("phase20_lifecycle stage=final round=25 event=assertion result=ok check=goroutines baseline=%d actual=%d limit=%d", start.Goroutines, end.Goroutines, start.Goroutines+1)
	t.Logf("x25 TCP/auth churn=675 valid plus 75 invalid rotations=150 start=%+v peak=%+v end=%+v", start, peak, end)
	state, e := s.ClientStatus(ctx)
	if e != nil {
		t.Log("phase20_lifecycle stage=assertion round=25 event=failure result=fail check=status")
		t.Fatal(e)
	}
	if len(state.Accounts) != 3 {
		t.Log("phase20_lifecycle stage=assertion round=25 event=failure result=fail check=account_count")
		t.Fatal("account attribution missing")
	}
	for _, a := range state.Accounts {
		if a.Stats.Upload == 0 || a.Stats.Download == 0 || a.Stats.Active != 0 {
			t.Log("phase20_lifecycle stage=assertion round=25 event=failure result=fail check=account_stats")
			t.Fatal("account byte attribution")
		}
	}
	raw, _ := json.Marshal(state)
	if bytes.Contains(raw, []byte("rotated-fixture")) || bytes.Contains(raw, []byte(`"password"`)) {
		t.Log("phase20_lifecycle stage=assertion round=25 event=failure result=fail check=status_secret")
		t.Fatal("status secret leak")
	}
	t.Log("phase20_lifecycle stage=final round=25 event=complete result=ok")
}
func TestPhase20CurlInboundInterop(t *testing.T) {
	if os.Getenv("SPLICORE_P20_CURL") == "" {
		t.Skip("mature curl matrix enabled by local evidence runner")
	}
	if _, e := exec.LookPath("curl"); e != nil {
		t.Fatal(e)
	}
	s, store := setupProtocols(t, filepath.Join(t.TempDir(), "state", "state.db"), nil, registry.NativeCore)
	defer stop(t, s, store)
	enableProxyInterfaces(t, s)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Proxy-Connection") != "" {
			t.Error("origin received proxy credential")
		}
		_, _ = io.WriteString(w, "Phase20 mature client payload")
	}))
	defer origin.Close()
	for _, kind := range []string{"socks5", "http", "mixed"} {
		for _, auth := range []bool{false, true} {
			i, _ := createProxyListener(t, s, kind, auth)
			modes := []string{"socks5h"}
			if kind == "http" {
				modes = []string{"http"}
			}
			if kind == "mixed" {
				modes = []string{"socks5h", "http"}
			}
			for _, mode := range modes {
				for _, tunnel := range []bool{false, true} {
					if tunnel && mode != "http" {
						continue
					}
					args := []string{"--silent", "--show-error", "--fail", "--max-time", "5", "--noproxy", "", "--proxy", fmt.Sprintf("%s://127.0.0.1:%d", mode, i.Listen.Port)}
					if auth {
						args = append(args, "--proxy-user", "synthetic:fixture")
					}
					if tunnel {
						args = append(args, "--proxytunnel")
					}
					args = append(args, origin.URL)
					b, e := exec.Command("curl", args...).CombinedOutput()
					if e != nil || string(b) != "Phase20 mature client payload" {
						t.Fatal("curl local payload", kind, mode, auth, tunnel, e)
					}
					t.Logf("curl kind=%s mode=%s auth=%t CONNECT=%t payload PASS origin Proxy-Authorization absent", kind, mode, auth, tunnel)
				}
			}
		}
	}
}
func TestPhase20ProxyManagementImportExportProvider(t *testing.T) {
	s, store := setupProtocols(t, filepath.Join(t.TempDir(), "state", "state.db"), nil, registry.NativeCore)
	defer stop(t, s, store)
	enableProxyInterfaces(t, s)
	for _, scheme := range []string{"socks5h", "http"} {
		c, e := nodeimport.ParseURI(scheme + "://synthetic:fixture@127.0.0.1:1#managed-proxy")
		if e != nil {
			t.Fatal(e)
		}
		created := clientApply(t, s, application.ClientMutation{Resource: "node", Action: "create", Node: &c.Node, Credential: &application.CredentialInput{Kind: c.Credential.Kind, Value: c.Credential.Value}})
		for _, format := range []string{"canonical", "uri", "mihomo", "sing-box"} {
			version := ""
			if format == "mihomo" {
				version = "1.19.32"
			}
			if format == "sing-box" {
				version = "1.14.2"
			}
			x, e := s.ExportNodes(context.Background(), application.NodeExportRequest{IDs: []identity.ID{created.ID}, Format: format, ClientVersion: version, RevealSecrets: true})
			if e != nil {
				t.Fatal("explicit proxy export", format, e)
			}
			r, e := nodeimport.Parse(format, []byte(x.Content))
			if e != nil || len(r.Candidates) != 1 || len(r.Issues) != 0 {
				t.Fatal("roundtrip", format, e, r.Issues)
			}
			if !strings.Contains(x.Content, "fixture") {
				t.Fatal("explicit export omitted secret")
			}
		}
	}
	n := client.RemoteNode{Name: "bad HTTP UDP", Protocol: proxy.Key("http"), Endpoint: access.Endpoint{Host: "127.0.0.1", Port: 1}, Transport: client.Transport{Kind: "tcp"}, Security: client.Security{Kind: "none"}, Options: client.Options{Schema: 1, Data: []byte(`{"auth":false,"udp":true}`)}}
	raw, _ := json.Marshal(application.ClientMutation{Resource: "node", Action: "create", Node: &n, Credential: &application.CredentialInput{Kind: access.Password, Value: proxy.NoAuth}})
	if s.ValidateClient(context.Background(), raw) == nil {
		t.Fatal("HTTP UDP configuration accepted")
	}
}
