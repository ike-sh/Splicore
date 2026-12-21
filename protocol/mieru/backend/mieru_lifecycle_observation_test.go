package backend

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
)

// Only the subtest goroutine writes these records. No JSON, logging, stack
// collection, background observers or extra Waits in the shared Close budget.
type mieruLifecycleTrace struct {
	cycle              int
	transport          string
	pending            []mieruLifecycleRecord
	a, b               *mieruHandle
	closingA, closingB bool // test-goroutine only; not serialized
}

type mieruLifecycleRecord struct {
	Cycle         int                    `json:"cycle"`
	Transport     string                 `json:"transport"`
	Stage         string                 `json:"stage"`
	Op            string                 `json:"op"`
	Error         string                 `json:"error"`
	Index         *int                   `json:"index,omitempty"`
	FailureUnixMS *int64                 `json:"failure_unix_ms,omitempty"`
	Cause         *mieruErrorObservation `json:"cause,omitempty"`
	Snapshot      *mieruFailureSnapshot  `json:"snapshot,omitempty"`
	ElapsedUS     *int64                 `json:"elapsed_us,omitempty"`
	DstNetwork    string                 `json:"dst_network,omitempty"`
	IOOp          string                 `json:"io_op,omitempty"`
	*mieruCloseObservation
	*mieruSDKObservation
	raw error // Private Go test output only. Never marshal this or a stack.
}

type mieruCloseObservation struct {
	StartUnixMS       int64  `json:"start_unix_ms"`
	EndUnixMS         int64  `json:"end_unix_ms"`
	RemainingBeforeUS int64  `json:"remaining_before_us"`
	RemainingAfterUS  int64  `json:"remaining_after_us"`
	DoneBefore        bool   `json:"done_before"`
	DoneAfter         bool   `json:"done_after"`
	ClosersBefore     int    `json:"closers_before"`
	ClosersAfter      int    `json:"closers_after"`
	Workers           string `json:"workers"`
}

type mieruSDKObservation struct {
	SDKGoroutines  int  `json:"sdk_goroutines"`
	Baseline       int  `json:"baseline"`
	Final          int  `json:"final"`
	StackTruncated bool `json:"stack_truncated"`
}

type mieruFailureSnapshot struct {
	Point      string `json:"sample_point"`
	UnixMS     int64  `json:"sample_unix_ms"`
	Goroutines int    `json:"goroutines"`
	SDK        int    `json:"sdk_goroutines"`
	Truncated  bool   `json:"stack_truncated"`
	ActiveA    int64  `json:"active_a"`
	ActiveB    int64  `json:"active_b"`
	SessionsA  int64  `json:"sessions_a"`
	SessionsB  int64  `json:"sessions_b"`
	UploadA    int64  `json:"upload_a"`
	DownloadA  int64  `json:"download_a"`
	UploadB    int64  `json:"upload_b"`
	DownloadB  int64  `json:"download_b"`
	Joiner     string `json:"joiner,omitempty"`
}

type mieruErrorObservation struct {
	NetOp      string `json:"net_op"`
	NetNetwork string `json:"net_network"`
	NetError   bool   `json:"net_error"`
	NetTimeout bool   `json:"net_timeout"`
	Syscall    string `json:"syscall"`
	Errno      uint32 `json:"errno"`
}

func mieruEnum(value string, allowed ...string) string {
	for _, s := range allowed {
		if strings.EqualFold(value, s) {
			return s
		}
	}
	return "other"
}

// Do not parse error strings: wrapped errors without a public typed cause stay
// unknown. In particular, never copy net.OpError addresses or Syscall strings.
func mieruErrorDetails(err error) *mieruErrorObservation {
	s := &mieruErrorObservation{NetOp: "none", NetNetwork: "none", Syscall: "none"}
	var op *net.OpError
	if errors.As(err, &op) {
		s.NetOp = mieruEnum(op.Op, "dial", "read", "write", "listen", "accept", "close", "set")
		s.NetNetwork = mieruEnum(op.Net, "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6")
	}
	var ne net.Error
	if errors.As(err, &ne) {
		s.NetError, s.NetTimeout = true, ne.Timeout()
	}
	var call *os.SyscallError
	if errors.As(err, &call) {
		s.Syscall = mieruEnum(call.Syscall, "accept", "acceptex", "bind", "connect", "connectex", "getsockopt", "setsockopt", "listen", "read", "write", "recvfrom", "sendto", "socket", "shutdown", "wsarecv", "wsasend", "wsarecvfrom", "wsasendto")
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && uint64(errno) <= 0xffffffff {
		s.Errno = uint32(errno)
	}
	return s
}

func mieruUnixMS(t time.Time) int64 { return min(max(t.UnixMilli(), 0), 253402300799999) }
func mieruBoundUS(d time.Duration) *int64 {
	u := min(max(d, -time.Hour), time.Hour).Microseconds()
	return &u
}

func (d *mieruLifecycleTrace) record(stage, op, class string) *mieruLifecycleRecord {
	d.pending = append(d.pending, mieruLifecycleRecord{Cycle: d.cycle, Transport: d.transport, Stage: stage, Op: op, Error: class})
	r := &d.pending[len(d.pending)-1]
	if class != "none" {
		r.failedAt(time.Now(), nil)
	}
	return r
}
func (d *mieruLifecycleTrace) result(stage, op string, err error) *mieruLifecycleRecord {
	at := time.Now()
	r := d.record(stage, op, mieruErrorClass(err))
	if err != nil {
		r.failedAt(at, err)
	}
	return r
}

func (r *mieruLifecycleRecord) failedAt(at time.Time, raw error) {
	ms := mieruUnixMS(at)
	r.FailureUnixMS, r.raw = &ms, raw
}

func mieruStack() (stack []byte, sdk int, truncated bool) {
	b := make([]byte, 1<<20)
	n := runtime.Stack(b, true)
	for _, g := range bytes.Split(b[:n], []byte("\n\n")) {
		if bytes.Contains(g, []byte("github.com/enfein/mieru/v3/pkg/protocol")) {
			sdk++
		}
	}
	return b[:n], min(sdk, 1_000_000), n == len(b)
}
func mieruFailureStats(h *mieruHandle) (active, sessions, upload, download int64) {
	if h == nil {
		return -1, -1, -1, -1
	}
	s := h.Stats()
	return min(s.Active, 1_000_000), min(s.Sessions, 1_000_000), s.Upload, s.Download
}

// A/B joiners have identical function names and no printed receiver. Only
// classify a failure when the other handle could not have a live joiner at
// the start of sampling. This subtest alone initiates Close on either handle.
func mieruOtherJoinerPossible(other *mieruHandle, closing bool) bool {
	if !closing {
		return false
	}
	select {
	case <-other.done:
		return false
	default:
		return true
	}
}

// runtime.Stack lists the sampling goroutine first. Match its created-by
// identity AND the call directly inside the production joiner; in particular
// an SDK-internal WaitGroup.Wait is not the handle's workers.Wait.
func mieruStackJoiner(stack []byte) string {
	const closeFn = "github.com/ike-sh/Splicore/protocol/mieru/backend.(*mieruHandle).Close"
	dump := string(stack)
	header, _, _ := strings.Cut(dump, "\n")
	fields := strings.Fields(header)
	if len(fields) < 3 || fields[0] != "goroutine" {
		return "unproven"
	}
	creator := "\ncreated by " + closeFn + " in goroutine " + fields[1] + "\n"
	phase, found := "unproven", false
	for block := range strings.SplitSeq(dump, "\n\n") {
		if !strings.Contains(block, creator) {
			continue
		}
		if found {
			return "unproven"
		}
		found = true
		var callee string
		for line := range strings.SplitSeq(block, "\n") {
			if line == "" || line[0] == '\t' { // source location, not a frame
				continue
			}
			if strings.HasPrefix(line, closeFn+".func1(") {
				switch {
				case strings.HasPrefix(callee, "github.com/enfein/mieru/v3/apis/server.(*mieruServer).Stop("):
					phase = "sdk_stop"
				case strings.HasPrefix(callee, "sync.(*WaitGroup).Wait("):
					phase = "workers_wait"
				}
				break
			}
			callee = line
		}
	}
	return phase
}
func mieruPrivate(s string) string {
	return "mieru_lifecycle_private " + strings.ReplaceAll(s, "\n", "\nmieru_lifecycle_private ")
}
func (d *mieruLifecycleTrace) flush(t *testing.T, point string) {
	var snap *mieruFailureSnapshot
	// Sample before serializing even the earlier successful rows: the joiner
	// may make progress while the test logger drains the batch.
	for _, rec := range d.pending {
		if rec.Error == "none" || rec.Stage == "sdk_leak" {
			continue
		}
		snap = &mieruFailureSnapshot{Point: point, UnixMS: mieruUnixMS(time.Now()), Goroutines: min(runtime.NumGoroutine(), 1_000_000)}
		snap.ActiveA, snap.SessionsA, snap.UploadA, snap.DownloadA = mieruFailureStats(d.a)
		snap.ActiveB, snap.SessionsB, snap.UploadB, snap.DownloadB = mieruFailureStats(d.b)
		inspectJoiner := false
		if rec.mieruCloseObservation != nil {
			snap.Joiner = "unproven"
			other, closing := d.a, d.closingA
			if rec.Stage == "close_a" || rec.Stage == "cleanup_a" {
				other, closing = d.b, d.closingB
			}
			inspectJoiner = !rec.DoneAfter && !mieruOtherJoinerPossible(other, closing)
		}
		var stack []byte
		stack, snap.SDK, snap.Truncated = mieruStack()
		if inspectJoiner && !snap.Truncated {
			snap.Joiner = mieruStackJoiner(stack)
		}
		t.Logf("mieru_lifecycle_private failure snapshot (%s):\n%s", point, mieruPrivate(string(stack)))
		break
	}
	for _, rec := range d.pending {
		if rec.Error != "none" {
			rec.Snapshot = snap
		}
		if rec.raw != nil {
			if rec.Op != "payload" {
				rec.Cause = mieruErrorDetails(rec.raw)
			}
			t.Logf("mieru_lifecycle_private failure (%s/%s): %s", rec.Stage, rec.Op, mieruPrivate(rec.raw.Error()))
		}
		b, err := json.Marshal(rec)
		if err != nil || len(b) > 1024 {
			t.Log("Mieru observation unavailable") // Diagnostics must not change a test verdict.
			continue
		}
		t.Logf("mieru_lifecycle_v2 %s", b)
	}
	d.pending = d.pending[:0]
}

// Only our UDP fixture returns a listen error. A shared TCP/intent helper
// that calls Fatal has no returned cause; report its unwind, not a syscall.
func (d *mieruLifecycleTrace) setup(t *testing.T, f func() error) {
	t.Helper()
	returned := false
	defer func() {
		if !returned {
			d.record("setup", "none", "helper_failed")
		}
	}()
	err := f()
	returned = true
	if err != nil {
		d.result("setup", "listen_packet", err)
		t.Fatal("Mieru UDP fixture listen failed")
	}
	d.record("setup", "none", "none")
}

func mieruErrorClass(err error) string {
	var ne net.Error
	var typed *identity.Error
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, net.ErrClosed), errors.Is(err, io.ErrClosedPipe):
		return "closed"
	case errors.Is(err, io.EOF):
		return "eof"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "unexpected_eof"
	case errors.Is(err, io.ErrShortWrite):
		return "short_write"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.As(err, &typed):
		switch typed.Code {
		case identity.PortConflict:
			return "port_conflict"
		case identity.Unavailable:
			return "unavailable"
		}
	}
	return "other"
}

type mieruTransferResult struct {
	op, ioOp, network string
	err               error
	failed            time.Time
	elapsed           time.Duration
}

func mieruIOFailure(op, ioOp string, err error) mieruTransferResult {
	return mieruTransferResult{op: op, ioOp: ioOp, err: err, failed: time.Now()}
}
func (d *mieruLifecycleTrace) transfer(stage string, v mieruTransferResult) *mieruLifecycleRecord {
	class := mieruErrorClass(v.err)
	if v.op == "payload" {
		class = "mismatch"
	}
	r := d.record(stage, v.op, class)
	r.ElapsedUS, r.IOOp, r.DstNetwork = mieruBoundUS(v.elapsed), v.ioOp, v.network
	if v.err != nil {
		r.failedAt(v.failed, v.err)
	}
	return r
}
func (d *mieruLifecycleTrace) assert(t *testing.T, stage string, ok bool, failure string) {
	t.Helper()
	if !ok {
		d.record(stage, "none", "assertion")
		t.Fatal(failure)
	}
	d.record(stage, "none", "none")
}

func mieruHandleSnapshot(h *mieruHandle) (done bool, closers int) {
	select {
	case <-h.done:
		done = true
	default:
	}
	h.mu.Lock()
	closers = min(len(h.closers), 1_000_000)
	h.mu.Unlock()
	return
}
func (d *mieruLifecycleTrace) close(ctx context.Context, stage string, h *mieruHandle) error {
	if h == d.a {
		d.closingA = true
	} else {
		d.closingB = true
	}
	deadline, _ := ctx.Deadline() // Both the shared pair and cleanup calls have deadlines.
	obs := &mieruCloseObservation{Workers: "unproven"}
	obs.DoneBefore, obs.ClosersBefore = mieruHandleSnapshot(h)
	start := time.Now()
	err := h.Close(ctx)
	end := time.Now()
	obs.DoneAfter, obs.ClosersAfter = mieruHandleSnapshot(h)
	obs.StartUnixMS, obs.EndUnixMS = mieruUnixMS(start), mieruUnixMS(end)
	obs.RemainingBeforeUS = *mieruBoundUS(deadline.Sub(start))
	obs.RemainingAfterUS = *mieruBoundUS(deadline.Sub(end))
	// Only the production joiner closes h.done, after server.Stop and
	// workers.Wait. A missing signal is inconclusive, not a worker count.
	if obs.DoneAfter {
		obs.Workers = "joined"
	}
	r := d.record(stage, "none", mieruErrorClass(err))
	r.mieruCloseObservation, r.ElapsedUS = obs, mieruBoundUS(end.Sub(start))
	if err != nil {
		r.failedAt(end, err)
	}
	return err
}

func mieruObserveSDK(t *testing.T, before int) {
	t.Helper()
	stack, sdk, truncated := mieruStack()
	class := "none"
	if sdk != 0 {
		class = "assertion"
	}
	d := mieruLifecycleTrace{cycle: -1, transport: "none"}
	d.record("sdk_leak", "none", class).mieruSDKObservation = &mieruSDKObservation{
		SDKGoroutines: sdk, Baseline: min(before, 1_000_000), Final: min(runtime.NumGoroutine(), 1_000_000), StackTruncated: truncated,
	}
	d.flush(t, "")
	if sdk != 0 {
		t.Fatalf("mieru_lifecycle_private Mieru goroutine leak\n%s", mieruPrivate(string(stack)))
	}
}
