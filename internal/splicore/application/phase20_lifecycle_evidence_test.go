package application_test

import (
	"context"
	"reflect"
	"testing"
	"time"
)

func TestPhase20LifecycleEvidenceResourceAssertions(t *testing.T) {
	baseline := phase20Resources{Goroutines: 4, FDs: 12, Listeners: 0, Sessions: 0, UDPWorkers: 0}
	tests := []struct {
		name string
		end  phase20Resources
		want []phase20ResourceFailure
	}{
		{"normal", baseline, nil},
		{"fd-increase", phase20Resources{Goroutines: 4, FDs: 13}, []phase20ResourceFailure{{"fds", 12, 13, 12}}},
		{"fd-decrease", phase20Resources{Goroutines: 4, FDs: 11}, []phase20ResourceFailure{{"fds", 12, 11, 12}}},
		{"session", phase20Resources{Goroutines: 4, FDs: 12, Sessions: 1}, []phase20ResourceFailure{{"sessions", 0, 1, 0}}},
		{"udp-worker", phase20Resources{Goroutines: 4, FDs: 12, UDPWorkers: 1}, []phase20ResourceFailure{{"udp_workers", 0, 1, 0}}},
		{"listener-is-observation-only", phase20Resources{Goroutines: 4, FDs: 12, Listeners: 3}, nil},
		{"multiple", phase20Resources{Goroutines: 4, FDs: 13, Sessions: 2, UDPWorkers: 3}, []phase20ResourceFailure{
			{"fds", 12, 13, 12}, {"sessions", 0, 2, 0}, {"udp_workers", 0, 3, 0},
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := phase20StoppedFailures(baseline, test.end); !reflect.DeepEqual(got, test.want) {
				t.Fatalf("stopped failures=%+v want=%+v", got, test.want)
			}
		})
	}
	if got := phase20FinalFailure(baseline, phase20Resources{Goroutines: 6}); !reflect.DeepEqual(got, phase20ResourceFailure{"goroutines", 4, 6, 5}) {
		t.Fatalf("goroutine failure classification=%+v", got)
	}
}

func TestPhase20LifecycleEvidenceIdleResult(t *testing.T) {
	if got := phase20IdleResult(nil); got != "ok" {
		t.Fatalf("nil idle result=%q", got)
	}
	if got := phase20IdleResult(context.DeadlineExceeded); got != "error" {
		t.Fatalf("deadline idle result=%q", got)
	}
}

func TestPhase20LifecycleEvidenceGoroutineCategories(t *testing.T) {
	stack := []byte(`goroutine 1 [running]:
testing.tRunner()

` + `goroutine 2 [select]:
database/sql.(*DB).connectionOpener()

` + `goroutine 3 [IO wait]:
github.com/ike-sh/Splicore/internal/splicore/application_test.phase20Echo.func1()

` + `goroutine 4 [IO wait]:
github.com/ike-sh/Splicore/internal/splicore/application_test.phase20Echo.func1.1()

` + `goroutine 5 [IO wait]:
github.com/ike-sh/Splicore/internal/splicore/clientruntime.(*Manager).accept()

` + `goroutine 6 [select]:
github.com/ike-sh/Splicore/internal/splicore/clientruntime.(*Manager).serveUDP()

` + `goroutine 7 [GC sweep wait]:
runtime.bgsweep()

` + `goroutine 8 [select]:
example.invalid/credential=must-not-appear()
`)
	want := []phase20CategoryCount{
		{"testing", 1}, {"sql", 1}, {"echo_accept", 1}, {"echo_connection", 1},
		{"client_listener", 1}, {"client_udp", 1}, {"runtime_background", 1}, {"unknown", 1},
	}
	if got := phase20GoroutineCategories(stack); !reflect.DeepEqual(got, want) {
		t.Fatalf("categories=%+v want=%+v", got, want)
	}
}

const phase20SyntheticNormalStack = `goroutine 2 [running]:
runtime.Stack(0xc000, 0x1)
	/path/with/private-data/runtime.go:1
testing.tRunner(0xc000)
	/private/testing/testing.go:1

` + `goroutine 1 [chan receive]:
testing.(*T).Run(0x1, {0x2, 0x3}, 0x4)
	/private/testing/testing.go:2

` + `goroutine 9 [select]:
database/sql.(*DB).connectionOpener(0xc000)
	/private/database/sql/sql.go:3

` + `goroutine 16 [IO wait]:
github.com/ike-sh/Splicore/internal/splicore/application_test.phase20Echo.func1()
	/private/proxy_interfaces_test.go:4
`

func TestPhase20LifecycleEvidenceNearGoroutineCount(t *testing.T) {
	for _, tc := range []struct {
		name          string
		before, after int
		fail          bool
	}{
		{"warmup-baseline", 4, 4, false},
		{"final-normal", 4, 4, false},
		{"at-original-limit", 5, 5, false},
		{"final-count-exceeds-captured", 8, 8, true},
		{"final-recovery-does-not-override-failure", 8, 4, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origin := time.Now()
			sample := phase20GoroutineSample{origin: origin, stack: make([]byte, 4096)}
			steps := []string{}
			num := func() int {
				steps = append(steps, "count")
				if len(steps) == 1 {
					return tc.before
				}
				return tc.after
			}
			stack := func(buf []byte, all bool) int {
				steps = append(steps, "stack")
				if !all {
					t.Fatal("did not request all visible goroutines")
				}
				return copy(buf, phase20SyntheticNormalStack)
			}
			since := func(got time.Time) time.Duration {
				if got != origin {
					t.Fatal("snapshot did not share the sampling origin")
				}
				steps = append(steps, "time")
				return time.Duration(len(steps)*10+1) * time.Nanosecond
			}
			original := phase20ObserveGoroutineCount(&sample, num, stack, since)
			if want := []string{"count", "time", "stack", "time", "count"}; !reflect.DeepEqual(steps, want) {
				t.Fatalf("collection order=%v want=%v", steps, want)
			}
			if original != tc.before || sample.before != tc.before || sample.after != tc.after ||
				sample.beginNS != 21 || sample.endNS != 41 || !sample.observed || sample.truncated {
				t.Fatalf("unexpected count/time metadata: original=%d before=%d after=%d begin=%d end=%d observed=%t truncated=%t",
					original, sample.before, sample.after, sample.beginNS, sample.endNS, sample.observed, sample.truncated)
			}
			parsed := phase20ParseNearGoroutines(sample.stack, sample.truncated)
			if want := (phase20ParsedGoroutines{counts: [len(phase20NearCategories)]int{2, 1, 0, 0, 1}, captured: 4, complete: true}); parsed != want {
				t.Fatalf("parsed=%+v want=%+v", parsed, want)
			}
			baseline := phase20Resources{Goroutines: 4}
			end := phase20Resources{Goroutines: original}
			if got := phase20FinalGoroutineExceeded(baseline, end); got != tc.fail {
				t.Fatalf("original assertion: count=%d baseline=4 limit=5 stack=%d after=%d fail=%t want=%t",
					end.Goroutines, parsed.captured, sample.after, got, tc.fail)
			}
			if tc.before == 8 && tc.after == 4 {
				failure := phase20FinalFailure(baseline, end)
				if failure != (phase20ResourceFailure{"goroutines", 4, 8, 5}) || phase20FinalGoroutineExceeded(baseline, phase20Resources{Goroutines: sample.after}) {
					t.Fatalf("recovered diagnostic count must not replace failure %+v", failure)
				}
			}
		})
	}
	if got := phase20ObserveGoroutineCount(nil, func() int { return 7 }, nil, nil); got != 7 {
		t.Fatalf("ordinary samples must only read the original count, got=%d", got)
	}
}

func TestPhase20LifecycleEvidenceNearGoroutineParsing(t *testing.T) {
	const watcherStack = `goroutine 10 [runnable]:
database/sql.(*Tx).awaitDone(0x1)
	/path/sql.go:1

` + `goroutine 11 [select]:
database/sql.(*Rows).awaitDone(0x2, {0x3, 0x4})
	/path/sql.go:2

` + `goroutine 12 [IO wait]:
github.com/ike-sh/Splicore/internal/splicore/clientruntime.(*Manager).serve(0x1)
	/path/runtime.go:3
created by github.com/ike-sh/Splicore/internal/splicore/clientruntime.(*Manager).accept in goroutine 9
	/path/runtime.go:4

` + `goroutine 13 [running]:
example.invalid/unknown.privateFunction()
	/private/synthetic-only.go:5
created by testing.(*T).Run in goroutine 1
	/testing/testing.go:6
`
	result := phase20ParseNearGoroutines([]byte(watcherStack), false)
	if want := (phase20ParsedGoroutines{counts: [len(phase20NearCategories)]int{0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 1}, captured: 4, complete: true}); result != want {
		t.Fatalf("parsed=%+v want=%+v", result, want)
	}
	for _, tc := range []struct {
		name, text string
		truncated  bool
		captured   int
	}{
		{"buffer-full", phase20SyntheticNormalStack, true, 4},
		{"partial-last-frame", phase20SyntheticNormalStack[:len(phase20SyntheticNormalStack)-3], false, 4},
		{"duplicate-header", phase20SyntheticNormalStack + "\n" + phase20SyntheticNormalStack, false, 4},
		{"unavailable", "goroutine 7 [running]:\n\tgoroutine running on other thread; stack unavailable\n", false, 1},
		{"elided", "goroutine 7 [running]:\ntesting.tRunner()\n...6 frames elided...\n", false, 1},
		{"invalid-header", "goroutine +7 [running]:\ntesting.tRunner()\n", false, 0},
		{"empty", "", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parsed := phase20ParseNearGoroutines([]byte(tc.text), tc.truncated)
			if parsed.complete || parsed.captured != tc.captured {
				t.Fatalf("partial parse metadata=%+v want captured=%d and incomplete", parsed, tc.captured)
			}
		})
	}
	bounded := phase20GoroutineSample{origin: time.Now(), stack: make([]byte, 8)}
	phase20ObserveGoroutineCount(&bounded, func() int { return 4 }, func(buf []byte, _ bool) int {
		return copy(buf, phase20SyntheticNormalStack)
	}, time.Since)
	if !bounded.truncated || phase20ParseNearGoroutines(bounded.stack, bounded.truncated).complete {
		t.Fatal("a full capture buffer was not recorded as potentially truncated and incomplete")
	}
}

func TestPhase20LifecycleEvidenceSQLCleanup(t *testing.T) {
	const launching = `goroutine 21 [runnable]:
database/sql.(*DB).beginDC.gowrap1()
	/path/sql.go:1

goroutine 22 [runnable]:
database/sql.(*Rows).initContextClose.gowrap1()
	/path/sql.go:2
`
	const active = `goroutine 21 [select]:
database/sql.(*Tx).awaitDone(0x1)

goroutine 22 [select]:
database/sql.(*Rows).awaitDone(0x2)
`
	const other = phase20SyntheticNormalStack + `
goroutine 23 [IO wait]:
github.com/ike-sh/Splicore/internal/splicore/clientruntime.(*Manager).serve(0x1)
created by database/sql.(*DB).beginDC in goroutine 9

goroutine 24 [select]:
database/sql.(*Rows).initContextClose.gowrap10()
`
	for _, text := range []string{launching, active} {
		parsed := phase20ParseNearGoroutines([]byte(text), false)
		if !parsed.complete || parsed.counts[phase20SQLTxWait] != 1 || parsed.counts[phase20SQLRowsWait] != 1 {
			t.Fatalf("SQL watcher categories=%+v", parsed)
		}
	}
	for _, tc := range []struct {
		name      string
		snapshots []string
		expired   bool
		initial   int
		result    string
	}{
		{"only-watchers-drain", []string{launching, active, other}, false, 2, "ok"},
		{"unrelated-workers-remain", []string{other}, false, 0, "ok"},
		{"watchers-stuck", []string{active}, true, 2, "timeout"},
		{"drained-too-late", []string{other}, true, 0, "timeout"},
		{"partial-after-wait", []string{launching, other[:len(other)-1]}, false, 2, "incomplete"},
		{"buffer-full", []string{other + "\n"}, false, 0, "incomplete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deadline := time.Now().Add(time.Second)
			if tc.expired {
				deadline = time.Time{}
			}
			calls := 0
			initial, result := phase20WaitSQL(deadline, make([]byte, len(other)+1), func(buf []byte, all bool) int {
				if !all || calls >= len(tc.snapshots) {
					t.Fatalf("unexpected capture all=%t calls=%d", all, calls)
				}
				calls++
				return copy(buf, tc.snapshots[calls-1])
			})
			if initial != tc.initial || result != tc.result || calls != len(tc.snapshots) {
				t.Fatalf("initial=%d result=%q captures=%d", initial, result, calls)
			}
		})
	}
}

func TestPhase20LifecycleEvidenceFDCategory(t *testing.T) {
	tests := map[string]string{
		"socket:[123]":                      "socket",
		"pipe:[456]":                        "pipe",
		"anon_inode:[eventpoll]":            "anon_inode",
		"/private/config/credential-marker": "file",
		"opaque-resource":                   "unknown",
	}
	for input, want := range tests {
		if got := phase20FDCategory(input); got != want {
			t.Fatalf("category(%q)=%q want=%q", input, got, want)
		}
	}
}
