//go:build secvec_observe

// Package probe serves only the single-threaded diagnostic binary built by
// tools/secvec-bench/observe.py. It is deliberately absent from normal builds.
package probe

import "time"

type Timing struct {
	Calls, InputBytes, InclusiveNs, SelfNs int64
}

type Count struct{ Calls, Bytes int64 }

type Report struct {
	Timings map[string]*Timing
	Counts  map[string]*Count
}

type frame struct {
	row   *Timing
	start time.Time
	child int64
}

// The driver owns one serial replay. No timers, profiling or maps are
// installed in the normal executable. A stage never retains request bytes.
var (
	active bool
	report Report
	stack  [128]frame
	depth  int
)

func Begin() {
	if active || depth != 0 {
		panic("probe: overlapping traversals")
	}
	report = Report{Timings: make(map[string]*Timing), Counts: make(map[string]*Count)}
	active = true
}

func End() any {
	if !active || depth != 0 {
		panic("probe: unbalanced traversal")
	}
	active = false
	result := report
	report = Report{}
	return result
}

type Span int

// Use defer Start(name,n).Stop(). Self time excludes all measured children,
// including scanner callbacks into the detector.
func Start(name string, n int) Span {
	if !active {
		return 0
	}
	t := report.Timings[name]
	if t == nil {
		t = &Timing{}
		report.Timings[name] = t
	}
	t.Calls++
	t.InputBytes += int64(n)
	depth++
	stack[depth] = frame{row: t, start: time.Now()}
	return Span(depth)
}

func (s Span) Stop() {
	if s == 0 {
		return
	}
	if depth != int(s) {
		panic("probe: mismatched timing scope")
	}
	f := &stack[depth]
	delta := time.Since(f.start).Nanoseconds()
	f.row.InclusiveNs += delta
	f.row.SelfNs += delta - f.child
	*f = frame{}
	depth--
	if depth != 0 {
		stack[depth].child += delta
	}
}

func Size(lanes [][]byte) int {
	size := 0
	for _, b := range lanes {
		size += len(b)
	}
	return size
}

func Add(name string, n int) { CountWork(name, 1, n) }

// CountWork adds a completed group of operations. The count and the byte
// extent are independent. For example a form escape is one operation,
// while word spans can cover many bytes.
func CountWork(name string, calls, n int) {
	if !active {
		return
	}
	if calls < 0 || n < 0 {
		panic("probe: negative operation or byte count")
	}
	c := report.Counts[name]
	if c == nil {
		c = &Count{}
		report.Counts[name] = c
	}
	c.Calls += int64(calls)
	c.Bytes += int64(n)
}

// RawStart accounts only committed bytes, not the full slice passed into
// a native function. The remainder can move between native and Go code.
func RawStart(n, at int) {
	if !active {
		return
	}
	if at < 0 || at > n {
		panic("probe: invalid raw cursor")
	}
	Add("raw.input", n)
	Add("raw.initial_native_committed", at)
	if at < n {
		Add("raw.remaining", n-at)
	}
}

func NativeAdvance(at, next, total int) {
	if !active {
		return
	}
	if next < at || next > total {
		panic("probe: invalid continuation")
	}
	if next == at {
		Add("raw.native_no_progress", 0)
		return
	}
	if at == 0 {
		Add("raw.native_from_zero", next)
		return
	}
	Add("raw.native_continuation", next-at)
}
