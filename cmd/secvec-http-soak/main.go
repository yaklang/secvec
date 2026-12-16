//go:build minirehs_regions

// Command secvec-http-soak runs bounded, concurrent HTTP shadow traversals
// over a local framed stream. It checks every result against a serial oracle,
// discards inputs on exit and never contacts the service named on the wire.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/offline"
	"github.com/yaklang/secvec/telemetry"
)

type settings struct {
	Workers       int    `json:"workers"`
	Passes        int    `json:"passes"`
	Chunk         int    `json:"batch"`
	Collect       int    `json:"gc_every"`
	Switch        int    `json:"reload_every"`
	Cache         int    `json:"header_cache"`
	RecycleBytes  int    `json:"recycle_bytes"`
	RecycleFields int    `json:"recycle_fields"`
	Admission     int    `json:"admit_bytes"`
	Fields        int    `json:"max_fields"`
	K             int    `json:"max_k"`
	Limit         int    `json:"stage_bytes"`
	StandardBytes int    `json:"standard_bytes,omitempty"`
	RecordReserve bool   `json:"record_reserve,omitempty"`
	Capture       string `json:"capture"`
	Wire          bool   `json:"wire"`
	Windows       bool   `json:"telemetry"`
	Scores        bool   `json:"scores"`
}

type options struct {
	settings
	windows, review      string
	size                 int64
	maxFrame, maxRecords int
}

func parse(args []string, diag io.Writer) (o options, err error) {
	f := flag.NewFlagSet("secvec-http-soak", flag.ContinueOnError)
	f.SetOutput(diag)
	f.IntVar(&o.Workers, "workers", 1, "parallel lanes, one reusable workspace each")
	f.IntVar(&o.Passes, "passes", 3, "full traversals after the serial oracle")
	f.IntVar(&o.Chunk, "batch", 16, "number of consecutive requests claimed by a lane")
	f.IntVar(&o.Collect, "gc-every", 0, "force GC outside measurement every N traversals (0 disables)")
	f.IntVar(&o.Switch, "reload-every", 0, "alternate equivalent plans every N passes (requires -review)")
	f.StringVar(&o.review, "review", "", "local copy of the embedded review model, verified before loading")
	f.IntVar(&o.Cache, "header-cache", 0, "bounded neutral header cache per worker")
	f.IntVar(&o.RecycleBytes, "recycle-bytes", 0, "drop workspace above input or decoded size")
	f.IntVar(&o.RecycleFields, "recycle-fields", 0, "drop workspace above field count")
	f.IntVar(&o.Admission, "admit-bytes", 16<<20, "worker request cap, overages counted separately")
	f.IntVar(&o.K, "max-k", 32, "local vector cap")
	f.IntVar(&o.Fields, "max-fields", 8192, "field cap")
	f.IntVar(&o.Limit, "stage-bytes", 128<<10, "payload and decoder budgets")
	f.IntVar(&o.StandardBytes, "standard-bytes", 0, "lower decoder budget, reserving the excess for plain bodies and uploads (0 for uniform limits)")
	f.BoolVar(&o.RecordReserve, "record-reserve", false, "allow untransformed JSON and form records to share the reserve across bounded fields")
	f.IntVar(&o.maxFrame, "max-frame-bytes", 16<<20, "reject input file for larger frames")
	f.IntVar(&o.maxRecords, "max-records", 1_000_000, "reject longer input streams")
	f.Int64Var(&o.size, "max-bytes", 256<<20, "input file byte cap including frame headers")
	f.BoolVar(&o.Wire, "wire", true, "require HTTP/1 wire framing (false for independently delimited records)")
	f.StringVar(&o.Capture, "capture", "unknown", "adapter assertion: unknown, partial, complete")
	f.StringVar(&o.windows, "windows", "", "optional new private path for worker aggregates")
	f.BoolVar(&o.Scores, "scores", false, "measure full request and eligible field scores instead of early exits")
	if err = f.Parse(args); err != nil {
		return o, err
	}
	if o.StandardBytes < 0 || o.StandardBytes > o.Limit || o.RecordReserve && o.StandardBytes == 0 {
		return o, errors.New("standard-bytes must be between zero and stage-bytes and positive with record-reserve")
	}
	o.Windows = o.windows != ""
	if f.NArg() != 0 || o.Workers < 1 || o.Workers > 256 || o.Passes < 1 || o.Chunk <= 0 || o.Chunk > 1<<20 || o.Collect < 0 || o.Switch < 0 || o.size < 10 || o.maxFrame <= 0 ||
		o.maxRecords < 1 || o.Windows && o.Passes > 32768/o.Workers || (o.Switch == 0) != (o.review == "") || o.Capture != "complete" && o.Capture != "partial" && o.Capture != "unknown" {
		return o, errors.New("invalid load configuration")
	}
	return o, nil
}

type input struct {
	raw []byte
	ref expected
}

type expected struct {
	Advice                sv.HTTPShadowDecision
	Reasons               sv.HTTPReviewReason
	Policy                sv.HTTPContextFlags
	Fields, Kept, Payload int
	Decoded, Protocol     int
	Alert, Review         bool
}

func readRows(r io.Reader, o options) ([]input, string, error) {
	h := sha256.New()
	br := bufio.NewReaderSize(io.TeeReader(r, h), 64<<10)
	left := o.size
	var data []input
	for {
		f, err := offline.ReadFrame(br, min(int64(o.maxFrame), left-9), nil)
		if err == io.EOF {
			break
		}
		if err != nil || len(f.Raw) == 0 || len(data) >= o.maxRecords {
			return nil, "", fmt.Errorf("invalid or oversized frame at ordinal %d", len(data))
		}
		left -= int64(len(f.Raw)) + 9
		data = append(data, input{raw: f.Raw})
	}
	if len(data) == 0 {
		return nil, "", errors.New("empty framed input")
	}
	return data, hex.EncodeToString(h.Sum(nil)), nil
}

type runConfig struct {
	options
	cfg    sv.HTTPWorkerConfig
	opts   sv.HTTPShadowOptions
	plans  [2]*sv.HTTPPlan
	bundle [32]byte
}

func configure(o options) (a runConfig, err error) {
	a.options = o
	c := &a.cfg
	c.Version, c.HeaderCache, c.MaxRequestBytes = 1, o.Cache, o.Admission
	c.RecycleBytes, c.RecycleFields = o.RecycleBytes, o.RecycleFields
	c.Multi, err = sv.DefaultHTTPScreenConfig()
	if err != nil {
		return a, err
	}
	c.Multi.Selection.MaxK = o.K
	c.Multi.Selection.MinK = min(c.Multi.Selection.MinK, o.K)
	c.Multi.Limits.MaxRegions = o.Fields
	c.Multi.Limits.MaxBytes, c.Multi.MaxDecodeBytes = o.Limit, o.Limit
	c.Budget = sv.HTTPByteBudget{StandardBytes: o.StandardBytes, RecordReserve: o.RecordReserve}
	if !o.Wire {
		c.Representation = sv.HTTPRecord1
	}
	c.Framing.WireMessage = o.Wire
	a.opts.Scores = o.Scores
	if o.Capture == "complete" {
		a.opts.Input = sv.HTTPInputComplete
	} else if o.Capture == "partial" {
		a.opts.Input = sv.HTTPInputPartial
	}
	c.Detector, err = sv.DefaultHTTPDetector()
	if err != nil {
		return a, err
	}
	a.plans[0], err = sv.NewHTTPPlan(*c)
	if err != nil {
		return a, err
	}
	rank, req, val, review := sv.EmbeddedHTTPModelHashes()
	bundle := [4][32]byte{rank, req, val, review}
	h := sha256.New()
	for _, v := range bundle {
		h.Write(v[:])
	}
	h.Sum(a.bundle[:0])
	if o.Switch > 0 {
		file, err := os.Open(o.review)
		if err != nil {
			return a, err
		}
		defer file.Close()
		// Only the same asset is valid for this equivalence test.
		const capBytes = 16 << 20
		data, err := io.ReadAll(io.LimitReader(file, capBytes+1))
		if err != nil || len(data) > capBytes || sha256.Sum256(data) != review {
			return a, errors.New("unexpected review model digest")
		}
		v := *c
		filter, err := sv.DefaultHTTPFilter()
		if err != nil {
			return a, err
		}
		v.Detector, err = sv.NewHTTPDetector(filter, data)
		if err != nil {
			return a, err
		}
		v.Version = 2
		a.plans[1], err = sv.NewHTTPPlan(v)
		if err != nil {
			return a, err
		}
	}
	return a, nil
}

func oracle(data []input, a *runConfig) error {
	var w sv.HTTPRegionWorkspace
	defer w.Close()
	w.SetFramingOptions(a.cfg.Framing)
	if err := w.SetByteBudget(a.cfg.Budget); err != nil {
		return err
	}
	for j := range data {
		q := &data[j]
		if len(q.raw) > a.Admission {
			continue
		}
		r, s, err := a.cfg.Detector.ShadowInto(q.raw, a.cfg.Multi, nil, &w, a.opts)
		if err != nil {
			return fmt.Errorf("serial oracle failed at ordinal %d", j)
		}
		st := r.Regions.Stats
		q.ref = expected{s, r.ReviewReasons(), r.PolicyViolation, st.InputFields, len(r.Regions.Fields), st.PayloadBytes, st.DecodedBytes, st.ProtocolBytes, r.Alert, r.Review}
	}
	return nil
}

type counts struct {
	Requests     int   `json:"requests"`
	Input        int64 `json:"input_bytes"`
	Complete     int64 `json:"complete_input_bytes"`
	Certified    int   `json:"complete_requests"`
	Payload      int64 `json:"payload_bytes"`
	Decoded      int64 `json:"decoded_bytes"`
	Protocol     int64 `json:"protocol_bytes"`
	Fields       int64 `json:"input_fields"`
	Kept         int64 `json:"kept"`
	Incomplete   int   `json:"incomplete"`
	Unknown      int   `json:"unknown"`
	Denied       int   `json:"admission_rejected"`
	Recycled     int   `json:"recycled"`
	Alerts       int   `json:"alerts"`
	Reviews      int   `json:"reviews"`
	WouldBlock   int   `json:"would_block"`
	AdviceReview int   `json:"advice_review"`
	Mismatch     int   `json:"mismatch"`
}

func (c *counts) add(v counts) {
	c.Requests += v.Requests
	c.Input += v.Input
	c.Complete += v.Complete
	c.Certified += v.Certified
	c.Decoded += v.Decoded
	c.Protocol += v.Protocol
	c.Fields += v.Fields
	c.Kept += v.Kept
	c.Payload += v.Payload
	c.Incomplete += v.Incomplete
	c.Unknown += v.Unknown
	c.Denied += v.Denied
	c.Recycled += v.Recycled
	c.Alerts += v.Alerts
	c.Reviews += v.Reviews
	c.AdviceReview += v.AdviceReview
	c.WouldBlock += v.WouldBlock
	c.Mismatch += v.Mismatch
}

type lane struct {
	worker sv.HTTPWorker
	window *telemetry.Window
	n      counts
}

func (l *lane) inspect(a *runConfig, p int, q *input) int64 {
	start := time.Now()
	o, err := l.worker.Inspect(context.Background(), a.plans[p], q.raw, a.opts)
	elapsed := time.Since(start)
	c := &l.n
	c.Requests++
	c.Input += int64(len(q.raw))
	c.Payload += int64(o.Stats.PayloadBytes)
	c.Decoded += int64(o.Stats.DecodedBytes)
	c.Protocol += int64(o.Stats.ProtocolBytes)
	c.Fields += int64(o.Stats.InputFields)
	c.Kept += int64(o.Kept)
	if o.Alert {
		c.Alerts++
	}
	if o.Review {
		c.Reviews++
	}
	if o.Recycled {
		c.Recycled++
	}
	if o.Advice.WouldBlock() {
		c.WouldBlock++
	}
	if o.Advice.Action == sv.HTTPReview {
		c.AdviceReview++
	}
	if o.Advice.Status&sv.HTTPStatusUnknownContext != 0 {
		c.Unknown++
	}
	if o.Advice.Status&sv.HTTPStatusIncomplete != 0 {
		c.Incomplete++
	} else if a.opts.Input == sv.HTTPInputComplete && o.Ran {
		c.Complete += int64(len(q.raw))
		c.Certified++
	}
	ok := o.Version == uint64(p+1) && o.Advice.Action != sv.HTTPBlock
	if len(q.raw) > a.Admission {
		c.Denied++
		ok = ok && errors.Is(err, sv.ErrHTTPRequestLimit) && !o.Ran && o.Advice.Action == sv.HTTPReview && o.Advice.Status&sv.HTTPStatusIncomplete != 0
	} else {
		r := expected{o.Advice, o.ReviewReasons, o.PolicyViolation, o.Stats.InputFields, o.Kept, o.Stats.PayloadBytes, o.Stats.DecodedBytes, o.Stats.ProtocolBytes, o.Alert, o.Review}
		ok = ok && err == nil && o.Ran && r == q.ref
	}
	if l.window != nil && !l.window.RecordObservation(len(q.raw), telemetry.Unknown, elapsed, o, err) {
		ok = false
	}
	if !ok {
		c.Mismatch++
	}
	return elapsed.Nanoseconds()
}

type report struct {
	Schema   string   `json:"schema"`
	Digest   string   `json:"input_sha256"`
	Engine   string   `json:"engine_sha256"`
	Model    string   `json:"model_sha256"`
	Settings settings `json:"settings"`
	Procs    int      `json:"gomaxprocs"`
	Run      int      `json:"run"`
	Version  int      `json:"version"`
	counts
	Seconds      float64  `json:"seconds"`
	QPS          float64  `json:"qps"`
	Raw          float64  `json:"input_mbps"`
	CompleteRate float64  `json:"complete_input_mbps"`
	PayloadRate  float64  `json:"payload_mbps"`
	NS           [5]int64 `json:"p50_p95_p99_p999_max_ns"`
	CPU          int64    `json:"cpu_ns,omitempty"`
	Peak         int64    `json:"peak_rss_bytes,omitempty"`
	Allocated    uint64   `json:"go_bytes"`
	Objects      uint64   `json:"go_allocs"`
	Heap         uint64   `json:"heap_bytes"`
	PostGC       uint64   `json:"post_gc_heap_bytes,omitempty"`
	GC           bool     `json:"forced_gc_after_pass"`
	Goroutines   int      `json:"goroutines"`
}

func pass(data []input, a *runConfig, p int, lanes []lane, ns []int64, r *report) {
	var next atomic.Int64
	var ready, done sync.WaitGroup
	begin := make(chan struct{})
	ready.Add(len(lanes))
	done.Add(len(lanes))
	for i := range lanes {
		go func(l *lane) {
			defer done.Done()
			l.n = counts{}
			ready.Done()
			<-begin
			for {
				x := next.Add(int64(a.Chunk)) - int64(a.Chunk)
				if x >= int64(len(data)) {
					return
				}
				for j := int(x); j < min(len(data), int(x)+a.Chunk); j++ {
					ns[j] = l.inspect(a, p, &data[j])
				}
			}
		}(&lanes[i])
	}
	ready.Wait()
	var pre, post runtime.MemStats
	runtime.ReadMemStats(&pre)
	cpu, _, available := offline.ProcessUsage()
	start := time.Now()
	close(begin)
	done.Wait()
	r.Seconds = time.Since(start).Seconds()
	if end, peak, ok := offline.ProcessUsage(); ok && available {
		r.CPU, r.Peak = end-cpu, peak
	}
	runtime.ReadMemStats(&post)
	r.Heap, r.Objects, r.Allocated = post.HeapAlloc, post.Mallocs-pre.Mallocs, post.TotalAlloc-pre.TotalAlloc
	if a.Collect > 0 && r.Run%a.Collect == 0 {
		runtime.GC()
		r.GC = true
		runtime.ReadMemStats(&post)
		r.PostGC = post.HeapAlloc
	}
	r.Goroutines = runtime.NumGoroutine()
	for i := range lanes {
		r.add(lanes[i].n)
	}
	slices.Sort(ns)
	for i, permille := range []int64{500, 950, 990, 999, 1000} {
		r.NS[i] = ns[(int64(len(ns))*permille-1)/1000]
	}
	r.QPS = float64(r.Requests) / r.Seconds
	r.Raw, r.CompleteRate = float64(r.Input)*8e-6/r.Seconds, float64(r.Complete)*8e-6/r.Seconds
	r.PayloadRate = float64(r.Payload) * 8e-6 / r.Seconds
}

func run(src io.Reader, dst io.Writer, o options, engine [32]byte) error {
	a, err := configure(o)
	if err != nil {
		return err
	}
	data, digest, err := readRows(src, o)
	if err != nil {
		return err
	}
	if err = oracle(data, &a); err != nil {
		return err
	}
	var windows *json.Encoder
	var pending *os.File
	if o.Windows {
		if _, e := os.Lstat(o.windows); !errors.Is(e, os.ErrNotExist) {
			return errors.New("telemetry output must be a new file")
		}
		pending, err = os.CreateTemp(filepath.Dir(o.windows), ".soak-*")
		if err != nil {
			return err
		}
		defer os.Remove(pending.Name())
		defer pending.Close()
		windows = json.NewEncoder(pending)
	}
	// These fixed labels and public namespace identify offline benchmarks
	// only. They are never used for real application or route identifiers.
	scope, err := telemetry.NewScope(sha256.Sum256([]byte("offline-soak-v1")), "local", "framed")
	if err != nil {
		return err
	}
	setup, err := json.Marshal(o.settings)
	if err != nil {
		return err
	}
	cfg := telemetry.Config{Engine: engine, Model: a.bundle, Settings: sha256.Sum256(setup), Scope: scope}
	lanes := make([]lane, a.Workers)
	defer func() {
		for i := range lanes {
			lanes[i].worker.Close()
		}
	}()
	ns := make([]int64, len(data))
	enc := json.NewEncoder(dst)
	for i := 0; i < a.Passes; i++ {
		p := 0
		if a.Switch > 0 {
			p = i / a.Switch % 2
		}
		if windows != nil {
			cfg.Interval = uint64(i) + 1
			for j := range lanes {
				cfg.Worker = uint16(j)
				lanes[j].window, err = telemetry.New(cfg)
				if err != nil {
					return err
				}
			}
		}
		r := report{Schema: "secvec.http.soak.v1", Digest: digest, Engine: hex.EncodeToString(engine[:]), Model: hex.EncodeToString(a.bundle[:]), Settings: o.settings, Run: i + 1, Version: p + 1, Procs: runtime.GOMAXPROCS(0)}
		pass(data, &a, p, lanes, ns, &r)
		if err = enc.Encode(r); err != nil {
			return err
		}
		if r.Requests != len(data) || r.Mismatch != 0 {
			return errors.New("concurrent traversal disagreed with the oracle")
		}
		if windows != nil {
			for j := range lanes {
				if err = windows.Encode(lanes[j].window); err != nil {
					return err
				}
			}
		}
	}
	if pending != nil {
		if err = pending.Close(); err != nil {
			return err
		}
		// Publish a completed collection only. Never replace another run.
		return os.Link(pending.Name(), o.windows)
	}
	return nil
}

func main() {
	o, err := parse(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err == nil {
		var name string
		if name, err = os.Executable(); err == nil {
			var f *os.File
			if f, err = os.Open(name); err == nil {
				h := sha256.New()
				_, err = io.Copy(h, f)
				f.Close()
				if err == nil {
					err = run(os.Stdin, os.Stdout, o, [32]byte(h.Sum(nil)))
				}
			}
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
