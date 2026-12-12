//go:build minirehs_regions

package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	s "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/offline"
)

type perfCase struct {
	edge       *s.HTTPEdge
	staged     *s.HTTPEdge
	samples    []s.EdgeObservation
	votes      []s.EdgeFeedback
	imageBytes int
}

// This is a synthetic lifecycle fixture only. The two simulated producer
// IDs are not real independent evidence. Never train on the timed input.
// Models and random service keys exist in this process only.
func synthetic(cfg s.HTTPMultiConfig) (*perfCase, error) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, err
	}
	e, err := s.NewHTTPEdge("offline.invalid", key, cfg)
	if err != nil {
		return nil, err
	}
	shadow, err := s.NewHTTPEdge("offline.invalid", key, cfg)
	if err != nil {
		return nil, err
	}
	p := &perfCase{edge: e, staged: shadow}
	var w s.HTTPRegionWorkspace
	defer w.Close()
	l, err := e.NewLearner(s.EdgeLimits{})
	if err != nil {
		return nil, err
	}
	for i := 0; i < 64; i++ {
		_, o, err := e.CaptureInto(offline.EdgeListControl(i), nil, &w)
		if err != nil {
			return nil, err
		}
		if !o.Eligible() {
			continue
		}
		fb := s.EdgeFeedback{Label: s.EdgeBenign, Source: strconv.Itoa(i % 2), Group: strconv.Itoa(i)}
		if err = l.Feedback(o, fb); err != nil && err != s.ErrEdgeDuplicate {
			return nil, err
		}
	}
	model, err := l.Train(s.EdgeIncremental, 1, time.Now().Add(24*time.Hour))
	if err != nil {
		return nil, err
	}
	if model.Rules() != 1 {
		return nil, errors.New("synthetic lifecycle fixture is ineligible with this configuration")
	}
	val := model.NewValidation()
	var hit []byte
	changes := 0
	for i := 1000; i < 1100; i++ {
		raw := offline.EdgeListControl(i)
		_, o, err := e.CaptureInto(raw, nil, &w)
		if err != nil {
			return nil, err
		}
		if o.Fields() == 0 || o.Incomplete() {
			return nil, errors.New("invalid synthetic control")
		}
		// Disjoint synthetic IDs. A repeated quantized sample is a hard
		// validation error, so the validation stream is deliberately small.
		changed, err := val.Validate(o, s.EdgeFeedback{Label: s.EdgeBenign, Source: "audit", Group: strconv.Itoa(i)})
		if err != nil {
			return nil, err
		}
		if changed {
			changes++
		}
		if changes >= 2 {
			hit = raw
			break
		}
	}
	_, control, err := e.CaptureInto([]byte("GET /prefs?x=one%00two HTTP/1.1\r\nHost: control.invalid\r\n\r\n"), nil, &w)
	if err != nil {
		return nil, err
	}
	if _, err = val.Validate(control, s.EdgeFeedback{Label: s.EdgeAttack, Source: "audit", Group: "protocol-control"}); err != nil {
		return nil, err
	}
	release, err := val.Approve()
	if err != nil {
		return nil, err
	}
	if err = e.Stage(release); err != nil {
		return nil, err
	}
	if err = shadow.Stage(release); err != nil {
		return nil, err
	}
	if _, err = e.DetectInto(hit, nil, &w); err != nil {
		return nil, err
	}
	if err = e.Promote(1); err != nil {
		return nil, err
	}
	b, _, err := e.Seal()
	if err != nil {
		return nil, err
	}
	p.imageBytes = len(b)
	// Precompute a separate background job once. Its learner never
	// references validation, timing labels, the deployed model or input.
	for i := 0; i < 1024; i++ {
		_, o, err := e.CaptureInto(offline.EdgeListControl(i+20000), nil, &w)
		if err != nil {
			return nil, err
		}
		p.samples = append(p.samples, o)
		p.votes = append(p.votes, s.EdgeFeedback{Label: s.EdgeBenign, Source: strconv.Itoa(i % 2), Group: strconv.Itoa(i + 20000)})
	}
	return p, nil
}

type trainingStats struct {
	Cycles, Accepted, Duplicates, Protected int
	FeedbackNS, TrainNS                     int64
}

func (p *perfCase) exercise(stop <-chan struct{}) (stats trainingStats, err error) {
	for {
		select {
		case <-stop:
			return stats, nil
		default:
		}
		l, err := p.edge.NewLearner(s.EdgeLimits{})
		if err != nil {
			return stats, err
		}
		start := time.Now()
		for i, o := range p.samples {
			switch err = l.Feedback(o, p.votes[i]); err {
			case nil:
				stats.Accepted++
			case s.ErrEdgeDuplicate:
				stats.Duplicates++
			case s.ErrEdgeProtected:
				stats.Protected++
			default:
				return stats, err
			}
		}
		stats.FeedbackNS += time.Since(start).Nanoseconds()
		start = time.Now()
		model, err := l.Train(s.EdgeIncremental, 2, time.Now().Add(time.Hour))
		if err != nil {
			return stats, err
		}
		if model.Rules() == 0 {
			return stats, errors.New("no background prototype")
		}
		stats.TrainNS += time.Since(start).Nanoseconds()
		stats.Cycles++
	}
}

type perfCounts struct {
	Requests, Incomplete, Alerts, Reviews, Resolved, ShadowResolved int
	Captures, Dropped                                               int
	InputBytes, CompleteBytes, PayloadBytes, CompletePayloadBytes   int64
}

type perfReport struct {
	Fixture                                                              string
	Schema, InputSHA256, Case, GoVersion, GOOS, GOARCH                   string
	Run, Workers, GoMaxProcs, SampleFields, FixtureBytes                 int
	DurationNS, ProcessCPUTimeNS, PeakRSSBytes, HeapChangeBytes          int64
	QPS, Mbps, CompleteMbps, PayloadMbps, CompletePayloadMbps, NSPerByte float64
	P50, P95, P99, P999                                                  int64
	ProcessAllocsPerRequest, ProcessBytesPerRequest                      float64
	Training                                                             trainingStats
	ObservedFields                                                       int
	perfCounts
}

func measure(data [][]byte, cfg s.HTTPMultiConfig, p *perfCase, kind string, workers, sample int) (out perfReport, err error) {
	background := kind == "shared" || kind == "dedicated"
	procs := workers
	if kind == "dedicated" {
		procs++
	}
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(procs))
	d, err := s.DefaultHTTPDetector()
	if err != nil {
		return out, err
	}
	out = perfReport{Schema: "secvec-edge-timing-v1", Case: kind, Workers: workers, GoMaxProcs: procs, GoVersion: runtime.Version(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH}
	if kind != "base" {
		out.Fixture = "edge-preference-list-v1"
		out.FixtureBytes = p.imageBytes
	}
	if kind == "sample" || kind == "sampled" {
		out.SampleFields = sample
	}
	type shard struct {
		w     s.HTTPRegionWorkspace
		stats perfCounts
		err   error
	}
	slots := make([]shard, workers)
	ns := make([]int64, len(data))
	defer func() {
		for i := range slots {
			slots[i].w.Close()
		}
	}()
	var before, a, b, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	// Identical warmup for all modes. Use striding to balance input lengths.
	for j := range slots {
		w := &slots[j].w
		if err = w.SetEdgeSampleLimit(sample); err != nil {
			return out, err
		}
		for i := 0; i < min(256, len(data)); i++ {
			raw := data[(i*workers+j)%len(data)]
			switch kind {
			case "base":
				_, err = d.DetectInto(raw, cfg, nil, w)
			case "sample":
				_, _, err = p.edge.CaptureInto(raw, nil, w)
			case "shadow":
				_, err = p.staged.DetectInto(raw, nil, w)
			case "live", "shared", "dedicated", "sampled":
				_, err = p.edge.DetectInto(raw, nil, w)
			default:
				return out, errors.New("unknown timing case")
			}
			if err != nil {
				return out, err
			}
		}
	}
	ready, start, done := sync.WaitGroup{}, make(chan struct{}), sync.WaitGroup{}
	var samples chan s.EdgeObservation
	var observeErr error
	if kind == "sampled" {
		learn, err := p.edge.NewLearner(s.EdgeLimits{})
		if err != nil {
			return out, err
		}
		samples = make(chan s.EdgeObservation, 64)
		done.Add(1)
		// Close the bounded queue when the last foreground worker exits.
		go func() {
			defer done.Done()
			<-start
			for o := range samples {
				if o.Incomplete() || o.Fields() == 0 {
					continue
				}
				n, err := learn.Observe(o)
				if err != nil {
					observeErr = err
				}
				out.ObservedFields += n
			}
		}()
	}
	var producers sync.WaitGroup
	producers.Add(workers)
	ready.Add(workers)
	done.Add(workers)
	for j := range slots {
		go func(j int) {
			defer done.Done()
			defer producers.Done()
			q := &slots[j]
			var counts perfCounts
			ready.Done()
			<-start
			for i := j; i < len(data); i += workers {
				raw := data[i]
				t := time.Now()
				var r s.HTTPDetection
				var err error
				if kind == "base" {
					r, err = d.DetectInto(raw, cfg, nil, &q.w)
				} else {
					var result s.HTTPEdgeResult
					switch {
					case kind == "sample" || samples != nil && uint64(i)*0x9e3779b97f4a7c15 < ^uint64(0)/100:
						var o s.EdgeObservation
						result, o, err = p.edge.CaptureInto(raw, nil, &q.w)
						counts.Captures++
						if samples != nil && err == nil {
							select {
							case samples <- o:
							default:
								counts.Dropped++
							}
						}
					case kind == "shadow":
						result, err = p.staged.DetectInto(raw, nil, &q.w)
					default:
						result, err = p.edge.DetectInto(raw, nil, &q.w)
					}
					r = result.Base
					if result.Resolved {
						counts.Resolved++
					}
					if result.ShadowResolved {
						counts.ShadowResolved++
					}
				}
				ns[i] = time.Since(t).Nanoseconds()
				if err != nil {
					q.err = err
					return
				}
				counts.Requests++
				if r.Alert {
					counts.Alerts++
				}
				if r.Review {
					counts.Reviews++
				}
				counts.InputBytes += int64(len(raw))
				counts.PayloadBytes += int64(r.Regions.Stats.PayloadBytes)
				if r.Incomplete {
					counts.Incomplete++
				} else {
					counts.CompleteBytes += int64(len(raw))
					counts.CompletePayloadBytes += int64(r.Regions.Stats.PayloadBytes)
				}
			}
			q.stats = counts
		}(j)
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	var stressErr error
	if background {
		go func() {
			<-start
			out.Training, stressErr = p.exercise(stop)
			close(stopped)
		}()
	}
	ready.Wait()
	runtime.GC()
	runtime.ReadMemStats(&a)
	cpu0, _, supported := offline.ProcessUsage()
	t0 := time.Now()
	close(start)
	if samples != nil {
		producers.Wait()
		close(samples)
	}
	done.Wait()
	out.DurationNS = time.Since(t0).Nanoseconds()
	close(stop)
	cpu1, rss, ok := offline.ProcessUsage()
	runtime.ReadMemStats(&b)
	if background {
		<-stopped
		if stressErr != nil {
			return out, stressErr
		}
	}
	if observeErr != nil {
		return out, observeErr
	}
	if supported && ok {
		out.ProcessCPUTimeNS = cpu1 - cpu0
		out.PeakRSSBytes = rss
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	out.HeapChangeBytes = int64(after.HeapAlloc) - int64(before.HeapAlloc)
	runtime.KeepAlive(p)
	for j := range slots {
		if err = slots[j].err; err != nil {
			return out, err
		}
		c := slots[j].stats
		out.Requests += c.Requests
		out.Incomplete += c.Incomplete
		out.Alerts += c.Alerts
		out.Reviews += c.Reviews
		out.Resolved += c.Resolved
		out.ShadowResolved += c.ShadowResolved
		out.Captures += c.Captures
		out.Dropped += c.Dropped
		out.InputBytes += c.InputBytes
		out.CompleteBytes += c.CompleteBytes
		out.PayloadBytes += c.PayloadBytes
		out.CompletePayloadBytes += c.CompletePayloadBytes
	}
	slices.Sort(ns)
	quantile := func(q int) int64 { return ns[(len(ns)*q-1)/1000] }
	out.P50, out.P95, out.P99, out.P999 = quantile(500), quantile(950), quantile(990), quantile(999)
	sec := float64(out.DurationNS) / 1e9
	out.QPS = float64(out.Requests) / sec
	out.Mbps = float64(out.InputBytes) * 8e-6 / sec
	out.CompleteMbps = float64(out.CompleteBytes) * 8e-6 / sec
	out.PayloadMbps = float64(out.PayloadBytes) * 8e-6 / sec
	out.CompletePayloadMbps = float64(out.CompletePayloadBytes) * 8e-6 / sec
	out.NSPerByte = float64(out.DurationNS) / float64(out.InputBytes)
	out.ProcessAllocsPerRequest = float64(b.Mallocs-a.Mallocs) / float64(out.Requests)
	out.ProcessBytesPerRequest = float64(b.TotalAlloc-a.TotalAlloc) / float64(out.Requests)
	return out, nil
}

func timing(path, cases string, workers, runs, sample int, out io.Writer) error {
	if workers < 1 || workers > 128 || runs < 1 || runs > 1000 {
		return errors.New("invalid workers or runs")
	}
	cfg, err := s.DefaultHTTPScreenConfig()
	if err != nil {
		return err
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	h := sha256.New()
	src := bufio.NewReaderSize(io.TeeReader(file, h), 64<<10)
	var data [][]byte
	var total int64
	for {
		f, err := offline.ReadFrame(src, 16<<20, nil)
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		total += int64(len(f.Raw))
		if len(f.Raw) == 0 || total > 2<<30 || len(data) >= 5_000_000 {
			return errors.New("empty request or input over limit")
		}
		data = append(data, f.Raw)
	}
	if len(data) < workers {
		return errors.New("less than one request per worker")
	}
	digest := hex.EncodeToString(h.Sum(nil))
	p, err := synthetic(cfg)
	if err != nil {
		return err
	}
	keys := strings.Split(cases, ",")
	enc := json.NewEncoder(out)
	var base *perfCounts
	for i := 0; i < runs; i++ {
		for j := range keys {
			k := keys[(i+j)%len(keys)]
			r, err := measure(data, cfg, p, k, workers, sample)
			if err != nil {
				return err
			}
			r.InputSHA256 = digest
			r.Run = i + 1
			counts := r.perfCounts
			counts.Resolved, counts.ShadowResolved = 0, 0
			counts.Captures, counts.Dropped = 0, 0
			if base == nil {
				base = &counts
			} else if *base != counts {
				return errors.New("base coverage or actions changed")
			}
			if err = enc.Encode(r); err != nil {
				return err
			}
		}
	}
	return nil
}
