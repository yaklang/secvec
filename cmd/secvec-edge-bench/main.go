//go:build minirehs_regions

// Command secvec-edge-bench replays independent, offline learning windows.
// It has no publication path. A positive control label is never inferred
// from a detector, a successful response or unreviewed traffic.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	s "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/offline"
)

type event struct {
	ID     *uint32 `json:"id"`
	SHA    string  `json:"input_sha256"`
	Tenant string  `json:"tenant"`
	Group  string  `json:"record_group"`
	Source string  `json:"source"`
	Label  string  `json:"control_label"`
	Drift  string  `json:"drift"`
	Scope  string  `json:"scope"`
	Route  string  `json:"route"`
	Field  string  `json:"field"`
	Slot   string  `json:"slot"`
}

type window struct {
	Rows                         int
	FramesSHA256, MetadataSHA256 string
}

// Join the local sidecar by ID AND exact bytes. Do not pass frame labels
// or sidecar labels into inference. An unmatched tail fails the whole run.
func read(dir, name string, train bool, visit func(offline.Frame, event) error) (w window, err error) {
	if name == "" || filepath.Base(name) != name || name == "." || name == ".." {
		return w, errors.New("invalid input name")
	}
	prefix := filepath.Join(dir, name)
	frames, err := os.Open(prefix + ".bin")
	if err != nil {
		return w, err
	}
	defer frames.Close()
	suffix := ".events.jsonl"
	if train {
		suffix = ".feedback.jsonl"
	}
	meta, err := os.Open(prefix + suffix)
	if err != nil {
		return w, err
	}
	defer meta.Close()
	h1, h2 := sha256.New(), sha256.New()
	src := bufio.NewReaderSize(io.TeeReader(frames, h1), 64<<10)
	rows := bufio.NewScanner(io.TeeReader(meta, h2))
	var reuse []byte
	seen := make(map[uint32]bool)
	for {
		frame, err := offline.ReadFrame(src, 16<<20, reuse)
		if err == io.EOF {
			break
		}
		if err != nil {
			return w, err
		}
		reuse = frame.Raw
		var ev event
		if !rows.Scan() || json.Unmarshal(rows.Bytes(), &ev) != nil || ev.ID == nil || *ev.ID != frame.ID || seen[frame.ID] ||
			len(ev.Tenant) == 0 || len(ev.Tenant) > 512 || len(ev.Drift) > 64 || ev.SHA != fmt.Sprintf("%x", sha256.Sum256(frame.Raw)) {
			return w, fmt.Errorf("missing, duplicate or mismatched sidecar at row %d", w.Rows)
		}
		seen[frame.ID] = true
		if err := visit(frame, ev); err != nil {
			return w, fmt.Errorf("row %d: %w", w.Rows, err)
		}
		w.Rows++
	}
	if rows.Scan() || rows.Err() != nil || w.Rows == 0 {
		return w, errors.New("empty input or unmatched metadata")
	}
	w.FramesSHA256 = hex.EncodeToString(h1.Sum(nil))
	w.MetadataSHA256 = hex.EncodeToString(h2.Sum(nil))
	return w, nil
}

type service struct {
	detector             *s.HTTPEdge
	learner              *s.EdgeLearner
	profile, incremental *s.EdgeCandidate
}

type record struct {
	service                     *service
	obs                         s.EdgeObservation
	alert, review               bool
	label                       byte
	id                          uint32
	split, drift                string
	annotated, retained, entity bool
	focus                       int
}

// The publication controls use public, synthetic field aliases in a
// metadata sidecar. Join them AFTER inference to measure target selection.
// Never assume that a retained sibling is the annotated value.
func focus(f *s.HTTPRegion, ev event, trace []s.HTTPFieldTrace) bool {
	if f.Identifier {
		return false
	}
	loc := string(f.Location)
	if ev.Slot == "form" || ev.Slot == "json" {
		if f.Location != s.LocBody {
			return false
		}
	} else if loc != ev.Slot {
		return false
	}
	var selector any = []string{ev.Route, ev.Slot, f.Name}
	if trace != nil {
		if f.Index < 0 || f.Index >= len(trace) {
			return false
		}
		q := &trace[f.Index]
		if q.Container != ev.Slot || q.Name != f.Name || q.Component != "value" || q.Broken || q.Truncated {
			return false
		}
		selector = []any{ev.Route, ev.Slot + "_value", ev.Slot, f.Name, q.Occurrence}
	}
	var key bytes.Buffer
	enc := json.NewEncoder(&key)
	enc.SetEscapeHTML(false)
	if err := enc.Encode([]any{"edge-scope-v1", "field", selector}); err != nil {
		return false
	}
	h := sha256.Sum256(bytes.TrimSuffix(key.Bytes(), []byte{'\n'}))
	return ev.Field == "field-"+hex.EncodeToString(h[:8])
}

type trial struct {
	cfg         s.HTTPMultiConfig
	key         [32]byte
	worker      s.HTTPRegionWorkspace
	services    map[string]*service
	train       map[string]bool
	occurrences bool
	trace       []s.HTTPFieldTrace
}

func (t *trial) capture(f offline.Frame, ev event) (record, error) {
	svc := t.services[ev.Tenant]
	if svc == nil {
		if len(t.services) >= 1024 {
			return record{}, errors.New("too many tenants")
		}
		e, err := s.NewHTTPEdge(ev.Tenant, t.key, t.cfg)
		if err != nil {
			return record{}, err
		}
		// A single producer may fill the diagnostic table but can never
		// authorize a local resolution, regardless of its row count.
		l, err := e.NewLearner(s.EdgeLimits{Fields: 4096, Records: 65536, PerSource: 65536})
		if err != nil {
			return record{}, err
		}
		svc = &service{detector: e, learner: l}
		t.services[ev.Tenant] = svc
	}
	var r s.HTTPEdgeResult
	var o s.EdgeObservation
	var err error
	if t.occurrences {
		r, o, t.trace, err = svc.detector.CaptureTraceInto(f.Raw, nil, &t.worker, t.trace)
	} else {
		r, o, err = svc.detector.CaptureInto(f.Raw, nil, &t.worker)
	}
	if err != nil {
		return record{}, err
	}
	row := record{service: svc, obs: o, alert: r.Base.Alert, review: r.Base.Review, label: f.Label, id: f.ID, drift: ev.Drift, focus: -1}
	if ev.Slot == "entity" {
		// A whole-document label has no individual target region.
		row.entity = true
	} else if strings.HasPrefix(ev.Field, "field-") && ev.Route != "" && ev.Slot != "" {
		row.annotated = true
		fields := r.Base.Regions.Fields
		for j := 0; j < len(fields)+len(r.Sampled); j++ {
			var field *s.HTTPRegion
			if j < len(fields) {
				field = &fields[j]
			} else {
				field = &r.Sampled[j-len(fields)]
			}
			if !focus(field, ev, t.trace) {
				continue
			}
			row.retained = j < len(fields)
			for i := 0; i < o.Fields(); i++ {
				if k, ok := o.Position(i); ok && k == j {
					row.focus = i
					break
				}
			}
			break
		}
	}
	return row, nil
}

type counters struct {
	Entities                                                           int
	N, Positive, Alert, Review, Incomplete, Eligible                   int
	Usable, Observed, Known, Stable, Drift                             int
	ProfileResolved, IncrementalResolved, ProfileMiss, IncrementalMiss int
	Annotated, Retained, FocusUsable, FocusKnown, FocusStable          int
	NewEncoding, NewPeerSet, NewShape                                  int
}

type outcome struct {
	Entity                                                                                            bool
	Alert, Review, Incomplete, Eligible, Usable, Observed, Known, Stable, Drift, Profile, Incremental bool
	Annotated, Retained, FocusUsable, FocusKnown, FocusStable                                         bool
	NewEncoding, NewPeerSet, NewShape                                                                 bool
}

func (s *counters) add(a outcome, positive bool) {
	s.N++
	for _, pair := range [...]struct {
		ok bool
		n  *int
	}{
		{a.Entity, &s.Entities},
		{positive, &s.Positive}, {a.Alert, &s.Alert}, {a.Review, &s.Review}, {a.Incomplete, &s.Incomplete}, {a.Eligible, &s.Eligible},
		{a.Usable, &s.Usable}, {a.Observed, &s.Observed}, {a.Known, &s.Known}, {a.Stable, &s.Stable}, {a.Drift, &s.Drift},
		{a.Profile, &s.ProfileResolved}, {a.Incremental, &s.IncrementalResolved}, {a.Profile && positive, &s.ProfileMiss}, {a.Incremental && positive, &s.IncrementalMiss},
		{a.Annotated, &s.Annotated}, {a.Retained, &s.Retained}, {a.FocusUsable, &s.FocusUsable}, {a.FocusKnown, &s.FocusKnown}, {a.FocusStable, &s.FocusStable},
		{a.NewEncoding, &s.NewEncoding}, {a.NewPeerSet, &s.NewPeerSet}, {a.NewShape, &s.NewShape},
	} {
		if pair.ok {
			*pair.n++
		}
	}
}

// Require support for every usable retained field. This measures a
// field distribution, NOT inspection coverage or automatic release.
func (r *record) score() (a outcome, err error) {
	o, svc := r.obs, r.service
	a.Alert, a.Review, a.Incomplete, a.Eligible = r.alert, r.review, o.Incomplete(), o.Eligible()
	a.Annotated, a.Retained = r.annotated, r.retained
	a.Entity = r.entity
	if o.Incomplete() || o.Fields() == 0 {
		return a, nil
	}
	a.Usable, a.Observed, a.Known, a.Stable = true, true, true, true
	for i := 0; i < o.Fields(); i++ {
		seen, known, err := svc.learner.Distribution(o, i)
		if err != nil {
			return a, err
		}
		a.Observed = a.Observed && seen.Count > 0
		a.Known = a.Known && known.Count > 0
		a.Stable = a.Stable && known.Count >= 3
		a.Drift = a.Drift || known.Count >= 32 && known.Drift >= .1
		if r.annotated && i == r.focus {
			a.FocusUsable = true
			a.FocusKnown = known.Count > 0
			a.FocusStable = known.Count >= 3
			a.NewEncoding, a.NewPeerSet, a.NewShape = known.NewEncoding, known.NewPeerSet, known.NewShape
		}
	}
	a.Profile = svc.profile.WouldResolve(o)
	a.Incremental = svc.incremental.WouldResolve(o)
	return a, nil
}

type point struct {
	Prefix, Records, Fields, Buckets, ProfileRules, IncrementalRules int
	Accepted, Rejected                                               map[string]int
	FeedbackNS, TrainNS                                              int64
	Windows                                                          map[string]counters
}

type report struct {
	TrainingWindow           string
	Occurrences              bool
	Schema                   string
	MinK, MaxK, SampleFields int
	Inputs                   map[string]window
	ObservationFields        int
	Curve                    []point
}

func prefixes(raw string) ([]int, error) {
	var out []int
	for _, token := range strings.Split(raw, ",") {
		n, err := strconv.Atoi(token)
		if err != nil || n < 0 || n > 65536 || len(out) > 0 && out[len(out)-1] >= n {
			return nil, errors.New("expected increasing prefixes within 0..65536")
		}
		out = append(out, n)
	}
	return out, nil
}

type options struct {
	train            string
	occurrences      bool
	sample           int
	dir, eval, sizes string
	observe          bool
	minK             int
}

func run(opt options, detail *json.Encoder) (report, error) {
	rep := report{Schema: "secvec-edge-v1", Inputs: make(map[string]window)}
	if opt.train == "" {
		opt.train = "train"
	}
	if opt.train == "observe" {
		return rep, errors.New("observations cannot be training controls")
	}
	rep.TrainingWindow, rep.Occurrences = opt.train, opt.occurrences
	sizes, err := prefixes(opt.sizes)
	if err != nil {
		return rep, err
	}
	cfg, err := s.DefaultHTTPScreenConfig()
	if err != nil {
		return rep, err
	}
	if opt.minK != 0 {
		cfg.Selection.MinK = opt.minK
	}
	rep.MinK, rep.MaxK = cfg.Selection.MinK, cfg.Selection.MaxK
	t := trial{cfg: cfg, services: make(map[string]*service), train: make(map[string]bool), occurrences: opt.occurrences}
	defer t.worker.Close()
	rep.SampleFields = opt.sample
	if err := t.worker.SetEdgeSampleLimit(opt.sample); err != nil {
		return rep, err
	}
	if _, err = rand.Read(t.key[:]); err != nil {
		return rep, err
	}
	type example struct {
		record
		fb s.EdgeFeedback
	}
	var train []example
	rep.Inputs[opt.train], err = read(opt.dir, opt.train, true, func(f offline.Frame, ev event) error {
		if ev.Scope != "offline_static_control" && ev.Scope != "offline_synthetic_control" || ev.Group == "" || ev.Label != "benign" && ev.Label != "attack" ||
			(ev.Label == "attack") != (f.Label == 1) {
			return errors.New("explicit consistent offline controls required")
		}
		if t.train[ev.SHA] {
			return errors.New("duplicate training input")
		}
		t.train[ev.SHA] = true
		if len(train) == sizes[len(sizes)-1] {
			return nil
		}
		r, err := t.capture(f, ev)
		if err != nil {
			return err
		}
		fb := s.EdgeFeedback{Label: s.EdgeBenign, Source: ev.Source, Group: ev.Group}
		if fb.Source == "" {
			fb.Source = ev.Tenant
		}
		if ev.Label == "attack" {
			fb.Label = s.EdgeAttack
		}
		train = append(train, example{r, fb})
		return nil
	})
	if err != nil {
		return rep, err
	}
	if len(train) < sizes[len(sizes)-1] {
		return rep, errors.New("training prefix exceeds input")
	}
	var observed map[string]bool
	if opt.observe {
		observed = make(map[string]bool)
		rep.Inputs["observe"], err = read(opt.dir, "observe", false, func(f offline.Frame, ev event) error {
			if t.train[ev.SHA] || observed[ev.SHA] {
				return errors.New("duplicate or overlapping observation")
			}
			observed[ev.SHA] = true
			r, err := t.capture(f, ev)
			if err != nil {
				return err
			}
			if r.obs.Incomplete() || r.obs.Fields() == 0 {
				return nil
			}
			n, err := r.service.learner.Observe(r.obs)
			rep.ObservationFields += n
			return err
		})
		if err != nil {
			return rep, err
		}
	}
	var eval []record
	for _, name := range strings.Split(opt.eval, ",") {
		if _, ok := rep.Inputs[name]; ok {
			return rep, errors.New("duplicate window")
		}
		rep.Inputs[name], err = read(opt.dir, name, false, func(f offline.Frame, ev event) error {
			if t.train[ev.SHA] || observed[ev.SHA] {
				return errors.New("evaluation overlaps training or observation")
			}
			r, err := t.capture(f, ev)
			if err != nil {
				return err
			}
			r.split = name
			eval = append(eval, r)
			return nil
		})
		if err != nil {
			return rep, err
		}
	}
	used := 0
	accepted, rejected := map[string]int{}, map[string]int{}
	var feedbackNS int64
	for _, n := range sizes {
		start := time.Now()
		for _, r := range train[used:n] {
			err := r.service.learner.Feedback(r.obs, r.fb)
			switch err {
			case nil:
				if r.obs.Eligible() {
					accepted["eligible"]++
				} else {
					accepted["other"]++
				}
			case s.ErrEdgeDuplicate, s.ErrEdgeProtected, s.ErrEdgeIncomplete, s.ErrEdgeMismatch, s.ErrEdgeLimit, s.ErrEdgeVeto:
				rejected[err.Error()]++
			default:
				return rep, err
			}
		}
		feedbackNS += time.Since(start).Nanoseconds()
		used = n
		p := point{Prefix: n, FeedbackNS: feedbackNS, Accepted: maps.Clone(accepted), Rejected: maps.Clone(rejected), Windows: make(map[string]counters)}
		start = time.Now()
		for _, svc := range t.services {
			a := svc.learner.Counts()
			p.Records += a.Records
			p.Fields += a.TrustedFields
			p.Buckets += a.Buckets
			for i, method := range []s.EdgeMethod{s.EdgeProfile, s.EdgeIncremental} {
				m, err := svc.learner.Train(method, uint64(n+1), time.Now().Add(time.Hour))
				if err != nil {
					return rep, err
				}
				if i == 0 {
					svc.profile = m
					p.ProfileRules += m.Rules()
				} else {
					svc.incremental = m
					p.IncrementalRules += m.Rules()
				}
			}
		}
		p.TrainNS = time.Since(start).Nanoseconds()
		for j := range eval {
			r := &eval[j]
			a, err := r.score()
			if err != nil {
				return rep, err
			}
			for _, k := range []string{r.split, r.split + "/" + r.drift} {
				counter := p.Windows[k]
				counter.add(a, r.label == 1)
				p.Windows[k] = counter
			}
			if detail != nil {
				line := struct {
					Prefix int
					Window string
					ID     uint32
					Label  byte
					Result outcome
				}{n, r.split, r.id, r.label, a}
				if err = detail.Encode(line); err != nil {
					return rep, err
				}
			}
		}
		rep.Curve = append(rep.Curve, p)
	}
	return rep, nil
}

func execute() error {
	var opt options
	var details string
	perf := flag.String("timing", "", "framed traffic file for an offline timing-only run")
	cases := flag.String("cases", "base,live,sampled", "timing cases in rotating order: base, live, shadow, sampled (1% observe), sample (100% capture), shared or dedicated training")
	workers := flag.Int("workers", 1, "foreground timing workers")
	runs := flag.Int("runs", 3, "timing rounds")
	flag.StringVar(&opt.dir, "data", "", "directory of framed offline windows and metadata")
	flag.StringVar(&opt.train, "train", "", "training control window with a feedback sidecar (default train)")
	flag.BoolVar(&opt.occurrences, "occurrences", false, "match field aliases including role, container and zero-based occurrence")
	flag.StringVar(&opt.eval, "eval", "validation", "comma-separated held-out windows")
	flag.StringVar(&opt.sizes, "prefixes", "0,10,50,100,500,1000,5000,10000,50000", "increasing training prefix sizes")
	flag.BoolVar(&opt.observe, "observe", false, "collect untrusted observe.bin statistics independently")
	flag.IntVar(&opt.sample, "sample-fields", 0, "add the first N field ordinals to learning only (0..256)")
	flag.IntVar(&opt.minK, "min-k", 0, "diagnostic minimum K (zero selects the serving default)")
	flag.StringVar(&details, "details", "", "optional new file for per-sample JSON lines")
	flag.Parse()
	if *perf != "" {
		if opt.dir != "" || details != "" || opt.minK != 0 || opt.observe || opt.train != "" || opt.occurrences || flag.NArg() != 0 {
			return errors.New("timing requires a framed traffic file and default selection")
		}
		return timing(*perf, *cases, *workers, *runs, opt.sample, os.Stdout)
	}
	if opt.dir == "" || flag.NArg() != 0 {
		return errors.New("provide -data and optional flags only")
	}
	var out *json.Encoder
	var f *os.File
	var bw *bufio.Writer
	if details != "" {
		var err error
		f, err = os.OpenFile(details, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		defer f.Close()
		bw = bufio.NewWriterSize(f, 64<<10)
		out = json.NewEncoder(bw)
	}
	r, err := run(opt, out)
	if err != nil {
		return err
	}
	if bw != nil {
		if err = bw.Flush(); err != nil {
			return err
		}
		if err = f.Sync(); err != nil {
			return err
		}
	}
	return json.NewEncoder(os.Stdout).Encode(r)
}

func main() {
	if err := execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
