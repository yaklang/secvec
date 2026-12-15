// Command secvec-scale-bench runs a closed or fixed-arrival workload on
// offline binary frames. Each ordinal is delivered once per pass, including
// overlong or incomplete messages. An input limit rejects the entire corpus.
// No latency sample includes file I/O, setup or serial reference generation.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"os"
	"runtime"
	"runtime/debug"

	"github.com/yaklang/secvec/internal/offline"
)

type settings struct {
	Mode            string          `json:"mode"`
	Workers         int             `json:"workers"`
	Runs            int             `json:"runs"`
	Rate            int64           `json:"arrival_per_second"`
	Shuffle         int64           `json:"shuffle_seed"`
	Batch           int             `json:"batch"`
	Warm            int             `json:"warm_per_worker"`
	MaxFields       int             `json:"max_fields"`
	MinK            int             `json:"min_k,omitempty"`
	MaxK            int             `json:"max_k"`
	FieldEdits      int             `json:"field_edits,omitempty"`
	SyntaxTokens    int             `json:"syntax_tokens,omitempty"`
	StageBytes      int             `json:"stage_bytes"`
	StandardBytes   int             `json:"standard_bytes,omitempty"`
	RecordReserve   bool            `json:"record_reserve,omitempty"`
	Frame           int64           `json:"max_frame_bytes"`
	Records         int             `json:"max_records"`
	Budget          int64           `json:"input_limit"`
	Wire            bool            `json:"wire"`
	Framing         *framingOptions `json:"framing,omitempty"`
	Capture         bool            `json:"capture_complete"`
	semantic, joint string
	business        string
}

func parse(args []string, diag io.Writer) (s settings, err error) {
	f := flag.NewFlagSet("secvec-scale-bench", flag.ContinueOnError)
	f.SetOutput(diag)
	f.StringVar(&s.Mode, "mode", "payload", "payload, payload-pooled, semantic, http (DetectResultInto), shadow or http-semantic")
	f.IntVar(&s.Workers, "workers", 1, "independent lanes and GOMAXPROCS")
	f.IntVar(&s.Runs, "runs", 3, "measured passes after a separate serial reference")
	f.Int64Var(&s.Rate, "rate", 0, "scheduled arrivals per second, 0 runs at saturation")
	f.Int64Var(&s.Shuffle, "shuffle", 0, "nonzero seed permutes all frames after the ordered serial reference")
	f.IntVar(&s.Batch, "batch", 16, "closed-loop records per claim, forced to one with -rate")
	f.IntVar(&s.Warm, "warm", 512, "warm-up frames per lane")
	f.IntVar(&s.MaxFields, "max-fields", 8192, "HTTP field cap")
	f.IntVar(&s.MinK, "min-k", 0, "HTTP local vector floor (zero keeps the detector default)")
	f.IntVar(&s.MaxK, "max-k", 32, "HTTP local vector cap")
	f.IntVar(&s.FieldEdits, "field-edits", 0, "http-semantic mapping runs per decoder (zero keeps the default)")
	f.IntVar(&s.SyntaxTokens, "syntax-tokens", 0, "http-semantic token limit per track (zero keeps the default)")
	f.IntVar(&s.StageBytes, "stage-bytes", 128<<10, "HTTP field payload and decoder limits")
	f.IntVar(&s.StandardBytes, "standard-bytes", 0, "HTTP standard byte limit, reserving the rest of -stage-bytes for whole plain bodies and uploads")
	f.BoolVar(&s.RecordReserve, "record-reserve", false, "share the reserve across untransformed JSON and form fields, keeping -standard-bytes per field")
	f.Int64Var(&s.Frame, "max-frame-bytes", 16<<20, "maximum bytes in a frame")
	f.IntVar(&s.Records, "max-records", 2_000_000, "maximum input records")
	f.Int64Var(&s.Budget, "max-bytes", 1<<30, "maximum input including framing")
	var framing framingOptions
	bindFraming(f, &framing)
	f.BoolVar(&framing.WireMessage, "wire", false, "require HTTP/1 wire framing for independently delimited messages")
	f.BoolVar(&s.Capture, "capture-complete", false, "trusted adapter asserts complete HTTP capture")
	f.StringVar(&s.semantic, "semantic-model", "", "private SVSEMR01 path for semantic modes")
	f.StringVar(&s.joint, "joint-model", "", "private request-level model for http-semantic")
	f.StringVar(&s.business, "business-model", "", "private business center model for shadow mode")
	if err = f.Parse(args); err != nil {
		return
	}
	// Preserve the original settings for wire-only and default replays.
	s.Wire = framing.WireMessage
	if framing != (framingOptions{WireMessage: s.Wire}) {
		s.Framing = &framing
	}
	if f.NArg() != 0 || s.Workers < 1 || s.Workers > 256 || s.Runs < 1 || s.Rate < 0 || s.Rate > 1e9 || s.Batch <= 0 || s.Batch > 1<<20 ||
		s.Warm < 0 || s.Frame < 1 || int64(int(s.Frame)) != s.Frame || s.Budget < 9 || s.Records < 1 || s.Records > 100_000_000 ||
		s.MaxFields <= 0 || s.MaxK <= 0 || s.StageBytes <= 0 || s.StandardBytes < 0 || s.StandardBytes > s.StageBytes {
		return s, errors.New("invalid benchmark configuration")
	}
	if s.MinK < 0 || s.MinK > s.MaxK {
		return s, errors.New("-min-k must lie between zero and -max-k")
	}
	if s.FieldEdits < 0 || s.SyntaxTokens < 0 || (s.FieldEdits != 0 || s.SyntaxTokens != 0) && s.Mode != "http-semantic" {
		return s, errors.New("interpretation limits require non-negative values in http-semantic mode")
	}
	if s.RecordReserve && s.StandardBytes == 0 {
		return s, errors.New("-record-reserve requires positive -standard-bytes")
	}
	switch s.Mode {
	case "payload", "payload-pooled", "semantic":
		if s.Capture || s.Wire || s.Framing != nil || s.StandardBytes != 0 || s.MinK != 0 {
			return s, errors.New("capture, framing, selection and reserve options require HTTP input")
		}
	case "http", "shadow", "http-semantic":
	default:
		return s, errors.New("unknown benchmark mode")
	}
	if (s.Mode == "semantic" || s.Mode == "http-semantic") != (s.semantic != "") || (s.Mode == "http-semantic") != (s.joint != "") {
		return s, errors.New("supply exactly the models required for the selected mode")
	}
	if s.business != "" && s.Mode != "shadow" {
		return s, errors.New("-business-model requires shadow mode")
	}
	if s.Rate > 0 {
		s.Batch = 1
	}
	return
}

// observation is comparable. Only non-sensitive summaries from the serial
// run are kept in memory. No label, request text or field name is emitted.
type observation struct {
	Alert, Review, Incomplete, WouldBlock, AdviceReview bool
	Protocol                                            bool
	Payload, Fields, Selected, Segments                 int
	Issues                                              uint32
	Policy                                              uint16
	Source, Family                                      string
	Score, Support, Confirmation, Expression            float64
	Index, Start, End                                   int
	Flags                                               uint64
	Scored, Scalars, Unavailable, Identifiers           int
	Bound                                               bool
	Terminals                                           int
	Available                                           bool
	// Keep optional classification out of the security reference hash.
	// These fields participate in serial vs parallel equality checks.
	businessStatus string
	businessCenter uint16
	businessGaps   uint16
}

type lane interface {
	detect([]byte) (observation, error)
	close() error
}
type setup struct {
	makeLane func() (lane, error)
	hashes   map[string]string
	gaps     map[uint16]string
}

type input struct {
	raw  []byte
	want observation
}

func read(r io.Reader, s settings) ([]input, string, error) {
	h := sha256.New()
	src := bufio.NewReaderSize(io.TeeReader(r, h), 65536)
	var rows []input
	left := s.Budget
	for {
		f, err := offline.ReadFrame(src, min(s.Frame, left-9), nil)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, "", fmt.Errorf("frame %d: %w", len(rows), err)
		}
		if len(rows) >= s.Records {
			return nil, "", errors.New("too many frames")
		}
		left -= 9 + int64(len(f.Raw))
		rows = append(rows, input{raw: f.Raw})
	}
	if len(rows) == 0 {
		return nil, "", errors.New("empty input")
	}
	return rows, hex.EncodeToString(h.Sum(nil)), nil
}

func reference(rows []input, w lane) (pin string, err error) {
	defer func() { err = errors.Join(err, w.close()) }()
	h := sha256.New()
	enc := json.NewEncoder(h)
	for j := range rows {
		q := &rows[j]
		if q.want, err = w.detect(q.raw); err != nil {
			return "", fmt.Errorf("serial record %d: %w", j, err)
		}
		v := q.want
		if v.Alert && v.Review || v.Payload < 0 || v.Fields < 0 || v.Segments < 0 || v.Selected < 0 ||
			len(q.raw) == 0 && !v.Incomplete {
			return "", fmt.Errorf("invalid serial result at %d", j)
		}
		if err = enc.Encode(v); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func environment() (string, string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", "", err
	}
	cgo := "unknown"
	if b, ok := debug.ReadBuildInfo(); ok {
		for _, v := range b.Settings {
			if v.Key == "CGO_ENABLED" {
				cgo = v.Value
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil)), cgo, nil
}

func run(s settings, src io.Reader, dst io.Writer) (err error) {
	previous := runtime.GOMAXPROCS(s.Workers)
	defer runtime.GOMAXPROCS(previous)
	engine, cgo, err := environment()
	if err != nil {
		return err
	}
	f, err := configure(s)
	if err != nil {
		return err
	}
	rows, pin, err := read(src, s)
	if err != nil {
		return err
	}
	serial, err := f.makeLane()
	if err != nil {
		return err
	}
	ref, err := reference(rows, serial)
	if err != nil {
		return err
	}
	var businessRef string
	var statuses, gaps map[string]int
	if s.business != "" {
		h := sha256.New()
		statuses = make(map[string]int)
		gaps = make(map[string]int)
		for i := range rows {
			v := &rows[i].want
			if v.businessStatus == "" {
				return errors.New("missing business result")
			}
			statuses[v.businessStatus]++
			for mask := v.businessGaps; mask != 0; mask &= mask - 1 {
				name := f.gaps[mask&-mask]
				if name == "" {
					return errors.New("unknown business coverage gap")
				}
				gaps[name]++
			}
			fmt.Fprintf(h, "%s/%d/%d\n", v.businessStatus, v.businessCenter, v.businessGaps)
		}
		businessRef = hex.EncodeToString(h.Sum(nil))
	}
	// A source-ordered corpus can put all long uploads at the end of
	// a pass. Keep each frame with its reference when permuting arrivals.
	if s.Shuffle != 0 {
		rng := rand.New(rand.NewSource(s.Shuffle))
		rng.Shuffle(len(rows), func(i, j int) { rows[i], rows[j] = rows[j], rows[i] })
	}
	samples := make([]sample, len(rows))
	lanes := make([]lane, s.Workers)
	// The baseline includes the shared detectors, inputs, references and
	// timing arrays. Charge both fixed workspace storage and lazy scratch
	// to the workers. This estimates retained Go heap, excluding C memory.
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	s.Warm = min(s.Warm, len(rows))
	for j := range lanes {
		w, e := f.makeLane()
		if e != nil {
			return fmt.Errorf("initialize lane %d: %w", j, e)
		}
		lanes[j] = w
		defer func() { err = errors.Join(err, w.close()) }()
	}
	for j, w := range lanes {
		offset := int(int64(j) * int64(len(rows)) / int64(len(lanes)))
		for i := 0; i < s.Warm; i++ {
			q := &rows[(i+offset)%len(rows)]
			v, e := w.detect(q.raw)
			if e != nil {
				return fmt.Errorf("lane %d warmup: %w", j, e)
			}
			if v != q.want {
				return fmt.Errorf("lane %d warmup diverged", j)
			}
		}
	}
	enc := json.NewEncoder(dst)
	for i := 0; i < s.Runs; i++ {
		r := report{Schema: "secvec.scale.v1", Settings: s, Run: i + 1, Go: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH, CGO: cgo,
			Processors: runtime.GOMAXPROCS(0), Input: pin, Reference: ref, Engine: engine, Models: f.hashes}
		r.BusinessReference, r.BusinessStatuses = businessRef, statuses
		r.BusinessGaps = gaps
		if err = measure(&r, rows, lanes, samples, before.HeapAlloc); err != nil {
			return err
		}
		if err = enc.Encode(&r); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	s, err := parse(os.Args[1:], os.Stderr)
	if err == flag.ErrHelp {
		return
	}
	if err == nil {
		err = run(s, os.Stdin, os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
