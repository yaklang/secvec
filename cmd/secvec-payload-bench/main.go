// Command secvec-payload-bench measures DetectPayload on an offline framed
// corpus. Each frame is one document. Use secvec-replay -mode payload on the
// same input for per-document decisions. Neither labels nor IDs reach the model.
// -result measures the unified result API. -rank-model adds optional
// ranking to that measurement. Counts always refer to native decisions.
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
	"os"
	"runtime"
	"slices"
	"time"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/offline"
)

type options struct {
	dim, runs, records int
	budget, limit      int64
	result             bool
	rankModel          string
}

func main() {
	var o options
	flag.IntVar(&o.dim, "dim", 128, "payload model dimension (64 or 128)")
	flag.BoolVar(&o.result, "result", false, "measure the unified result API")
	flag.StringVar(&o.rankModel, "rank-model", "", "optional local payload, view or semantic ranker (implies -result)")
	flag.IntVar(&o.runs, "runs", 1, "complete traversals of the same ordered corpus")
	flag.IntVar(&o.records, "max-records", 2_000_000, "maximum frame count")
	flag.Int64Var(&o.budget, "max-bytes", 1<<30, "maximum sum of framed payload lengths")
	flag.Int64Var(&o.limit, "max-record-bytes", 16<<20, "maximum payload length")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "expected binary frames on stdin")
		os.Exit(2)
	}
	runtime.GOMAXPROCS(1)
	if err := benchmark(o, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// Min and Max are inclusive bucket limits. Max=-1 is unbounded.
type latency struct {
	Count int   `json:"count"`
	Min   int   `json:"min_bytes"`
	Max   int   `json:"max_bytes"`
	P50   int64 `json:"p50_ns"`
	P95   int64 `json:"p95_ns"`
	P99   int64 `json:"p99_ns"`
	P999  int64 `json:"p999_ns"`
}

// Samples are private scratch for reporting. The input order is preserved
// in the separate array used for checking identical decisions across runs.
func summarize(samples []int64, lo, hi int) latency {
	slices.Sort(samples)
	n := int64(len(samples))
	q := func(rank int64) int64 { return samples[(rank*n-1)/1000] }
	return latency{len(samples), lo, hi, q(500), q(950), q(990), q(999)}
}

var edges = [...]int{0, 128, 512, 2048, 8192, 65536}

func byLength(data [][]byte, ns []int64) []latency {
	var bins [len(edges) + 1][]int64
	for i, b := range data {
		k, _ := slices.BinarySearch(edges[:], len(b))
		bins[k] = append(bins[k], ns[i])
	}
	var out []latency
	for k, s := range bins {
		if len(s) == 0 {
			continue
		}
		lo, hi := 0, -1
		if k > 0 {
			lo = edges[k-1] + 1
		}
		if k < len(edges) {
			hi = edges[k]
		}
		out = append(out, summarize(s, lo, hi))
	}
	return out
}

type report struct {
	Schema      string            `json:"schema"`
	SHA256      string            `json:"input_sha256"`
	GOOS        string            `json:"goos"`
	GOARCH      string            `json:"goarch"`
	GoVersion   string            `json:"go_version"`
	Dim         int               `json:"dim"`
	Source      secvec.RiskSource `json:"risk_source,omitempty"`
	ModelSHA    string            `json:"rank_model_sha256,omitempty"`
	Run         int               `json:"run"`
	Warm        int               `json:"warmup_records"`
	Records     int               `json:"records"`
	Input       int64             `json:"input_bytes"`
	Complete    int64             `json:"complete_bytes"`
	Segments    int64             `json:"segments"`
	Alert       int               `json:"alert"`
	Review      int               `json:"review"`
	Pass        int               `json:"pass"`
	Incomplete  int               `json:"incomplete"`
	Elapsed     int64             `json:"elapsed_ns"`
	CPU         *int64            `json:"process_cpu_ns"`
	PeakRSS     *int64            `json:"process_peak_rss_bytes"`
	PoolBytes   int64             `json:"pool_heap_estimate_bytes"`
	QPS         float64           `json:"records_per_second"`
	Mbit        float64           `json:"input_Mbit_per_second"`
	FullMbit    float64           `json:"complete_Mbit_per_second"`
	NsPerRecord float64           `json:"ns_per_record"`
	NsPerByte   *float64          `json:"ns_per_byte"`
	Allocs      float64           `json:"go_allocs_per_record"`
	Bytes       float64           `json:"go_bytes_per_record"`
	Overall     latency           `json:"latency"`
	Sizes       []latency         `json:"latency_by_bytes"`
}

type verdict struct {
	family                    string
	source                    secvec.PayloadSource
	evidence                  secvec.PayloadMatch
	segments                  int
	risk                      float64
	alert, review, incomplete bool
}

func benchmark(o options, src io.Reader, dst io.Writer) error {
	if o.runs <= 0 || o.records <= 0 || o.budget <= 0 || o.limit <= 0 || o.dim != 64 && o.dim != 128 {
		return errors.New("positive limits, runs and a 64d or 128d model required")
	}
	h := sha256.New()
	rd := bufio.NewReaderSize(io.TeeReader(src, h), 64<<10)
	var data [][]byte
	var size int64
	var maxLen int
	for {
		f, err := offline.ReadFrame(rd, min(o.limit, o.budget-size), nil)
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("record %d: %w", len(data)+1, err)
		}
		if len(data) == o.records {
			return errors.New("too many records")
		}
		size += int64(len(f.Raw))
		maxLen = max(maxLen, len(f.Raw))
		data = append(data, f.Raw)
	}
	if len(data) == 0 {
		return errors.New("empty corpus")
	}
	load := secvec.DefaultPayloadModel
	if o.dim == 64 {
		load = secvec.DefaultPayloadModel64
	}
	m, err := load()
	if err != nil {
		return err
	}
	detector, err := newDetector(m, o)
	if err != nil {
		return err
	}
	n := len(data)
	warm := min(n, 512)
	signature := hex.EncodeToString(h.Sum(nil))
	enc := json.NewEncoder(dst)
	times := make([]int64, n)
	ref := make([]verdict, n)
	for run := 0; run < o.runs; run++ {
		for i, b := range data[:warm] {
			if _, _, err := detector.detect(b); err != nil {
				return fmt.Errorf("warmup %d: %w", i+1, err)
			}
		}
		r := report{
			Schema: "secvec.payload.bench.v1", SHA256: signature, GOOS: runtime.GOOS,
			GOARCH: runtime.GOARCH, GoVersion: runtime.Version(), Dim: o.dim,
			Run: run + 1, Warm: warm, Records: n, Input: size,
			Source: detector.source, ModelSHA: detector.digest,
		}
		var a, b runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&a)
		cpu0, _, have0 := offline.ProcessUsage()
		start := time.Now()
		for i, raw := range data {
			now := time.Now()
			v, scanned, err := detector.detect(raw)
			times[i] = time.Since(now).Nanoseconds()
			if err != nil {
				return fmt.Errorf("record %d: %w", i+1, err)
			}
			if v.alert && v.review || !v.incomplete && scanned != len(raw) || v.incomplete && !v.alert && !v.review {
				return fmt.Errorf("invalid coverage at record %d", i+1)
			}
			if run != 0 && ref[i] != v {
				return fmt.Errorf("decision changed at record %d", i+1)
			}
			ref[i] = v
			r.Segments += int64(v.segments)
			if v.incomplete {
				r.Incomplete++
			} else {
				r.Complete += int64(len(raw))
			}
			switch {
			case v.alert:
				r.Alert++
			case v.review:
				r.Review++
			default:
				r.Pass++
			}
		}
		dt := time.Since(start)
		cpu, peak, have := offline.ProcessUsage()
		runtime.ReadMemStats(&b)
		if have0 && have {
			cpu -= cpu0
			r.CPU, r.PeakRSS = &cpu, &peak
		}
		r.Elapsed = dt.Nanoseconds()
		r.QPS = float64(n) / dt.Seconds()
		r.Mbit, r.FullMbit = float64(size)*8e-6/dt.Seconds(), float64(r.Complete)*8e-6/dt.Seconds()
		r.NsPerRecord = float64(r.Elapsed) / float64(n)
		if size > 0 {
			v := float64(r.Elapsed) / float64(size)
			r.NsPerByte = &v
		}
		r.Allocs = float64(b.Mallocs-a.Mallocs) / float64(n)
		r.Bytes = float64(b.TotalAlloc-a.TotalAlloc) / float64(n)
		// sync.Pool retains the warmed scratch across one GC. A second GC
		// releases idle entries. The delta includes other idle Go pools and
		// excludes any C storage. Keep the corpus and samples live across both.
		runtime.GC()
		runtime.ReadMemStats(&a)
		runtime.GC()
		runtime.ReadMemStats(&b)
		r.PoolBytes = max(0, int64(a.HeapAlloc)-int64(b.HeapAlloc))
		runtime.KeepAlive(ref)
		runtime.KeepAlive(detector)
		r.Sizes = byLength(data, times)
		r.Overall = summarize(times, 0, maxLen)
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	return nil
}
