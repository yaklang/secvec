//go:build minirehs_regions

// Command secvec-http-bench measures one warmed, serial HTTP detector in
// memory. It neither sends requests nor records request contents in its report.
package main

import (
	"bufio"
	"encoding/binary"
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
)

type row struct {
	Request []byte
	Label   string
}

const maxRequest = 16 << 20

// load separates decoding and file I/O from inference. A limit is a hard
// error, since silently benchmarking a prefix would change the traffic mix.
func load(src io.Reader, format string, budget int64) ([]row, error) {
	var data []row
	var next func(*row) error
	switch format {
	case "jsonl":
		sc := bufio.NewScanner(src)
		sc.Buffer(nil, 2*maxRequest)
		next = func(r *row) error {
			if !sc.Scan() {
				if err := sc.Err(); err != nil {
					return err
				}
				return io.EOF
			}
			if err := json.Unmarshal(sc.Bytes(), r); err != nil {
				return errors.New("invalid JSON or base64")
			}
			return nil
		}
	case "framed":
		br := bufio.NewReaderSize(src, 64<<10)
		next = func(r *row) error {
			var header [9]byte
			if _, e := io.ReadFull(br, header[:]); e != nil {
				return e
			}
			if header[4] > 1 {
				return errors.New("invalid label")
			}
			r.Label = [2]string{"benign", "attack"}[header[4]]
			size := int64(binary.BigEndian.Uint32(header[5:]))
			if size > maxRequest || size > budget {
				return errors.New("request or dataset exceeds byte limit")
			}
			r.Request = make([]byte, size)
			if _, e := io.ReadFull(br, r.Request); e != nil {
				return io.ErrUnexpectedEOF
			}
			return nil
		}
	default:
		return nil, errors.New("expected jsonl or framed")
	}
	for i := 1; ; i++ {
		var r row
		err := next(&r)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("record %d: %w", i, err)
		}
		if len(r.Request) == 0 || len(r.Request) > maxRequest || int64(len(r.Request)) > budget {
			return nil, fmt.Errorf("record %d: empty or over byte limit", i)
		}
		switch r.Label {
		case "":
			r.Label = "unlabelled"
		case "benign", "attack":
		default:
			return nil, fmt.Errorf("record %d: invalid label", i)
		}
		budget -= int64(len(r.Request))
		data = append(data, r)
	}
	if len(data) == 0 {
		return nil, errors.New("empty dataset")
	}
	return data, nil
}

type counts struct {
	Pass   int `json:"pass"`
	Review int `json:"review"`
	Alert  int `json:"alert"`
}

type report struct {
	Requests      int                `json:"requests"`
	InputBytes    int64              `json:"input_bytes"`
	CompleteBytes int64              `json:"complete_input_bytes"`
	PayloadBytes  int64              `json:"payload_bytes"`
	ProtocolBytes int64              `json:"protocol_bytes"`
	Incomplete    int                `json:"incomplete"`
	OmittedFields int64              `json:"omitted_fields"`
	ScoredReviews int                `json:"scored_reviews"`
	Seconds       float64            `json:"seconds"`
	QPS           float64            `json:"requests_per_second"`
	InputMBs      float64            `json:"input_MB_per_second"`
	InputMbit     float64            `json:"input_Mbit_per_second"`
	CompleteMbit  float64            `json:"complete_input_Mbit_per_second"`
	P50           int64              `json:"p50_ns"`
	P95           int64              `json:"p95_ns"`
	P99           int64              `json:"p99_ns"`
	P999          int64              `json:"p999_ns"`
	Allocs        float64            `json:"go_allocs_per_request"`
	GoBytes       float64            `json:"go_bytes_per_request"`
	Verdicts      map[string]*counts `json:"by_label"`
}

// Rates include the whole measured interval, even when coverage is incomplete.
func (r *report) finish(ns []int64, dt time.Duration) {
	r.Requests = len(ns)
	r.Seconds = dt.Seconds()
	r.QPS = float64(len(ns)) / r.Seconds
	r.InputMBs = float64(r.InputBytes) / 1e6 / r.Seconds
	r.InputMbit = 8 * r.InputMBs
	r.CompleteMbit = 8 * float64(r.CompleteBytes) / 1e6 / r.Seconds
	slices.Sort(ns)
	// Nearest rank, including the maximum of small samples.
	quantile := func(perMille int64) int64 { return ns[(int64(len(ns))*perMille-1)/1000] }
	r.P50, r.P95, r.P99, r.P999 = quantile(500), quantile(950), quantile(990), quantile(999)
}

func measure(data []row, runs int, out io.Writer) error {
	if len(data) == 0 || runs < 1 {
		return errors.New("positive run count and nonempty dataset required")
	}
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		return err
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	ns := make([]int64, len(data))
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	for i := 0; i < min(512, len(data)); i++ {
		if _, err := d.DetectInto(data[i].Request, cfg, nil, &w); err != nil {
			return fmt.Errorf("warmup record %d: %w", i+1, err)
		}
	}
	for j := 0; j < runs; j++ {
		r := report{Verdicts: map[string]*counts{"benign": {}, "attack": {}, "unlabelled": {}}}
		var a, b runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&a)
		start := time.Now()
		for i, ex := range data {
			t := time.Now()
			result, err := d.DetectInto(ex.Request, cfg, nil, &w)
			ns[i] = time.Since(t).Nanoseconds()
			if err != nil {
				return fmt.Errorf("record %d: %w", i+1, err)
			}
			n := int64(len(ex.Request))
			r.InputBytes += n
			r.PayloadBytes += int64(result.Regions.Stats.PayloadBytes)
			r.ProtocolBytes += int64(result.Regions.Stats.ProtocolBytes)
			if result.Incomplete {
				r.Incomplete++
			} else {
				r.CompleteBytes += n
			}
			r.OmittedFields += int64(result.Regions.Stats.OmittedFields)
			if result.ReviewFields > 0 {
				r.ScoredReviews++
			}
			c := r.Verdicts[ex.Label]
			switch {
			case result.Alert:
				c.Alert++
			case result.Review:
				c.Review++
			default:
				c.Pass++
			}
		}
		elapsed := time.Since(start)
		runtime.ReadMemStats(&b)
		r.Allocs = float64(b.Mallocs-a.Mallocs) / float64(len(data))
		r.GoBytes = float64(b.TotalAlloc-a.TotalAlloc) / float64(len(data))
		r.finish(ns, elapsed)
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	format := flag.String("format", "jsonl", "input on stdin, jsonl (base64 request and optional benign/attack label) or framed (big-endian ID, byte label, big-endian length, request)")
	runs := flag.Int("runs", 3, "timed traversals of the input")
	capBytes := flag.Int64("max-bytes", 256<<20, "maximum sum of request lengths in bytes")
	flag.Parse()
	runtime.GOMAXPROCS(1)
	if flag.NArg() != 0 || *runs < 1 || *capBytes < 1 {
		flag.Usage()
		os.Exit(2)
	}
	data, err := load(os.Stdin, *format, *capBytes)
	if err == nil {
		err = measure(data, *runs, os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
