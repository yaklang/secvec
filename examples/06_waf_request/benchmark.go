package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/yaklang/secvec"
)

type timing struct {
	Count int     `json:"count"`
	Mean  float64 `json:"mean_ns"`
	P50   int64   `json:"p50_ns"`
	P95   int64   `json:"p95_ns"`
	P99   int64   `json:"p99_ns"`
}

func summarize(ns []int64) timing {
	if len(ns) == 0 {
		return timing{}
	}
	sort.Slice(ns, func(i, j int) bool { return ns[i] < ns[j] })
	sum := int64(0)
	for _, v := range ns {
		sum += v
	}
	q := func(p float64) int64 { return ns[int(math.Ceil(p*float64(len(ns))))-1] }
	return timing{len(ns), float64(sum) / float64(len(ns)), q(.50), q(.95), q(.99)}
}

type benchResult struct {
	SerialRPS   float64 `json:"requests_per_second_1_worker"`
	ParallelRPS float64 `json:"requests_per_second_8_workers"`

	Escalation *float64 `json:"escalation_fraction,omitempty"`
	Model      string   `json:"model"`
	Head       *timing  `json:"head_on_precomputed_vector,omitempty"`
	Features   *timing  `json:"feature_extraction,omitempty"`
	Total      timing   `json:"request_to_decision"`
	Short      timing   `json:"request_to_decision_le_512_bytes"`
	Long       timing   `json:"request_to_decision_gt_4096_bytes"`
}

// Measure actual requests through the same synchronous API used at ingress.
func throughput(score func(*request) (float64, error), rs []request, repeats, workers int) (float64, error) {
	errs := make([]error, workers)
	totals := make([]float64, workers)
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			var sink float64
			for pass := 0; pass < repeats; pass++ {
				for i := w; i < len(rs); i += workers {
					r := &rs[i]
					v, err := score(r)
					if err != nil {
						errs[w] = err
						return
					}
					sink += v
				}
			}
			totals[w] = sink
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start)
	runtime.KeepAlive(totals)
	for _, err := range errs {
		if err != nil {
			return 0, err
		}
	}
	return float64(repeats*len(rs)) / elapsed.Seconds(), nil
}

func benchmarkCascade(path string, rs []request, repeats int) (benchResult, error) {
	var result benchResult
	file, err := os.Open(path)
	if err != nil {
		return result, err
	}
	defer file.Close()
	m, err := secvec.DecodeWAFCascade(file)
	if err != nil {
		return result, err
	}
	var total, short, long []int64
	escalated := 0
	for pass := -1; pass < repeats; pass++ {
		for i := range rs {
			r := &rs[i]
			start := time.Now()
			v, err := m.PredictRequest(r.Method, r.Target, r.ContentType, r.Body)
			elapsed := time.Since(start).Nanoseconds()
			if err != nil {
				return result, err
			}
			if pass < 0 {
				continue
			}
			if v.Escalated {
				escalated++
			}
			total = append(total, elapsed)
			size := len(r.Method) + len(r.Target) + len(r.ContentType) + len(r.Body)
			if size <= 512 {
				short = append(short, elapsed)
			} else if size > 4096 {
				long = append(long, elapsed)
			}
		}
	}
	fraction := float64(escalated) / float64(len(total))
	result = benchResult{Model: "cascade.json", Total: summarize(total), Short: summarize(short), Long: summarize(long), Escalation: &fraction}
	score := func(r *request) (float64, error) {
		v, err := m.PredictRequest(r.Method, r.Target, r.ContentType, r.Body)
		return v.GateProbability + v.RequestProbability, err
	}
	result.SerialRPS, err = throughput(score, rs, repeats, 1)
	if err != nil {
		return result, err
	}
	result.ParallelRPS, err = throughput(score, rs, repeats, 8)
	return result, err
}

func benchmark(args []string) error {
	f := flag.NewFlagSet("bench", flag.ContinueOnError)
	models := f.String("models", "", "directory containing trained models")
	input := f.String("requests", "", "captured request fields in the encoder JSONL format")
	only := f.String("only", "", "benchmark one model filename")
	repeats := f.Int("repeat", 3, "repetitions per request")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *repeats <= 0 {
		return errors.New("repeat must be positive")
	}
	reqFile, err := os.Open(*input)
	if err != nil {
		return err
	}
	defer reqFile.Close()
	dec := json.NewDecoder(bufio.NewReader(reqFile))
	var rs []request
	for {
		var r request
		err := dec.Decode(&r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		rs = append(rs, r)
	}
	if len(rs) == 0 {
		return errors.New("empty request sample")
	}
	var results []benchResult
	for _, name := range []string{"linear-64d.json", "linear-128d.json", "linear-256d.json", "boosted-128d.json", "native-128d.json", "fast-80d.json"} {
		if *only != "" && name != *only {
			continue
		}
		m, err := loadRequestModel(filepath.Join(*models, name))
		if err != nil {
			return err
		}
		dim := m.Dimension()
		var head, features, total, short, long []int64
		var sink float64
		runtime.GC()
		for pass := -1; pass < *repeats; pass++ {
			for i := range rs {
				r := &rs[i]
				t0 := time.Now()
				buf, err := requestFeatures(r, dim)
				if err != nil {
					return err
				}
				t1 := time.Now()
				v, err := m.PredictFeatures(buf[:dim])
				if err != nil {
					return err
				}
				sink += v.AttackProbability
				t2 := time.Now()
				if pass < 0 {
					continue
				}
				elapsed := t2.Sub(t0).Nanoseconds()
				features = append(features, t1.Sub(t0).Nanoseconds())
				total = append(total, elapsed)
				size := len(r.Method) + len(r.Target) + len(r.Body) + len(r.ContentType)
				if size <= 512 {
					short = append(short, elapsed)
				} else if size > 4096 {
					long = append(long, elapsed)
				}
				t3 := time.Now()
				for j := 0; j < 16; j++ {
					v, err := m.PredictFeatures(buf[:dim])
					if err != nil {
						return err
					}
					sink += v.AttackProbability
				}
				head = append(head, time.Since(t3).Nanoseconds()/16)
			}
		}
		runtime.KeepAlive(sink)
		score := func(r *request) (float64, error) {
			v, err := m.PredictRequest(r.Method, r.Target, r.ContentType, r.Body)
			return v.AttackProbability, err
		}
		one, err := throughput(score, rs, *repeats, 1)
		if err != nil {
			return err
		}
		eight, err := throughput(score, rs, *repeats, 8)
		if err != nil {
			return err
		}
		h, f := summarize(head), summarize(features)
		results = append(results, benchResult{Model: name, Head: &h, Features: &f,
			Total: summarize(total), Short: summarize(short), Long: summarize(long), SerialRPS: one, ParallelRPS: eight})
	}
	if *only == "" || *only == "cascade.json" {
		r, err := benchmarkCascade(filepath.Join(*models, "cascade.json"), rs, *repeats)
		if err != nil {
			return err
		}
		results = append(results, r)
	}
	if len(results) == 0 {
		return errors.New("unknown benchmark model")
	}
	return json.NewEncoder(os.Stdout).Encode(results)
}
