//go:build minirehs_regions

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/pprof"
	"slices"
	"time"

	"github.com/yaklang/secvec"
)

// observe is a fixed-protocol, one-process-per-traversal measurement.
// tools/secvec-bench/observe.py pairs processes in alternating order.
// The normal binary has no instrumentation in the detector, the scanner,
// or the timed loop. The diagnostic overlay must identify itself.
var instrumented struct {
	mode  string
	begin func()
	end   func() any
}

type serialResult struct {
	Mode, InputSHA256, DecisionSHA256                           string
	Calls, Bytes, FullBytes, Payload, Alert, Review, Incomplete int
	TimeNs, P50, P95, P99, P999                                 int64
	Memory, Allocs                                              uint64
	NumGC                                                       uint32
	RawMbps, RequestsPerSecond, BytesPerOp, AllocsPerOp         float64
	Observation                                                 any `json:",omitempty"`
}

func observeHTTP(args []string, src io.Reader, dst io.Writer) error {
	fs := flag.NewFlagSet("secvec-http-bench observe", flag.ContinueOnError)
	mode := fs.String("mode", "off", "off, cpu, or the diagnostic overlay's mode (stages or passes)")
	profile := fs.String("cpuprofile", "", "new file for -mode=cpu (required)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Read framed HTTP requests on stdin. One full warmup and one timed traversal on one OS thread. See tools/secvec-bench/observe.py for paired runs.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || (*mode == "cpu") != (*profile != "") {
		return errors.New("observe: use -cpuprofile only with -mode=cpu")
	}
	if *mode == "cpu" || *mode == "off" {
		if instrumented.mode != "" {
			return errors.New("observe: instrumented binary cannot report baseline or CPU runs")
		}
	} else if *mode == "" || instrumented.mode != *mode || instrumented.begin == nil || instrumented.end == nil {
		return errors.New("observe: invalid mode or missing instrumented build")
	}
	prev := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(prev)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	h := sha256.New()
	data, err := load(io.TeeReader(src, h), "framed", 256<<20, maxRequest)
	if err != nil {
		return err
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		return err
	}
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		return err
	}
	// Match the corpus driver, including resident model initialization.
	if _, err = secvec.DefaultPayloadModel(); err != nil {
		return err
	}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	for i := range data {
		if _, err = d.DetectInto(data[i].Request, cfg, nil, &w); err != nil {
			return fmt.Errorf("warmup record %d: %w", i+1, err)
		}
	}
	r := serialResult{Mode: *mode, InputSHA256: hex.EncodeToString(h.Sum(nil)), Calls: len(data)}
	latency := make([]int64, r.Calls)
	decision := make([]byte, r.Calls)
	var before, after runtime.MemStats
	runtime.GC()
	var f *os.File
	if *profile != "" {
		f, err = os.OpenFile(*profile, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		if err = pprof.StartCPUProfile(f); err != nil {
			return errors.Join(err, f.Close())
		}
	}
	if instrumented.begin != nil {
		instrumented.begin()
	}
	runtime.ReadMemStats(&before)
	start := time.Now()
	for i := range data {
		buf := data[i].Request
		now := time.Now()
		x, e := d.DetectInto(buf, cfg, nil, &w)
		latency[i] = time.Since(now).Nanoseconds()
		if e != nil {
			err = fmt.Errorf("record %d: %w", i+1, e)
			break
		}
		if x.Alert {
			r.Alert++
			decision[i] |= 1
		}
		if x.Review {
			r.Review++
			decision[i] |= 2
		}
		if x.Incomplete {
			r.Incomplete++
			decision[i] |= 4
		} else {
			r.FullBytes += len(buf)
		}
		r.Bytes += len(buf)
		r.Payload += x.Regions.Stats.PayloadBytes
	}
	r.TimeNs = time.Since(start).Nanoseconds()
	runtime.ReadMemStats(&after)
	if instrumented.end != nil {
		r.Observation = instrumented.end()
	}
	if f != nil {
		pprof.StopCPUProfile()
		err = errors.Join(err, f.Close())
	}
	if err != nil {
		return err
	}
	r.Memory = after.TotalAlloc - before.TotalAlloc
	r.Allocs = after.Mallocs - before.Mallocs
	r.NumGC = after.NumGC - before.NumGC
	sum := sha256.Sum256(decision)
	r.DecisionSHA256 = hex.EncodeToString(sum[:])
	slices.Sort(latency)
	q := func(p int) int64 { return latency[(int64(r.Calls)*int64(p)-1)/1000] }
	r.P50, r.P95, r.P99, r.P999 = q(500), q(950), q(990), q(999)
	r.RawMbps = float64(r.Bytes) * 8000 / float64(r.TimeNs)
	r.RequestsPerSecond = float64(r.Calls) * 1e9 / float64(r.TimeNs)
	r.BytesPerOp = float64(r.Memory) / float64(r.Calls)
	r.AllocsPerOp = float64(r.Allocs) / float64(r.Calls)
	runtime.KeepAlive(data)
	return json.NewEncoder(dst).Encode(r)
}
