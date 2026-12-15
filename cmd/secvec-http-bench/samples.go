//go:build minirehs_regions

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"math/bits"
	"runtime"

	"github.com/yaklang/secvec"
)

type timing struct {
	Count int   `json:"count"`
	Ns    int64 `json:"total_ns"`
	Min   int   `json:"min"`
	Max   int   `json:"max"`
}

type distribution [bits.UintSize + 1]timing

func (d *distribution) add(n int, ns int64) {
	t := &d[bits.Len(uint(n))]
	if t.Count == 0 {
		t.Min = n
		t.Max = n
	}
	t.Min = min(n, t.Min)
	t.Max = max(n, t.Max)
	t.Count++
	t.Ns += ns
}

func (d distribution) MarshalJSON() ([]byte, error) {
	s := make([]timing, 0, len(d))
	for _, v := range d {
		if v.Count > 0 {
			s = append(s, v)
		}
	}
	return json.Marshal(s)
}

type rowStats struct {
	PayloadBytes  int                     `json:"payload_bytes"`
	Fields        int                     `json:"fields"`
	K             int                     `json:"k"`
	Issues        secvec.HTTPScanIssue    `json:"issues"`
	ReviewReasons secvec.HTTPReviewReason `json:"review_reasons,omitempty"`
	Incomplete    bool                    `json:"incomplete"`
	Protocol      bool                    `json:"protocol_anomaly,omitempty"`
	Alert         bool                    `json:"alert"`
	Review        bool                    `json:"review"`
}

func details(r *secvec.HTTPDetection, why secvec.HTTPReviewReason) rowStats {
	return rowStats{
		Protocol:     r.Regions.Stats.ProtocolAnomaly(),
		PayloadBytes: r.Regions.Stats.PayloadBytes, Fields: r.Regions.Stats.InputFields, K: len(r.Regions.Fields),
		Issues: r.Regions.CoverageIssues(), ReviewReasons: why, Incomplete: r.Incomplete, Alert: r.Alert, Review: r.Review,
	}
}

type series struct {
	times []int64
	stats []rowStats
}

func newSeries(n, runs int) (series, error) {
	if runs < 1 || n <= 0 || n > int(^uint(0)>>1)/8/runs {
		return series{}, errors.New("invalid timing series size")
	}
	return series{make([]int64, n*runs), make([]rowStats, n)}, nil
}

// Store each traversal contiguously. Serialize after timing so disk speed
// and JSON encoding cannot influence throughput, latency or allocation rates.
func (s series) write(w io.Writer, data []row, runs int) error {
	buf := bufio.NewWriterSize(w, 128<<10)
	enc := json.NewEncoder(buf)
	type sample struct {
		ID    uint32  `json:"id"`
		Y     int     `json:"y"`
		Bytes int     `json:"bytes"`
		Ns    []int64 `json:"ns"`
		rowStats
	}
	x := sample{Ns: make([]int64, runs)}
	for i, r := range data {
		for j := range x.Ns {
			x.Ns[j] = s.times[len(data)*j+i]
		}
		x.ID, x.Bytes, x.rowStats = r.ID, len(r.Request), s.stats[i]
		switch r.Label {
		case "attack":
			x.Y = 1
		case "benign":
			x.Y = 0
		default:
			x.Y = -1
		}
		if err := enc.Encode(&x); err != nil {
			return err
		}
	}
	return buf.Flush()
}

// HeapAlloc across a forced collection before and after closing the only
// worker estimates retained Go heap. The corpus, timing buffers, shared
// detector and model stay live. Native allocations are outside this delta.
func retainedHeap(w *secvec.HTTPRegionWorkspace) (int64, error) {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if err := w.Close(); err != nil {
		return 0, err
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(w)
	return max(0, int64(before.HeapAlloc)-int64(after.HeapAlloc)), nil
}
