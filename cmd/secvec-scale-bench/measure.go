package main

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yaklang/secvec/internal/offline"
)

type sample struct {
	service, queue int64
}

// The producer is a virtual clock. Arrival times are independent of all
// completions, even when all lanes are busy. Late starts include scheduler
// and timer jitter. No samples are shed and the tail is drained.
func due(i int, rate int64) time.Duration {
	return time.Duration(int64(i) * int64(time.Second) / rate)
}

func measure(r *report, rows []input, lanes []lane, times []sample, baseHeap uint64) error {
	s := r.Settings
	var next atomic.Int64
	var ready, done sync.WaitGroup
	ready.Add(len(lanes))
	done.Add(len(lanes))
	faults := make([]error, len(lanes))
	release := make(chan struct{})
	var start time.Time
	for j, w := range lanes {
		go func() {
			defer done.Done()
			ready.Done()
			<-release
			for {
				lo := int(next.Add(int64(s.Batch))) - s.Batch
				if lo >= len(rows) {
					return
				}
				for i := lo; i < min(lo+s.Batch, len(rows)); i++ {
					q := &rows[i]
					var arrival time.Time
					if s.Rate > 0 {
						arrival = start.Add(due(i, s.Rate))
						if wait := time.Until(arrival); wait > 0 {
							time.Sleep(wait)
						}
					}
					began := time.Now()
					v, err := w.detect(q.raw)
					elapsed := time.Since(began)
					wait := int64(0)
					if s.Rate > 0 {
						wait = began.Sub(arrival).Nanoseconds()
					}
					times[i] = sample{elapsed.Nanoseconds(), wait}
					if err != nil {
						faults[j] = fmt.Errorf("record %d: %w", i, err)
						return
					}
					if v != q.want {
						faults[j] = fmt.Errorf("result differs from serial reference at ordinal %d", i)
						return
					}
				}
			}
		}()
	}
	ready.Wait()
	runtime.GC()
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	cpu0, _, ok0 := offline.ProcessUsage()
	start = time.Now()
	close(release)
	done.Wait()
	elapsed := time.Since(start)
	cpu, rss, ok := offline.ProcessUsage()
	runtime.ReadMemStats(&b)
	if err := errors.Join(faults...); err != nil {
		return err
	}
	r.Elapsed = elapsed.Nanoseconds()
	r.HeapStart = a.HeapAlloc
	r.HeapEnd = b.HeapAlloc
	r.WorkerHeap = max(0, int64(a.HeapAlloc)-int64(baseHeap)) / int64(len(lanes))
	r.Allocs = float64(b.Mallocs-a.Mallocs) / float64(len(rows))
	r.Bytes = float64(b.TotalAlloc-a.TotalAlloc) / float64(len(rows))
	r.AllocRate = float64(b.TotalAlloc-a.TotalAlloc) / elapsed.Seconds()
	r.GC = b.NumGC - a.NumGC
	r.Pause = b.PauseTotalNs - a.PauseTotalNs
	if ok && ok0 {
		cpu -= cpu0
		used := float64(cpu) / float64(r.Elapsed)
		r.CPU, r.Peak, r.Used = &cpu, &rss, &used
	}
	r.finish(rows, times)
	return nil
}
