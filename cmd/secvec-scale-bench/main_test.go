package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func frames(items ...string) []byte {
	var b []byte
	for j, v := range items {
		b = binary.BigEndian.AppendUint32(b, uint32(j))
		b = binary.BigEndian.AppendUint32(append(b, byte(j&1)), uint32(len(v)))
		b = append(b, v...)
	}
	return b
}

func cli(t *testing.T, flags ...string) settings {
	t.Helper()
	s, err := parse(flags, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestParse(t *testing.T) {
	for _, args := range []string{"-mode bad", "-workers 0", "-workers 257", "-warm -1", "-rate -5", "-max-k 0", "-batch 0", "-max-bytes 8", "-capture-complete", "-wire", "-mode semantic", "-semantic-model x", "-joint-model x -mode http", "-mode http-semantic -semantic-model y", "extra"} {
		if _, err := parse(strings.Fields(args), io.Discard); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
	if s := cli(t, "-mode", "http-semantic", "-semantic-model", "one", "-joint-model", "two", "-rate", "5000"); s.Batch != 1 || s.Workers != 1 || s.Runs != 3 {
		t.Fatal(s)
	}
}

func TestInputIntegrity(t *testing.T) {
	data := frames("abc", "", "x\x00\xffy")
	s := cli(t)
	s.Frame = 4
	s.Budget = int64(len(data))
	s.Records = 3
	rows, hash, err := read(bytes.NewReader(data), s)
	if err != nil || len(rows) != 3 || string(rows[0].raw) != "abc" || string(rows[2].raw) != "x\x00\xffy" || hash != fmt.Sprintf("%x", sha256.Sum256(data)) {
		t.Fatal(err, hash)
	}
	for _, x := range [][]byte{nil, data[:3], data[:10], data[:len(data)-1], append(bytes.Clone(data), 0), frames("12345"), frames("", "", "", "")} {
		if _, _, err := read(bytes.NewReader(x), s); err == nil {
			t.Fatalf("accepted malformed length %d", len(x))
		}
	}
	s.Budget--
	if _, _, err := read(bytes.NewReader(data), s); err == nil {
		t.Fatal("ignored aggregate cap")
	}
}

func TestInterpretationFlags(t *testing.T) {
	for _, args := range []string{
		"-min-k 3",
		"-mode http -min-k 4 -max-k 3",
		"-mode shadow -min-k -2",
		"-mode http -field-edits 65",
		"-mode shadow -syntax-tokens 32",
		"-mode http-semantic -semantic-model a -joint-model b -syntax-tokens -1",
		"-mode http-semantic -semantic-model a -joint-model b -field-edits -1",
	} {
		if _, err := parse(strings.Fields(args), io.Discard); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
	s := cli(t, "-mode", "http-semantic", "-semantic-model", "a", "-joint-model", "b", "-min-k", "3", "-field-edits", "512", "-syntax-tokens", "4096")
	if s.MinK != 3 || s.FieldEdits != 512 || s.SyntaxTokens != 4096 {
		t.Fatal(s)
	}
}

func TestReserveFlags(t *testing.T) {
	for _, args := range []string{
		"-standard-bytes 1",
		"-mode shadow -record-reserve",
		"-mode http -standard-bytes -1",
		"-mode http-semantic -semantic-model a -joint-model b -stage-bytes 64 -standard-bytes 65",
	} {
		if _, err := parse(strings.Fields(args), io.Discard); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
	s := cli(t, "-mode", "http-semantic", "-semantic-model", "a", "-joint-model", "b", "-stage-bytes", "512", "-standard-bytes", "128", "-record-reserve")
	if !s.RecordReserve || s.StandardBytes != 128 || s.StageBytes != 512 {
		t.Fatal(s)
	}
}

func TestPeakQueue(t *testing.T) {
	// Compare to a direct enumeration at every arrival. Include starts
	// on an arrival boundary, tiny rates and out-of-order workers.
	for _, rate := range []int64{1, 3, 17, 65537, 999999999, 1e9} {
		times := make([]sample, 61)
		scratch := make([]int64, len(times))
		if peak := peakQueue(times, rate, scratch); peak != 0 {
			t.Fatal("idle", rate, peak)
		}
		for i := range times {
			times[i].queue = int64(due(i+(i*7)%11, rate)-due(i, rate)) + int64(i%2)
		}
		times[0].queue = 1<<63 - 1
		var want int
		for i := range times {
			n := 0
			for j := 0; j <= i; j++ {
				if times[j].queue > int64(due(i, rate)-due(j, rate)) {
					n++
				}
			}
			want = max(want, n)
		}
		if got := peakQueue(times, rate, scratch); got != want {
			t.Fatalf("rate %d: peak %d, want %d", rate, got, want)
		}
	}
}

func TestCoverageGroups(t *testing.T) {
	rows := []input{
		{raw: []byte{1, 2}, want: observation{Payload: 1, Selected: 1, Review: true, Incomplete: true}},
		{raw: []byte{2, 3, 4}, want: observation{Payload: 2, Alert: true, Incomplete: true}},
		{raw: []byte{3}, want: observation{Incomplete: true}},
		{raw: []byte{4, 5}, want: observation{Payload: 2, Selected: 2}},
	}
	times := []sample{{90, 1}, {80, 4}, {1, 500}, {10, 2}}
	for _, rate := range []int64{0, 1e9} {
		r := report{Settings: settings{Workers: 2, Rate: rate}, Elapsed: 1e6}
		r.finish(rows, times)
		if r.Incomplete != 3 || r.IncompleteOnly != 1 || r.IncompleteAlerts != 1 || r.IncompleteReviews != 1 ||
			r.Passes != 1 || r.CompleteBytes != 2 || r.CompletePayload != 2 {
			t.Fatal(r)
		}
		g := r.Groups["coverage/incomplete"]
		if g.Records != 3 || g.Alerts != 1 || g.Reviews != 1 || g.Bytes != 6 || g.PayloadBytes != 3 || g.Selected != 1 ||
			g.CompleteBytes != 0 || g.Complete != 0 || g.CompletePayload != 0 || g.Service.P50 != 80 {
			t.Fatal(g)
		}
		if full := r.Groups["coverage/complete"]; full.Records != 1 || full.Complete != 1 || full.CompletePayload != 2 || full.CompleteBytes != 2 {
			t.Fatal(full)
		}
		if rate == 0 {
			if g.EndToEnd != nil || g.Queue != nil || r.PeakQueueDepth != nil {
				t.Fatal("scheduled fields in saturation results")
			}
		} else if g.EndToEnd == nil || g.Queue == nil || g.Queue.P50 != 4 || g.EndToEnd.P50 != 91 ||
			r.PeakQueueDepth == nil || *r.PeakQueueDepth != 3 {
			t.Fatal(g, r.PeakQueueDepth)
		}
	}
}

type fake struct {
	calls atomic.Int64
	drift bool
}

func (f *fake) close() error { return nil }
func (f *fake) detect(b []byte) (observation, error) {
	f.calls.Add(1)
	return observation{Alert: f.drift, Payload: len(b), Incomplete: len(b) == 0}, nil
}

func TestSaturationAndArrivals(t *testing.T) {
	if due(500000, 1000) != 500*time.Second || due(3, 3) != time.Second {
		t.Fatal("arrival arithmetic")
	}
	for _, rate := range []string{"0", "25000"} {
		s := cli(t, "-rate", rate, "-workers", "4", "-batch", "7")
		rows := make([]input, 83)
		for i := 1; i < len(rows); i++ {
			rows[i].raw = []byte{byte(i)}
		}
		if _, err := reference(rows, new(fake)); err != nil {
			t.Fatal(err)
		}
		lanes := []lane{new(fake), new(fake), new(fake), new(fake)}
		r := report{Settings: s}
		if err := measure(&r, rows, lanes, make([]sample, len(rows)), 0); err != nil {
			t.Fatal(err)
		}
		var calls int
		for _, w := range lanes {
			calls += int(w.(*fake).calls.Load())
		}
		if calls != len(rows) || r.Passes != 82 || r.Incomplete != 1 || r.Records != len(rows) || r.FullQPS >= r.QPS || r.Elapsed < int64(due(82, 25000)) && s.Rate > 0 {
			t.Fatal(calls, r)
		}
		if s.Rate == 0 {
			if r.Queue != nil || r.EndToEnd != r.Service {
				t.Fatal("queue in closed workload")
			}
		} else if r.Queue == nil || r.Queue.P50 < 0 || r.EndToEnd.P99 < r.Service.P99 || r.FirstLag == nil || r.LastLag == nil {
			t.Fatal("inconsistent latency")
		}
		for _, w := range lanes {
			w.(*fake).drift = true
		}
		if err := measure(&r, rows, lanes, make([]sample, len(rows)), 0); err == nil || !strings.Contains(err.Error(), "serial reference") {
			t.Fatal("no drift check", err)
		}
	}
}

func TestReportAccounting(t *testing.T) {
	s := cli(t, "-mode", "semantic", "-semantic-model", "omitted", "-rate", "1")
	r := report{Settings: s, Elapsed: 1e9}
	rows := []input{
		{raw: []byte{0}, want: observation{Incomplete: true, Issues: 8, Alert: true, Terminals: 2, Protocol: true, Policy: 3}},
		{raw: []byte{2, 2}, want: observation{Available: true, Review: true, Payload: 2, Terminals: 1}},
		{raw: []byte{1, 2, 3}, want: observation{Available: true, Payload: 3}},
		{raw: []byte{3, 4, 5, 6}, want: observation{Segments: 2, Payload: 4}},
	}
	r.finish(rows, []sample{{1, 500}, {10, 30}, {20, 10}, {2, 100}})
	if r.FullQPS != 3 || r.CompleteBytes != 9 || r.Passes != 2 || r.Alerts != 1 || r.Reviews != 1 || r.Issues[8] != 1 || r.Groups["terminal/zero"].Records != 2 || r.Groups["semantic/one_terminal"].Records != 1 || r.Groups["semantic/multi_segment"].Records != 1 || r.Groups["terminal/multiple"].Records != 1 {
		t.Fatal(r)
	}
	if r.Protocol != 1 || r.Violations != 1 || r.QueueDepth == nil || *r.QueueDepth != 640.0/1e9 {
		t.Fatal("status overlap or queue integral")
	}
	if r.Service.P50 != 2 || r.EndToEnd.P50 != 40 || r.EndToEnd.P999 != 501 || r.FirstLag.P50 != 500 || r.LastLag.P50 != 100 || r.Queue.P95 != 500 {
		t.Fatal(r.EndToEnd)
	}
}

func TestMediaGroups(t *testing.T) {
	for raw, want := range map[string]string{
		"GET / HTTP/1.1\r\n\r\n": "no-body",
		"POST / HTTP/1.1\nCoNteNt-Type: Application/vnd.demo+Json; charset=utf-8\n\n{}": "json",
		"POST / HTTP/1.1\r\nContent-Type: text/xml\r\nContent-Type: text/xml\r\n\r\n":   "repeated",
		"POST / HTTP/1.1\n\nContent-Type: text/xml\n\n":                                 "unspecified",
		"broken": "unknown",
	} {
		if got := mediaGroup([]byte(raw)); got != "media/"+want {
			t.Error(got, want)
		}
	}
}

func TestEndToEnd(t *testing.T) {
	in := frames("hello", "", "a%20note", "a\x00b")
	prev := runtime.GOMAXPROCS(0)
	var key string
	for _, m := range []string{"payload", "payload-pooled"} {
		s := cli(t, "-mode", m, "-runs", "2", "-workers", "2")
		if m == "payload-pooled" {
			s.Shuffle = 42
		}
		var dst bytes.Buffer
		if err := run(s, bytes.NewReader(in), &dst); err != nil {
			t.Fatal(err)
		}
		if runtime.GOMAXPROCS(0) != prev {
			t.Fatal("changed process settings")
		}
		d := json.NewDecoder(&dst)
		for j := 1; j <= 2; j++ {
			var r report
			if err := d.Decode(&r); err != nil {
				t.Fatal(err)
			}
			if key == "" {
				key = r.Reference
			}
			if r.Schema != "secvec.scale.v1" || r.Reference != key || len(key) != 64 || len(r.Models["payload"]) != 64 || r.Run != j || r.Records != 4 || r.Incomplete != 1 || r.Processors != s.Workers {
				t.Fatal(r)
			}
		}
		if err := d.Decode(new(report)); err != io.EOF {
			t.Fatal(err)
		}
	}
}
