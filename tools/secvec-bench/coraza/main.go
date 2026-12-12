package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"time"
)

type row struct {
	id   uint32
	y    byte
	data []byte
}

type options struct {
	attribution bool
	maxBytes    int64
	maxRequest  int64
	runs        int
	paranoia    int
	rows        string
}

func load(in io.Reader, cfg options) ([]row, string, error) {
	h := sha256.New()
	reader := bufio.NewReaderSize(io.TeeReader(in, h), 64<<10)
	var rows []row
	remaining := cfg.maxBytes
	for {
		var header [9]byte
		if _, err := io.ReadFull(reader, header[:]); err != nil {
			if err == io.EOF {
				break
			}
			return nil, "", fmt.Errorf("short frame header at %d", len(rows))
		}
		n := int64(binary.BigEndian.Uint32(header[5:]))
		if n < 1 || n > cfg.maxRequest || n > remaining || header[4] > 1 || n > int64(^uint(0)>>1) {
			return nil, "", fmt.Errorf("record %d exceeds a byte limit or has invalid size or label", len(rows))
		}
		ex := row{binary.BigEndian.Uint32(header[:4]), header[4], make([]byte, n)}
		if _, err := io.ReadFull(reader, ex.data); err != nil {
			return nil, "", fmt.Errorf("short frame body at %d", len(rows))
		}
		rows = append(rows, ex)
		remaining -= n
	}
	if len(rows) == 0 {
		return nil, "", errors.New("no frames")
	}
	return rows, fmt.Sprintf("%x", h.Sum(nil)), nil
}

func versions() map[string]string {
	versions := map[string]string{"go": runtime.Version(), "platform": runtime.GOOS + "/" + runtime.GOARCH}
	if b, ok := debug.ReadBuildInfo(); ok {
		for _, m := range b.Deps {
			switch m.Path {
			case "github.com/corazawaf/coraza/v3":
				versions["coraza"] = m.Version
			case "github.com/corazawaf/coraza-coreruleset/v4":
				versions["crs"] = m.Version
			}
		}
	}
	return versions
}

type counts struct {
	Pass          int `json:"pass"`
	Alert         int `json:"alert"`
	Review        int `json:"review"`
	ProtocolOnly  int `json:"protocol_only"`
	PolicyOnly    int `json:"policy_only"`
	RejectedOther int `json:"rejected_other"`
	Interrupted   int `json:"interrupted"`
	Incomplete    int `json:"incomplete"`
}

func (c *counts) add(d result) {
	if d.Block {
		c.Interrupted++
	}
	if d.Incomplete {
		c.Incomplete++
	}
	switch {
	case d.Alert:
		c.Alert++
	case d.Review:
		c.Review++
	case d.Block && d.Protocol:
		c.ProtocolOnly++
	case d.Block && d.Policy != 0:
		c.PolicyOnly++
	case d.Block:
		c.RejectedOther++
	default:
		c.Pass++
	}
}

func writeRows(path string, replies []result, data []row) (string, error) {
	f, err := os.OpenFile(path, os.O_EXCL|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	out := bufio.NewWriterSize(io.MultiWriter(f, h), 64<<10)
	enc := json.NewEncoder(out)
	for i := range replies {
		record := struct {
			result
			InputSHA string `json:"input_sha256"`
		}{replies[i], fmt.Sprintf("%x", sha256.Sum256(data[i].data))}
		if err = enc.Encode(&record); err != nil {
			break
		}
	}
	if err = errors.Join(err, out.Flush(), f.Close()); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func run(cfg options, in io.Reader, out io.Writer) error {
	if cfg.runs < 1 || cfg.maxBytes < 1 || cfg.maxRequest < 1 {
		return errors.New("positive run and byte limits required")
	}
	start := time.Now()
	data, digest, err := load(in, cfg)
	if err != nil {
		return err
	}
	loadNS := time.Since(start).Nanoseconds()
	buf := make([]result, len(data))
	ns := make([]int64, len(data))
	var initial, before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&initial)
	start = time.Now()
	w, err := newWorker(cfg.paranoia)
	if err != nil {
		return err
	}
	w.attribution = cfg.attribution
	buildNS := time.Since(start).Nanoseconds()
	start = time.Now()
	warm := min(512, len(data))
	for _, ex := range data[:warm] {
		w.inspect(ex)
	}
	warmNS := time.Since(start).Nanoseconds()
	for k := 0; k < cfg.runs; k++ {
		var complete, intake, entity int64
		var incomplete int
		var coverage [len(names)]int
		var classes [2]counts
		runtime.GC()
		runtime.ReadMemStats(&before)
		cpu0 := cpuNS()
		start = time.Now()
		for i, ex := range data {
			mark := time.Now()
			d := w.inspect(ex)
			ns[i] = time.Since(mark).Nanoseconds()
			d.Latency = ns[i]
			buf[i] = d
			classes[ex.y].add(d)
			intake += int64(len(ex.data))
			entity += int64(d.EntityBytes)
			if !d.Incomplete {
				complete += int64(len(ex.data))
				continue
			}
			incomplete++
			for j := range coverage {
				if d.Issues&(1<<j) != 0 {
					coverage[j]++
				}
			}
		}
		dt := time.Since(start)
		cpu1 := cpuNS()
		runtime.ReadMemStats(&after)
		secs := dt.Seconds()
		reasons := map[string]int{}
		for j, n := range coverage {
			if n > 0 {
				reasons[names[j]] = n
			}
		}
		slices.Sort(ns)
		quantile := func(perMille int64) int64 { return ns[(int64(len(ns))*perMille-1)/1000] }
		per := func(total uint64) float64 { return float64(total) / float64(len(data)) }
		r := map[string]any{
			"schema": "secvec.coraza.v1", "versions": versions(), "run": k + 1, "input_sha256": digest,
			"settings": map[string]any{"workers": runtime.GOMAXPROCS(0), "runs": cfg.runs, "format": "framed",
				"paranoia": cfg.paranoia, "rule_attribution": cfg.attribution,
				"anomaly_threshold": 5, "body_limit": bodyLimit, "body_in_memory_limit": bodyLimit,
				"adapter": "net/http.ReadRequest, RequestURI, sorted canonical header names, duplicates ordered per name"},
			"load_ns": loadNS, "initialization_ns": buildNS, "warmup_requests": warm, "warmup_ns": warmNS,
			"seconds": secs, "requests": len(data), "input_bytes": intake, "complete_input_bytes": complete,
			"entity_bytes_read": entity, "incomplete": incomplete, "incomplete_reasons": reasons, "issue_bits": names,
			"requests_per_second": float64(len(data)) / secs, "complete_requests_per_second": float64(len(data)-incomplete) / secs,
			"input_MB_per_second": float64(intake) / 1e6 / secs, "input_Mbit_per_second": float64(intake) * 8 / 1e6 / secs,
			"complete_input_Mbit_per_second": float64(complete) * 8 / 1e6 / secs,
			"p50_ns":                         quantile(500), "p95_ns": quantile(950), "p99_ns": quantile(990), "p999_ns": quantile(999),
			"go_allocs_per_request": per(after.Mallocs - before.Mallocs), "go_bytes_per_request": per(after.TotalAlloc - before.TotalAlloc),
			"warmed_waf_go_heap_delta_bytes": int64(before.HeapAlloc) - int64(initial.HeapAlloc),
			"by_label":                       map[string]counts{"benign": classes[0], "attack": classes[1]},
		}
		if cpu1 >= cpu0 && cpu0 >= 0 {
			r["process_cpu_ns"] = cpu1 - cpu0
			r["cpu_ns_per_request"] = float64(cpu1-cpu0) / float64(len(data))
		}
		if cfg.rows != "" && k == 0 {
			hash, err := writeRows(cfg.rows, buf, data)
			if err != nil {
				return err
			}
			r["rows_sha256"] = hash
		}
		if err := json.NewEncoder(out).Encode(r); err != nil {
			return err
		}
	}
	runtime.KeepAlive(w)
	return nil
}

func main() {
	runtime.GOMAXPROCS(1)
	var cfg options
	flag.Int64Var(&cfg.maxBytes, "max-bytes", 256<<20, "maximum total size of raw requests")
	flag.Int64Var(&cfg.maxRequest, "max-request-bytes", 16<<20, "maximum size of one frame")
	flag.IntVar(&cfg.runs, "runs", 1, "timed traversals of the same framed input")
	flag.IntVar(&cfg.paranoia, "paranoia", 1, "CRS blocking and detection level (1 to 4)")
	flag.StringVar(&cfg.rows, "rows", "", "write redacted first-traversal JSONL to a new local file")
	flag.BoolVar(&cfg.attribution, "rule-attribution", false, "include CRS variable classes for offline fixture audits")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(cfg, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
