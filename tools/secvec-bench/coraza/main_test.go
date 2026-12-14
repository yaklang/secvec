package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func pack(id uint32, y byte, text string) []byte {
	b := make([]byte, 9)
	binary.BigEndian.PutUint32(b[:4], id)
	b[4] = y
	binary.BigEndian.PutUint32(b[5:9], uint32(len(text)))
	return append(b, text...)
}
func TestFramedInput(t *testing.T) {
	cfg := options{maxBytes: 4, maxRequest: 4}
	for _, buf := range [][]byte{
		{}, {1, 2, 3}, pack(0, 2, "ok"), pack(0, 1, ""), pack(0, 1, "large"), pack(0, 1, "ok")[:10], append(pack(1, 0, "abc"), pack(1, 0, "ab")...),
	} {
		if _, _, e := load(bytes.NewReader(buf), cfg); e == nil {
			t.Fatal("invalid frame accepted")
		}
	}
	valid := pack(42, 1, "a\x00b!")
	rows, d, e := load(bytes.NewReader(valid), cfg)
	if e != nil || len(rows) != 1 || rows[0].id != 42 || rows[0].y != 1 || !bytes.Equal(rows[0].data, valid[9:]) || len(d) != 64 {
		t.Fatalf("frame error %v", e)
	}
}
func TestReferenceClasses(t *testing.T) {
	var r result
	for _, id := range []int{911011, 920012, 931013, 942014, 949110} {
		r.matched(id)
	}
	if !reflect.DeepEqual(r, result{}) {
		t.Fatalf("setup rule %+v", r)
	}
	r.matched(920440)
	if r.Policy != 920440 || r.Protocol || r.AttackRule != 0 {
		t.Fatalf("policy %+v", r)
	}
	r.matched(920100)
	if !r.Protocol || r.AttackRule != 0 {
		t.Fatalf("protocol %+v", r)
	}
	r.matched(200002)
	if r.Issues != issueBodyProcessor {
		t.Fatalf("body error %+v", r)
	}
	r.matched(942100)
	r.matched(941100)
	if r.AttackRule != 942100 {
		t.Fatalf("first match %+v", r)
	}
}
func TestOneMessage(t *testing.T) {
	w, e := newWorker(1)
	if e != nil {
		t.Fatal(e)
	}
	const valid = "GET / HTTP/1.1\r\nHost: fixture.example.test\r\nAccept: */*\r\nUser-Agent: fixture\r\n\r\n"
	for _, x := range []struct {
		text  string
		issue uint32
	}{
		{valid, 0},
		{"x\r\n", issueRequest},
		{valid + "tail", issueLength},
		{"POST / HTTP/1.1\r\nHost: fixture.example.test\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nok", issueBodyRead},
		{"POST / HTTP/1.1\r\nHost: fixture.example.test\r\nContent-Encoding: custom\r\nContent-Length: 2\r\n\r\nok", issueContentEncoding},
		{valid, 0},
	} {
		r := w.inspect(row{data: []byte(x.text)})
		if r.Incomplete != (x.issue != 0) || (r.Issues&x.issue) != x.issue || r.Review != (r.Incomplete && !r.Block) || r.Alert && r.Review {
			t.Errorf("expected %d got %+v", x.issue, r)
		}
		if x.issue == 0 && (r.Block || r.AttackRule != 0) {
			t.Errorf("unexpected alert %+v", r)
		}
	}
}
func TestBenchmarkOutput(t *testing.T) {
	const msg = "GET /private-fixture-marker HTTP/1.1\r\nHost: fixture.example.test\r\nAccept: */*\r\nUser-Agent: fixture\r\n\r\n"
	path := filepath.Join(t.TempDir(), "rows.jsonl")
	f := append(pack(42, 0, msg), pack(14, 1, "missing")...)
	cfg := options{maxBytes: 2048, maxRequest: 1024, runs: 2, paranoia: 1, rows: path}
	var out bytes.Buffer
	if e := run(cfg, bytes.NewReader(f), &out); e != nil {
		t.Fatal(e)
	}
	rows, err := os.ReadFile(path)
	if err != nil || bytes.Contains(rows, []byte("private-fixture-marker")) || strings.Contains(out.String(), "private-fixture-marker") {
		t.Fatal("raw request in report or missing output")
	}
	lines := bytes.Split(bytes.TrimSpace(out.Bytes()), []byte{'\n'})
	if len(lines) != cfg.runs {
		t.Fatal("missing traversals")
	}
	var v map[string]any
	for i, line := range lines {
		var item map[string]any
		if err := json.Unmarshal(line, &item); err != nil {
			t.Fatal(err)
		}
		settings := item["settings"].(map[string]any)
		if item["run"] != float64(i+1) || settings["runs"] != float64(cfg.runs) || settings["format"] != "framed" {
			t.Fatal("missing timing scope")
		}
		if i == 0 {
			v = item
		} else if _, ok := item["rows_sha256"]; ok {
			t.Fatal("reference timing rows are from the first traversal only")
		}
	}
	if v["requests"] != float64(2) || v["incomplete"] != float64(1) || v["complete_input_bytes"] != float64(len(msg)) || v["input_bytes"] != float64(len(msg)+7) {
		t.Fatal("bad coverage")
	}
	if v["p99_ns"] != v["p999_ns"] || v["complete_input_Mbit_per_second"].(float64) >= v["input_Mbit_per_second"].(float64) {
		t.Fatal("bad rates")
	}
	if v["rows_sha256"] != fmt.Sprintf("%x", sha256.Sum256(rows)) || !bytes.Contains(rows, []byte(fmt.Sprintf("%x", sha256.Sum256([]byte(msg))))) {
		t.Fatal("unbound observation")
	}
	if _, err := writeRows(path, nil, nil); !errors.Is(err, os.ErrExist) {
		t.Fatal("row output overwrite")
	}
}
