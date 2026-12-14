//go:build minirehs_regions

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestFieldRankReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "example.svfr")
	for _, args := range [][]string{
		{"-mode", "payload", "-field-rank", path}, {"-field-rank", path, "-structure", "selected"},
		{"-field-rank", path, "-structure-bytes", "2"},
	} {
		if _, err := parse(args, io.Discard); err == nil {
			t.Fatalf("accepted %q", args)
		}
	}
	args := []string{"-field-rank", path}
	o, err := parse(args, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	data := append(framed(3, 0, "GET /?q=private%20reading HTTP/1.1\r\n\r\n"), framed(4, 0, "")...)
	for _, raw := range [][]byte{nil, []byte("invalid")} {
		if raw != nil {
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := run(o, bytes.NewReader(data), io.Discard); err == nil {
			t.Fatal("accepted invalid model")
		}
	}
	le := binary.LittleEndian
	b := le.AppendUint32([]byte("SVFRNK01"), 1)
	for _, spec := range []struct {
		magic string
		width uint16
	}{{"SVFWIR01", 128}, {"SVFLEX01", 88}} {
		z := le.AppendUint16([]byte(spec.magic), spec.width)
		z = le.AppendUint16(z, 1)
		z = append(z, make([]byte, 32)...)
		z = append(z, 1, 255, 0, 0)
		z = le.AppendUint64(z, 0)
		h := sha256.Sum256(z)
		b = le.AppendUint32(b, uint32(len(z)+len(h)))
		b = append(b, z...)
		b = append(b, h[:]...)
	}
	digest := sha256.Sum256(b)
	if err := os.WriteFile(path, append(b, digest[:]...), 0600); err != nil {
		t.Fatal(err)
	}
	read := func(args []string, ranked bool) []map[string]any {
		opt, err := parse(args, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err = run(opt, bytes.NewReader(data), &out); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(out.Bytes(), []byte("private")) {
			t.Fatal("leaked value")
		}
		dec := json.NewDecoder(&out)
		rows := make([]map[string]any, 2)
		for i := range rows {
			if err := dec.Decode(&rows[i]); err != nil {
				t.Fatal(err)
			}
			v, ok := rows[i]["field_rank"].(map[string]any)
			if ranked != ok || ok && v["scored"] != float64(1-i) {
				t.Fatal("missing or stale ranking", i, v)
			}
			delete(rows[i], "field_rank")
		}
		return rows
	}
	for _, mode := range [][]string{nil, {"-all-fields", "-field-spans"}, {"-shadow", "complete"}, {"-shadow", "partial"}, {"-result"}} {
		if !reflect.DeepEqual(read(mode, false), read(append(args, mode...), true)) {
			t.Fatal("ranking changed replay output", mode)
		}
	}
}

func TestPayloadRankReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tiny.svpr")
	for _, flags := range [][]string{
		{"-payload-rank", path},
		{"-mode", "payload", "-payload-rank", path, "-structure", "all"},
	} {
		if _, err := parse(flags, io.Discard); err == nil {
			t.Fatal("accepted incompatible flags")
		}
	}
	o, err := parse([]string{"-mode", "payload", "-payload-rank", path}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	data := append(framed(5, 0, "private example value"), framed(6, 0, "")...)
	check := func() error { return run(o, bytes.NewReader(data), io.Discard) }
	if check() == nil {
		t.Fatal("missing model accepted")
	}
	if err = os.WriteFile(path, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if check() == nil {
		t.Fatal("bad model accepted")
	}
	b := binary.LittleEndian.AppendUint16([]byte("SVPRNK01"), 184)
	b = binary.LittleEndian.AppendUint16(b, 1)
	b = append(b, make([]byte, 32)...)
	b = append(b, 1, 255, 0, 0)
	b = binary.LittleEndian.AppendUint64(b, 0)
	d := sha256.Sum256(b)
	if err = os.WriteFile(path, append(b, d[:]...), 0600); err != nil {
		t.Fatal(err)
	}
	replay := func(o options) []payloadRow {
		var out bytes.Buffer
		if err := run(o, bytes.NewReader(data), &out); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(out.Bytes(), []byte("private")) || bytes.Contains(out.Bytes(), []byte("payload_rank")) != (o.payloadRank != "") {
			t.Fatal("unexpected replay output")
		}
		rows := make([]payloadRow, 2)
		dec := json.NewDecoder(&out)
		for i := range rows {
			if err := dec.Decode(&rows[i]); err != nil {
				t.Fatal(err)
			}
		}
		return rows
	}
	ranked := replay(o)
	if p := ranked[0].Rank; p == nil || !p.Available || p.Index != 0 || p.Offset != 0 || p.Length != len("private example value") || p.Score != .5 || p.Band != 3 {
		t.Fatalf("unexpected ranking: %+v", p)
	}
	if p := ranked[1].Rank; p == nil || p.Available || !ranked[1].Incomplete {
		t.Fatal("ranked empty frame")
	}
	ranked[0].Rank, ranked[1].Rank = nil, nil
	o.payloadRank = ""
	if plain := replay(o); !reflect.DeepEqual(plain, ranked) {
		t.Fatal("legacy output changed")
	}
}
