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
	for _, mode := range [][]string{{"-min-k", "2"}, {"-min-k", "2", "-all-fields", "-field-spans"}, {"-min-k", "2", "-shadow", "complete"}, {"-min-k", "2", "-shadow", "partial"}, {"-min-k", "2", "-result"}} {
		if !reflect.DeepEqual(read(mode, false), read(append(args, mode...), true)) {
			t.Fatal("ranking changed replay output", mode)
		}
	}
}

func TestJointRankReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tiny.svjr")
	for _, other := range [][]string{nil, {"-result", "-mode", "payload"}, {"-result", "-shadow", "complete"}, {"-result", "-structure", "all"}, {"-result", "-field-rank", path}, {"-result", "-structure-bytes", "80"}} {
		if _, err := parse(append([]string{"-joint-rank", path}, other...), io.Discard); err == nil {
			t.Fatal("accepted incompatible options", other)
		}
	}
	data := append(framed(1, 0, "GET /?q=private%20item HTTP/1.1\r\nHost: test.invalid\r\n\r\n"), framed(2, 0, "")...)
	args := []string{"-result", "-min-k", "2", "-joint-rank", path}
	o, err := parse(args, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{nil, []byte("invalid")} {
		if bad != nil {
			if err = os.WriteFile(path, bad, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err = run(o, bytes.NewReader(data), io.Discard); err == nil {
			t.Fatal("invalid model")
		}
	}
	le := binary.LittleEndian
	f := le.AppendUint16([]byte("SVJROL01"), 336)
	f = le.AppendUint16(f, 1)
	f = append(f, make([]byte, 32)...)
	f = append(f, 1, 255, 255, 0, 0)
	f = le.AppendUint64(f, 0)
	h := sha256.Sum256(f)
	b := le.AppendUint32([]byte("SVJRNK01"), 1)
	b = le.AppendUint32(b, uint32(len(f)+len(h)))
	b = append(b, f...)
	b = append(b, h[:]...)
	h = sha256.Sum256(b)
	if err = os.WriteFile(path, append(b, h[:]...), 0600); err != nil {
		t.Fatal(err)
	}
	for _, capture := range []string{"complete", "unknown", "partial"} {
		opt, err := parse(append(args, "-capture", capture), io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		var dst bytes.Buffer
		if err = run(opt, bytes.NewReader(data), &dst); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(dst.Bytes(), []byte("private")) {
			t.Fatal("retained value")
		}
		dec := json.NewDecoder(&dst)
		for i := 0; i < 2; i++ {
			var row resultRecord
			if err = dec.Decode(&row); err != nil {
				t.Fatal(err)
			}
			if row.FieldRank != nil || row.JointRank == nil || row.JointRank.Scored != 1-i || row.JointRank.Best.Available != (i == 0) || row.Result.Coverage.Complete != (i == 0 && capture == "complete") || (row.Result.RiskSource == "http_joint") != (i == 0) {
				t.Fatal("missing or stale observation", capture, i, row)
			}
		}
	}
}

func TestHTTPSemanticReplayOptions(t *testing.T) {
	args := []string{"-http-semantic-rank", "request.svhs", "-semantic-rank", "teacher.svsr"}
	for _, suffix := range [][]string{
		nil, {"-result", "-mode", "payload"}, {"-result", "-structure", "all"},
		{"-result", "-field-rank", "field"}, {"-result", "-joint-rank", "joint"},
		{"-result", "-structure-tokens", "64"}, {"-result", "-all-fields"},
	} {
		if _, err := parse(append(args, suffix...), io.Discard); err == nil {
			t.Fatal("accepted incompatible options", suffix)
		}
	}
	if _, err := parse([]string{"-result", "-http-semantic-rank", "request.svhs"}, io.Discard); err == nil {
		t.Fatal("accepted unbound request forest")
	}
	o, err := parse(append(args, "-result"), io.Discard)
	if err != nil || o.capture != "unknown" {
		t.Fatal(err, o.capture)
	}
	o.semanticRank = filepath.Join(t.TempDir(), "bad")
	if err = os.WriteFile(o.semanticRank, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = run(o, bytes.NewReader(nil), io.Discard); err == nil {
		t.Fatal("invalid teacher")
	}
}

func TestViewRankReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tiny.svvr")
	o, err := parse([]string{"-mode", "payload", "-result", "-view-rank", path}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	data := append(framed(7, 0, "private%20name"), framed(8, 0, "plain")...)
	data = append(data, framed(9, 0, "")...)
	for _, invalid := range [][]byte{nil, []byte("not a view model")} {
		if invalid != nil {
			if err = os.WriteFile(path, invalid, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err = run(o, bytes.NewReader(data), io.Discard); err == nil {
			t.Fatal("invalid model")
		}
	}
	le := binary.LittleEndian
	f := le.AppendUint16([]byte("SVVROL01"), 856)
	f = le.AppendUint16(f, 1)
	f = append(f, make([]byte, 32)...)
	f = append(f, 1, 255, 255, 0, 0)
	f = le.AppendUint64(f, 0)
	h := sha256.Sum256(f)
	b := le.AppendUint32([]byte("SVVRNK01"), 1)
	b = le.AppendUint32(b, uint32(len(f)+len(h)))
	b = append(b, f...)
	b = append(b, h[:]...)
	h = sha256.Sum256(b)
	if err = os.WriteFile(path, append(b, h[:]...), 0600); err != nil {
		t.Fatal(err)
	}
	var dst bytes.Buffer
	if err = run(o, bytes.NewReader(data), &dst); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(dst.Bytes(), []byte("private")) {
		t.Fatal("retained value")
	}
	dec := json.NewDecoder(&dst)
	for i := 0; i < 3; i++ {
		var row resultRecord
		if err = dec.Decode(&row); err != nil {
			t.Fatal(err)
		}
		if row.ViewRank == nil || row.JointRank != nil || row.FieldRank != nil ||
			row.ViewRank.Available != (i == 0) || (row.ViewRank.Terminal == 2) != (i == 0) ||
			(row.Result.RiskSource == "payload_views") != (i < 2) || row.Result.Coverage.Complete != (i < 2) {
			t.Fatal("missing or stale view", i, row)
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
