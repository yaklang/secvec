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
