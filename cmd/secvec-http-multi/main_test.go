//go:build minirehs_regions && secvec_accuracy_wip

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"github.com/yaklang/secvec"
	"math"
	"testing"
)

func TestExtractHTTPMulti(t *testing.T) {
	cfg, e := secvec.DefaultHTTPMultiConfig()
	if e != nil {
		t.Fatal(e)
	}
	req := []byte("POST /api HTTP/1.1\r\nCookie: theme=dark; prefs=zh%20CN\r\nContent-Type: application/json\r\n\r\n" + `{"id":123,"name":"blue"}`)
	var in, out bytes.Buffer
	enc := json.NewEncoder(&in)
	x := example{Request: req, Split: "validation", Label: "benign"}
	if e := enc.Encode(x); e != nil {
		t.Fatal(e)
	}
	if e := extract(&in, &out, cfg); e != nil {
		t.Fatal(e)
	}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	r, e := secvec.EmbedHTTPMultiInto(req, cfg, &w)
	if e != nil {
		t.Fatal(e)
	}
	row := out.Bytes()
	if len(row) != 4+4*len(r.Vector) || !bytes.Equal(row[:4], []byte{2, 0, 0, 0}) {
		t.Fatal("invalid example header")
	}
	for i, v := range r.Vector {
		if binary.LittleEndian.Uint32(row[4+4*i:]) != math.Float32bits(v) {
			t.Fatalf("feature %d changed", i)
		}
	}
	if e := enc.Encode(x); e != nil {
		t.Fatal(e)
	}
	x.Split = "train"
	if e := enc.Encode(x); e != nil {
		t.Fatal(e)
	}
	if extract(&in, &out, cfg) == nil {
		t.Fatal("split contamination")
	}
	cfg.Limits.MaxRegions = 1
	for _, bad := range []example{x, {Request: req, Split: "missing", Label: "attack"}, {Request: req, Split: "train", Label: "unknown"}, {Split: "train", Label: "benign"}} {
		in.Reset()
		out.Reset()
		if e := enc.Encode(bad); e != nil {
			t.Fatal(e)
		}
		if extract(&in, &out, cfg) == nil || out.Len() > 0 {
			t.Fatal("invalid or truncated request accepted")
		}
	}
}
