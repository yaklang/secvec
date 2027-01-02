//go:build minirehs_regions && secvec_accuracy_wip

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestExtractWireOrder(t *testing.T) {
	ex := example{Request: []byte("GET / HTTP/1.1\r\nCookie: a=123; a=onload=done\r\n\r\n"),
		Name: "a", Location: secvec.LocCookie, Split: "validation", Label: "benign"}
	encode := func(row example) []byte {
		b, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		return append(b, '\n')
	}
	var out bytes.Buffer
	if err := extract(bytes.NewReader(encode(ex)), &out); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatal("implicit occurrence", err)
	}
	n := 0
	ex.Occurrence = &n
	first := encode(ex)
	n++
	second := encode(ex)
	if err := extract(bytes.NewReader(append(first, second...)), &out); err != nil {
		t.Fatal(err)
	}
	const size = 4 + 4*len(secvec.HTTPValueVector{})
	b := out.Bytes()
	digit := func(b []byte) float32 {
		return math.Float32frombits(binary.LittleEndian.Uint32(b[4+4*secvec.DimValueDigits:]))
	}
	if len(b) != 2*size || !bytes.Equal(b[:4], []byte{2, 0, 0, 0}) || digit(b) != 1 || digit(b[size:]) != 0 {
		t.Fatal("wrong field or row layout")
	}
	ex.Split = "train"
	if err := extract(bytes.NewReader(append(first, encode(ex)...)), &out); err == nil || !strings.Contains(err.Error(), "cross-split") {
		t.Fatal("split leak", err)
	}
	for _, i := range []int{-1, 2} {
		ex.Occurrence = &i
		if err := extract(bytes.NewReader(encode(ex)), &out); err == nil {
			t.Fatal("invalid occurrence")
		}
	}
}
