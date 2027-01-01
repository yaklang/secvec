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

func TestExtractReviewGroups(t *testing.T) {
	packet := func(c string) []byte {
		return []byte("GET /shop HTTP/1.1\r\nHost: shop.example\r\nCookie: " + c + "\r\n\r\n")
	}
	var in, out bytes.Buffer
	for _, c := range []string{"flag=ok", "theme=onload=done; b=onerror=failed", "theme=onload=done; a=one%00two"} {
		err := json.NewEncoder(&in).Encode(map[string]any{"request": packet(c), "label": "benign", "split": "train"})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := extract(&in, &out); err != nil {
		t.Fatal(err)
	}
	const width = 8 + 4*len(secvec.HTTPReviewVector{})
	if out.Len() != 3*width {
		t.Fatal(out.Len())
	}
	for i := 0; i < 3; i++ {
		r := out.Next(width)
		if r[0] != 0 || r[1] != 0 || r[3] != 0 || binary.LittleEndian.Uint32(r[4:]) != uint32(2+i/2) || (r[2] == 1) != (i < 2) {
			t.Fatal("wrong group or permissions", i)
		}
		v := math.Float32frombits(binary.LittleEndian.Uint32(r[8+4*secvec.DimValueCookie:]))
		if v != 1 {
			t.Fatal("incorrect value schema")
		}
	}
	for _, s := range []string{"{}", "not json", `{"request":"eA==","split":"bad","label":"attack"}`, `{"request":"eA==","split":"validation","label":"bad"}`} {
		if extract(strings.NewReader(s), &out) == nil {
			t.Fatal("accepted invalid input")
		}
	}
}
