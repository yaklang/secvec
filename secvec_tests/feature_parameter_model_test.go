//go:build secvec_accuracy_wip

package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
)

// The trained assignment and the independent value are distinct views.
// Digests use all float32 bits from 94ab1ff/1436989, including prefixes,
// the HTTP context, metadata and the per-key sketch. No model output
// from the implementation under test is used to select a comparison.
func TestHTTPParameterModelSpellings(t *testing.T) {
	pairs := []string{
		"name%2Ftitle=salad&plain=blue&page=17&limit=2",
		"red%2Flabel=amber+wine&plain=2&ID=ab&next=3",
		"A%20B=&bare&=cat&item=a=b&" + strings.Repeat("flag=4&", 160) + "hi%3Dlabel=9",
		"note=green~~~blue%20tone&next=2",
		"note=blue%20green&plain=8&note=7",
		"memo=" + strings.Repeat("b", 7000) + "%20field&plain=5",
		"note=" + strings.Repeat("j", 1024) + strings.Repeat("k", 1024) + "&page=9",
		"time%3Dcol=" + strings.Repeat("y", 5000) + "&note=x",
	}
	e, err := sv.NewDefaultEngine()
	if err != nil {
		t.Fatal(err)
	}
	m, err := sv.DefaultHTTPParamModel()
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	var w sv.FlowWorkspace
	var b [4][]byte
	for _, data := range pairs {
		for _, msg := range []string{
			"GET /items?" + data + " HTTP/1.1\r\nHost: test.invalid\r\n\r\n",
			"POST /items HTTP/1.1\r\nHost: test.invalid\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " + strconv.Itoa(len(data)) + "\r\n\r\n" + data,
		} {
			src := []byte(msg)
			fd, params := sv.DissectHTTPModelParamsInto(src, nil, &w)
			if len(fd.Params) != len(params) || len(params) == 0 {
				t.Fatal("mismatched parameter cardinality")
			}
			for i := range b {
				b[i] = b[i][:0]
			}
			add := func(i int, v []float32) {
				for _, x := range v {
					b[i] = binary.LittleEndian.AppendUint32(b[i], math.Float32bits(x))
				}
			}
			identity := func(s string) {
				b[1] = binary.LittleEndian.AppendUint32(b[1], uint32(len(s)))
				b[1] = append(b[1], s...)
			}
			add(0, fd.AggPayloadVec[:])
			add(0, fd.Vec2x[:])
			for i := range params {
				slot := &fd.Params[i]
				identity(string(slot.Location))
				identity(slot.Name)
				identity(slot.Value)
				add(2, slot.Vec[:])
				add(2, slot.Vec2x[:])
				add(3, params[i][:])
			}
			for _, v := range b {
				d := sha256.Sum256(v)
				h.Write(d[:])
			}
			meta := sv.FlowMeta{LatencyMs: 15}
			report := e.AnalyzeHTTPWithParamModel(src, nil, meta, m)
			if len(report.Fields) != len(params) {
				t.Fatal("lost model field")
			}
			for i := range params {
				if report.Fields[i] != m.Predict(&params[i]) {
					t.Fatalf("paired projection mismatch at %d/%d, size %d", i, len(params), len(src))
				}
			}
			if !reflect.DeepEqual(report.Legacy, e.AnalyzeHTTP(src, nil, meta)) {
				t.Fatalf("model changed independent value report, size %d", len(src))
			}
			clear(src)
			sv.DissectHTTPInto(nil, nil, &w)
		}
	}
	if sum := fmt.Sprintf("%x", h.Sum(nil)); sum != "95e0965e69047ea9bff01b8e93dd6a6db7e17cc2b006d3ffdeb6261dba2fdae6" {
		t.Fatal("parameter model digest", sum)
	}
}
