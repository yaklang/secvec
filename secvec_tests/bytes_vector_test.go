package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

// Reuse a single session across inputs. A completed transport alone cannot
// establish a complete projection, nor can unknown coordinates stand for zero.
type byteVectorReader struct {
	session sv.FieldSession
	result  sv.FieldResult
	count   int
}

func (r *byteVectorReader) accept(v sv.FieldResult) { r.count++; r.result = v }
func (r *byteVectorReader) read(raw []byte, cut int) bool {
	r.count = 0
	r.result = sv.FieldResult{}
	const start = 17
	if r.session.Reset(plans.FlowPayload, start, r.accept) != nil {
		return false
	}
	if cut > 0 {
		if n, e := r.session.Feed(raw[:cut], false); e != nil || n != cut {
			return false
		}
	}
	n, e := r.session.Feed(raw[cut:], true)
	s := r.session.Coverage()
	v := &r.result
	return e == nil && n == len(raw)-cut && s.Done && s.WireBytes == len(raw) && s.Fields == 1 && r.count == 1 && v.Identity.Input == plans.FlowPayload && v.Identity.Part == ragel.FlowContent && v.Facts.RawStart == start && v.Facts.RawEnd == start+len(raw) && v.Facts.Raw.Bytes == len(raw)
}

// Frozen with SecVec 94ab1ff and Minirehs 1436989, balanced standalone
// output, little-endian float32 bits in decimal case order. No legacy code
// is linked by this test to manufacture an expected result.
func TestBytesVectorDecimalHistory(t *testing.T) {
	var r byteVectorReader
	h := sha256.New()
	for i := 0; i < 4096; i++ {
		raw := []byte(fmt.Sprintf("%0*d", 1+i%16, i))
		if !r.read(raw, i%(len(raw)+1)) || r.result.View != ragel.RawView {
			t.Fatalf("decimal %d: field boundary", i)
		}
		clear(raw)
		v, ok := r.result.Vector()
		if !ok {
			t.Fatalf("decimal %d: missing projection (%d)", i, r.result.State)
		}
		var b [512]byte
		for j, x := range v {
			binary.LittleEndian.PutUint32(b[j*4:], math.Float32bits(x))
		}
		h.Write(b[:])
	}
	if got := fmt.Sprintf("%x", h.Sum(nil)); got != "e02f1875581720082f594b4d77ae1cc384cc412c5b2cc5e58623eaca4f9f9969" {
		t.Fatalf("4096 decimal vectors differ from frozen bytes: %s", got)
	}
}
