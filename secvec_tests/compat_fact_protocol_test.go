package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"
)

// Computed offline from the frozen projection of the source declarations.
// Do not retain a second parser to recompute the expected values at init.
func TestFactProtocolVectors(t *testing.T) {
	b := fieldplan.ProtocolBook()
	if b.Len() != 57 {
		t.Fatalf("protocol declarations changed: %d", b.Len())
	}
	if _, _, ok := secvec.ProtocolProjection(0); ok {
		t.Fatal("zero represents no match")
	}
	if _, _, ok := secvec.ProtocolProjection(b.Len() + 1); ok {
		t.Fatal("unknown ID admitted")
	}
	h := sha256.New()
	for id := 1; id <= b.Len(); id++ {
		vec, w, ok := secvec.ProtocolProjection(id)
		if !ok {
			t.Fatalf("missing entry %d", id)
		}

		var raw [8]byte
		for _, n := range []uint64{uint64(w.Start), uint64(w.End), uint64(w.Quotes), uint64(w.Brackets), uint64(w.Escapes), uint64(w.Operators), uint64(w.Separators), uint64(w.Spaces), uint64(w.Controls), uint64(w.Punctuation)} {
			binary.LittleEndian.PutUint64(raw[:], n)
			h.Write(raw[:])
		}
		for _, v := range vec {
			binary.LittleEndian.PutUint32(raw[:4], math.Float32bits(v))
			h.Write(raw[:4])
		}
	}
	if got := fmt.Sprintf("%x", h.Sum(nil)); got != "4304ba1ffa9aa53fe8ec29383b723e7170c4dde05903d0a0ec1194d2a55317de" {
		t.Fatalf("protocol syntax windows or vector bits changed: %s", got)
	}
}

func TestFactProtocolBinding(t *testing.T) {
	var session secvec.FieldSession
	var rows []secvec.FieldResult
	emit := func(r secvec.FieldResult) {
		if r.State == secvec.FieldReady || r.State == secvec.FieldConstant || r.State == secvec.FieldPartial {
			rows = append(rows, r)
		}
	}
	msg := []byte("GET / HTTP/1.1\r\nContent-Type: text/plain; charset=utf-8\r\nOther: application/json\r\nAccept: application/json\r\nCookie: n=[]; m={}\r\n\r\n")
	for cut := 1; cut <= len(msg); cut++ {
		rows = rows[:0]
		if err := session.Reset(plans.FlowRequest, 23, emit); err != nil {
			t.Fatal(err)
		}
		for at := 0; at < len(msg); {
			end := min(len(msg), at+cut)
			n, err := session.Feed(msg[at:end], end == len(msg))
			if err != nil || n != end-at {
				t.Fatalf("cut %d: %d %v", cut, n, err)
			}
			at += n
		}
		k := 0
		for _, row := range rows {
			id := row.Identity
			if id.Part != plans.FlowHeaderValue && id.Part != plans.FlowCookieValue {
				continue
			}
			if k >= 4 {
				t.Fatal("undeclared name selected a value")
			}
			name := [...]string{"content-type", "accept", "", ""}[k]
			value := [...]string{"text/plain; charset=utf-8", "application/json", "[]", "{}"}[k]
			want, _, ok := secvec.ProtocolProjection(fieldplan.ProtocolBook().Dictionary(name).Lookup([]byte(value)))
			got, ready := row.Vector()
			if !ok || !ready || got != want || row.View != ragel.RawView || string(msg[row.Facts.RawStart-23:row.Facts.RawEnd-23]) != value {
				t.Fatalf("cut %d: wrong projection or span at position %d", cut, k)
			}
			k++
		}
		if k != 4 {
			t.Fatalf("cut %d: projected %d of 4 literals", cut, k)
		}
	}
	if a := testing.AllocsPerRun(20, func() {
		rows = rows[:0]
		_ = session.Reset(plans.FlowRequest, 23, emit)
		_, _ = session.Feed(msg, true)
	}); a != 0 {
		t.Fatalf("steady-state allocations: %g", a)
	}
}
