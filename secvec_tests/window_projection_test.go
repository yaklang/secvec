package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

// Generated once by a separate 94ab1ff + 1436989 process. This test never
// calls a second parser in order to manufacture the expected sketch.
func TestFieldWindowHistory(t *testing.T) {
	const want = "d09a7228fb8f2ef977f2c8ab5f0807797cd0230a6ae9083e619f695a2035910d"
	for _, stride := range []int{1, 3, 97, 641, 1 << 20} {
		h := sha256.New()
		var s sv.FieldSession
		var r sv.FieldResult
		sink := func(f sv.FieldResult) { r = f }
		for _, in := range gramCases() {
			r = sv.FieldResult{}
			if err := s.Reset(plans.FlowPayload, 17, sink); err != nil {
				t.Fatal(err)
			}
			for pos := 0; ; {
				end := min(len(in), pos+stride)
				n, err := s.Feed(in[pos:end], end == len(in))
				if n != end-pos || err != nil {
					t.Fatalf("offset=%d width=%d err=%v", pos, n, err)
				}
				clear(in[pos:end])
				pos = end
				if pos == len(in) {
					break
				}
			}
			if err := s.Reset(plans.FlowQuery, 0, sink); err != nil {
				t.Fatal(err)
			}
			a, ok := any(&r).(interface {
				WideSketch() ([64]float32, bool)
				Vector4x() (sv.PVec4x, bool)
			})
			if !ok {
				t.Fatal("missing detached wide result")
			}
			vals, ok := a.WideSketch()
			if !ok {
				t.Fatalf("uncaptured width=%d stride=%d", len(in), stride)
			}
			prefix, ready := r.Vector()
			wide, done := a.Vector4x()
			if done != ready {
				t.Fatalf("inconsistent readiness width=%d", len(in))
			}
			if done {
				var full sv.PVec4x
				copy(full[:], prefix[:])
				copy(full[192:], vals[:])
				if full != wide {
					t.Fatal("wide payload changed its model prefix or populated transport")
				}
			}
			for _, x := range vals {
				var b [4]byte
				binary.LittleEndian.PutUint32(b[:], math.Float32bits(x))
				h.Write(b[:])
			}
		}
		if got := fmt.Sprintf("%x", h.Sum(nil)); got != want {
			t.Errorf("stride %d, wide vector digest %s want %s", stride, got, want)
		}
	}
}
func gramCases() [][]byte {
	data := [][]byte{nil, []byte("9"), []byte("abc"), []byte("TeaPot"), []byte("Te%61+co%46fee"), []byte("7%4X%b"), []byte("x%a%20y"), []byte("1%2520Tea")}
	for _, n := range []int{319, 320, 481, 639, 640, 641, 642, 649, 720, 957, 960, 1279, 1665, 4096, 65537} {
		for _, pattern := range []string{"ABCabc12345", "A%31b+%3a%Z2", "%61%62%63"} {
			b := strings.Repeat(pattern, n/len(pattern)+1)[:n]
			data = append(data, []byte(b))
		}
	}
	return data
}

func TestWindowLimitObservation(t *testing.T) {
	var s sv.FieldSession
	var f sv.FieldResult
	sink := func(x sv.FieldResult) { f = x }
	for _, w := range []int{128 << 10, 128<<10 + 1, 4} {
		if err := s.Reset(plans.FlowPayload, 0, sink); err != nil {
			t.Fatal(err)
		}
		if n, err := s.Feed([]byte(strings.Repeat("7", w)), true); err != nil || n != w {
			t.Fatal(n, err)
		}
		status, subscribed := f.WideStatus()
		_, ok := f.WideSketch()
		if !subscribed || ok != (w <= 128<<10) || ok != (status == 0) {
			t.Fatalf("w=%d active=%v committed=%v status=%v", w, subscribed, ok, status)
		}
		if !ok && s.Coverage().Status == 0 {
			t.Error("undisclosed wide budget exhaustion")
		}
	}
}
