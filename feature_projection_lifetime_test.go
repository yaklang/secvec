//go:build minirehs_regions

package secvec

import (
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Sharing outlives the originating delivery, including its lease. A cache
// entry must not keep a lane, a decoded slice, or even a readonly borrower.
func TestSharedValuePrefixOwnsEveryColumn(t *testing.T) {
	var check func(reflect.Type)
	check = func(x reflect.Type) {
		switch x.Kind() {
		case reflect.Array:
			check(x.Elem())
		case reflect.Struct:
			for i := 0; i < x.NumField(); i++ {
				check(x.Field(i).Type)
			}
		case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		default:
			t.Fatalf("shared value retained %v past delivery", x)
		}
	}
	check(reflect.TypeOf(sharedProjection{}))
}

// Keep may replace a candidate before Finish. The second delivery has
// already reduced its sketch, so the first set of bins must be forgotten.
func TestProjectionReplacementSkipsPreviousBins(t *testing.T) {
	var w HTTPRegionWorkspace
	defer w.Close()
	var st ragel.StreamStats
	var v PVec2x
	recv := ragel.NewSketchBuffer12(32)
	keys := recv.DeferRegionRawSketch12(6)
	copy(keys, []uint32{0x616263, 0x61626364, 0x62636465, 0x63646566})
	p := pendingSpectrum{n: 6, deferred: recv.View()}
	if !w.saveSpectrum(0, &v, &st, &p) {
		t.Fatal("initial retention failed")
	}
	old := w.late[0]
	if w.saveSpectrum(0, &v, &st, &pendingSpectrum{n: 505}) || old != w.late[0] {
		t.Fatal("oversized transfer destroyed the previous candidate")
	}
	st.RawSketch12[1] = 1
	if !w.saveSpectrum(0, &v, &st, &pendingSpectrum{n: 6}) {
		t.Fatal("replacement failed")
	}
	var dst [88]float32
	copy(dst[:], v[:])
	w.late[0].finish(&dst)
	if w.late[0] != (retainedSpectrum{}) {
		t.Fatal("invalid lifetime")
	}
	for i, want := range st.RawSketch12 {
		if dst[SketchDimStart+i] != want {
			t.Fatalf("old reduction changed bin %d", i)
		}
	}
}
