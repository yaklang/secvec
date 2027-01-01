package secvec_tests

import (
	"encoding/binary"

	"math"
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
)

// Reject borrowed storage and completed vectors, even through private members.
// The data-only snapshot is the input; neither the reader nor its result is.
func TestDetachedFactsStorage(t *testing.T) {
	seen := map[reflect.Type]bool{}
	var check func(reflect.Type, string)
	check = func(x reflect.Type, path string) {
		if seen[x] {
			return
		}
		seen[x] = true
		switch x.Kind() {
		case reflect.Struct:
			for i := 0; i < x.NumField(); i++ {
				f := x.Field(i)
				check(f.Type, path+"."+f.Name)
			}
		case reflect.Array:
			if x.Elem().Kind() == reflect.Float32 && (x.Len() == 96 || x.Len() == 40) {
				t.Errorf("%s contains finished coordinate block %v", path, x)
			}
			check(x.Elem(), path+"[]")
		case reflect.Bool, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uint, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Float32, reflect.Float64:
		default:
			t.Errorf("%s retains non-value data %v", path, x)
		}
	}
	check(reflect.TypeOf(sv.ContentObservation{}), "ContentObservation")
	check(reflect.TypeOf(ragel.FieldFacts{}), "FieldFacts")
}

// Header words retain availability, normalization provenance and limits. The
// rest is IEEE-754 little endian. Nothing from the input is used for projection.
func detachedContentWords(o *sv.ContentObservation) (b [568]byte) {
	v := o.Views()
	off := 0
	word := func(x uint32) { binary.LittleEndian.PutUint32(b[off:], x); off += 4 }
	word(uint32(v.Raw.Bytes))
	word(uint32(v.Raw.Mode))
	word(uint32(v.Raw.Shape))
	word(uint32(v.NormalizedBytes))
	word(uint32(v.Layers))
	var flags uint32
	if v.Incomplete {
		flags |= 1
	}
	if v.Raw.Scalar {
		flags |= 2
	}
	if v.Raw.Mixed {
		flags |= 4
	}
	word(flags)
	for _, x := range v.Raw.Vector {
		word(math.Float32bits(x))
	}
	for _, x := range v.Normalized {
		word(math.Float32bits(x))
	}
	return
}
