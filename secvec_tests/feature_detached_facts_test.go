package secvec_tests

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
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

func TestDetachedFactsContentHistory(t *testing.T) {
	inputs := []string{"4", "Hello!", "alpha%20beta", "a+b%2Bc", "abc%2520b", "字段：一二三", "\x00\xff\x80a", "final%", "a\tb\r\n", "[]", "(.75+2)*4", "z%2Bz", "1234567890", "aaaaaaaaaa", "aaAABBCCdd"}
	for _, n := range []int{15, 16, 17, 31, 32, 33, 127, 128, 129, 255, 256, 257, 511, 512, 513, 2047, 2048, 2049, 8191, 8192, 8193, 65535, 65536, 65537} {
		inputs = append(inputs, string(bytes.Repeat([]byte("ab%20Z+"), (n+6)/7)[:n]))
	}
	for _, portable := range []bool{false, true} {
		var o sv.ContentObservation
		snapshots := make([]sv.ContentObservation, len(inputs))
		h := sha256.New()
		for i, s := range inputs {
			raw := []byte(s)
			if err := o.Read(raw, sv.ContentDetailed, portable); err != nil {
				t.Fatal(i, err)
			}
			snapshots[i] = o
			clear(raw)
		}
		if err := o.Read([]byte("independent message"), sv.ContentDetailed, portable); err != nil {
			t.Fatal(err)
		}
		results := make([][568]byte, len(inputs))
		for i := len(inputs) - 1; i >= 0; i-- {
			before := snapshots[i]
			results[i] = detachedContentWords(&snapshots[i])
			if !reflect.DeepEqual(&before, &snapshots[i]) || results[i] != detachedContentWords(&snapshots[i]) {
				t.Fatalf("unstable projection %d", i)
			}
		}
		for i, s := range inputs {
			key := sha256.Sum256([]byte(s))
			h.Write(key[:])
			h.Write(results[i][:])
		}
		// Independent 94ab1ff / 1436989 process, EmbedContentViews.
		if got := fmt.Sprintf("%x", h.Sum(nil)); got != "59920cbd9334eab60fd8782f058c311454028d6f6e3125a9d9168e627972625a" {
			t.Errorf("portable=%t old content digest differs: %s", portable, got)
		}
		var sink [568]byte
		if allocs := testing.AllocsPerRun(100, func() { sink = detachedContentWords(&snapshots[2]) }); allocs != 0 || sink != results[2] {
			t.Fatalf("projection allocs=%v or changed bits", allocs)
		}
	}
}
