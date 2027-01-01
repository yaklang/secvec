package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"math"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func semanticFixture() (body []byte, columns int) {
	// The v1 fixture has three replicas and 192 selected gram columns.
	const semanticReplicas, semanticSelect = 3, 192
	const semanticWidth = len(secvec.InterpretationVector{})
	const semanticBits = 64 * len(ragel.FieldGrams{})
	le := binary.LittleEndian
	b := le.AppendUint32([]byte("SVSEMR01"), semanticReplicas)
	put := func(x float64) { b = le.AppendUint64(b, math.Float64bits(x)) }
	for _, v := range []float64{-.5, .5, -.5, .5, .25} {
		put(v)
	}
	for range semanticReplicas + 2 {
		put(1)
		put(0)
	}
	add := func(magic string, width, feature uint16) {
		f := viewMember(feature, 0)
		copy(f, magic)
		le.PutUint16(f[8:], width)
		f = rankSeal(f[:len(f)-sha256.Size])
		b = le.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	for range semanticReplicas {
		add("SVSEST01", uint16(semanticWidth), 19)
	}
	for range semanticReplicas {
		add("SVSEXP01", uint16(semanticWidth), 15)
	}
	columns = len(b)
	for j := range semanticSelect {
		b = le.AppendUint16(b, uint16(j+64))
	}
	add("SVSEMIX1", uint16(semanticWidth+semanticSelect), uint16(semanticWidth))
	put(-1)
	for i := range semanticBits {
		if i == 64 || i == 4095 {
			put(2)
		} else {
			put(0)
		}
	}
	return b, columns
}
