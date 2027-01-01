//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"

	"math"
	"reflect"

	"testing"

	"github.com/yaklang/secvec"
)

func businessExample(t testing.TB, raw []byte) secvec.HTTPBusinessObservation {
	t.Helper()
	d, cfg := businessWorker(t)
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	_, x, err := d.DetectBusinessInto(raw, cfg, nil, &w)
	if err != nil || !x.Complete() {
		t.Fatalf("observation: complete=%v err=%v", x.Complete(), err)
	}
	return x
}

func checkBusinessStorage(t *testing.T, m *secvec.HTTPBusinessModel) {
	t.Helper()
	p, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	copyModel, err := secvec.ParseHTTPBusinessModel(p)
	if err != nil || !reflect.DeepEqual(m, copyModel) {
		t.Fatalf("model roundtrip failed %v", err)
	}
	checkStoredCenters(t, p, m, copyModel)
	for _, i := range []int{-1, 0, m.CenterCount() + 1} {
		if c, ok := copyModel.Center(i); ok || c != (secvec.HTTPBusinessCenter{}) {
			t.Fatalf("accepted invalid center %d", i)
		}
	}
	q, err := copyModel.MarshalBinary()
	if err != nil || !bytes.Equal(p, q) {
		t.Fatal("noncanonical", err)
	}
	clear(p)
	if !reflect.DeepEqual(m, copyModel) {
		t.Fatal("retained serialized input")
	}
}

// Freeze the binary contract independently of the implementation's
// constants. Versions 3..8 have seven little-endian words after the magic.
const (
	businessMagic  = "SVBC\x05"
	businessHeader = len(businessMagic) + 7*4
)

func modelJoinMask(t *testing.T, m *secvec.HTTPBusinessModel) uint32 {
	t.Helper()
	p, err := m.MarshalBinary()
	if err != nil || len(p) < businessHeader {
		t.Fatalf("invalid business header: %v", err)
	}
	return binary.LittleEndian.Uint32(p[businessHeader-8:])
}

// Compare the public lookup on the parsed model to the original model's
// serialized metadata. Reading the public lookup on both sides alone
// would allow the same lookup error to pass twice.
func checkStoredCenters(t *testing.T, p []byte, m, copyModel *secvec.HTTPBusinessModel) {
	t.Helper()
	if len(p) < businessHeader+sha256.Size || string(p[:4]) != "SVBC" || p[4] < 3 || p[4] > 8 {
		t.Fatal("unknown center layout")
	}
	dims := int(binary.LittleEndian.Uint32(p[5:]))
	count := int(binary.LittleEndian.Uint32(p[businessHeader-4:]))
	if count != m.CenterCount() || count != copyModel.CenterCount() {
		t.Fatal("center count")
	}
	cursor := businessHeader
	if p[4]%2 == 0 {
		cursor += sha256.Size
	}
	// Three paired-value masks. The content format also stores nine ordered masks.
	tail := 2*3 + 4*dims
	if p[4] >= 7 {
		tail += 2 * 9
	}
	end := len(p) - sha256.Size
	for i := 1; i <= count; i++ {
		if cursor >= end {
			t.Fatalf("missing center %d", i)
		}
		n := int(p[cursor])
		cursor++
		if n == 0 || n+8 > end-cursor {
			t.Fatalf("missing metadata %d", i)
		}
		label := string(p[cursor : cursor+n])
		cursor += n
		want := secvec.HTTPBusinessCenter{
			Label: label, Support: int(binary.LittleEndian.Uint32(p[cursor:])),
			Cohesion: math.Float32frombits(binary.LittleEndian.Uint32(p[cursor+4:])),
		}
		if got, ok := copyModel.Center(i); !ok || got != want {
			t.Fatalf("center %d metadata mismatch", i)
		}
		if got, ok := m.Center(i); !ok || got != want {
			t.Fatalf("original center %d metadata mismatch", i)
		}
		cursor += 8 + tail
	}
	if cursor != end {
		t.Fatal("unaccounted center bytes")
	}
}
