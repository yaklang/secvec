//go:build minirehs_regions

package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"sort"
	"testing"

	"github.com/yaklang/secvec"
)

// SVBC offsets are part of the stored format. Derive no expected value
// from the model decoder or its serialization implementation.
const (
	legacyBusinessMagic = "SVBC\x03"
	legacyBoundMagic    = "SVBC\x04"
	contentMagic        = "SVBC\x07"
	boundContentMagic   = "SVBC\x08"
	bizRelation         = 40
	bizDocument         = bizRelation + 15
	speakerPair         = 8
	bizSize             = len(secvec.HTTPBusinessVector{})
)

type businessValues [3]uint16
type businessCenterFixture struct {
	label    string
	groups   int
	cohesion float32
	vector   secvec.HTTPBusinessVector
	values   businessValues
}

func businessProjection(t testing.TB, o *secvec.HTTPBusinessObservation, v secvec.HTTPBusinessView) secvec.HTTPBusinessVector {
	t.Helper()
	x, ok := o.Projection(v)
	if !ok {
		t.Fatal("missing business projection", v)
	}
	return x
}

func businessDimensions(o *secvec.HTTPBusinessObservation) businessValues {
	d := o.PairedDomains()
	return businessValues{d.Scalar, d.Quantity, d.Boolean}
}

func unitBusinessFixture(v *secvec.HTTPBusinessVector) {
	var s float64
	for _, x := range v {
		s += float64(x) * float64(x)
	}
	if s == 0 {
		return
	}
	scale := float32(1 / math.Sqrt(s))
	for i := range v {
		v[i] *= scale
	}
}

func clampedBusinessDot(v float32) float32 {
	if v >= 1-1e-6 {
		return 1
	}
	return v
}

// Build an independently encoded, strictly sorted mode table. Preserve the
// order within a label so a tie is resolved by the original mode index.
func businessFixture(t testing.TB, magic string, cfg secvec.HTTPBusinessOptions, centers []businessCenterFixture) *secvec.HTTPBusinessModel {
	t.Helper()
	entries := append([]businessCenterFixture(nil), centers...)
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].label < entries[j].label })
	data := []byte(magic)
	u32 := func(v uint32) { data = binary.LittleEndian.AppendUint32(data, v) }
	number := func(x float32) { u32(math.Float32bits(x)) }
	u32(uint32(bizSize))
	u32(uint32(cfg.MaxCenters))
	u32(uint32(cfg.MinGroups))
	number(cfg.MinSimilarity)
	number(cfg.MinMargin)
	u32(0)
	u32(uint32(len(entries)))
	for _, c := range entries {
		data = append(data, byte(len(c.label)))
		data = append(data, c.label...)
		u32(uint32(c.groups))
		number(c.cohesion)
		for _, mask := range c.values {
			data = binary.LittleEndian.AppendUint16(data, mask)
		}
		for _, v := range c.vector {
			number(v)
		}
	}
	digest := sha256.Sum256(data)
	m, err := secvec.ParseHTTPBusinessModel(append(data, digest[:]...))
	if err != nil {
		t.Fatal("independent business projection", err)
	}
	return m
}

func TestBusinessViewIsolation(t *testing.T) {
	x := businessExample(t, businessQuery("sku=book&quantity=2"))
	a := businessProjection(t, &x, secvec.BusinessFieldView)
	b := a
	b[0] += 1
	if got := businessProjection(t, &x, secvec.BusinessFieldView); got != a || got == b {
		t.Fatal("vector escaped observation")
	}
	if _, ok := x.Projection(255); ok {
		t.Fatal("invalid view accepted")
	}
	c := businessCenterFixture{label: "orders", groups: 3, cohesion: 1, vector: a}
	m := businessFixture(t, businessMagic, secvec.HTTPBusinessOptions{MaxCenters: 1, MinGroups: 2, MinSimilarity: .5, MinMargin: .1}, []businessCenterFixture{c})
	if _, ok := m.Distance(&b); ok {
		t.Fatal("non-normalized vector accepted")
	}
	bound, err := m.BindVocabulary(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := bound.Distance(&a); ok {
		t.Fatal("bound classifier accepted detached vector")
	}
}
