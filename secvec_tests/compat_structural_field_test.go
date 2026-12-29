package secvec_tests

import (
	"encoding/base64"
	"math"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/projector"
)

func TestFieldProjection(t *testing.T) {
	names := secvec.FieldFeatureNames()
	seen := make(map[string]bool)
	for _, n := range names {
		if n == "" || seen[n] {
			t.Fatal("duplicate or missing name", n)
		}
		seen[n] = true
	}
	if names[64] != "sequence_token_entropy" || names[68] != "sequence_role_entropy" || names[95] != "role_changes" {
		t.Fatal("schema drift")
	}
	const text = "select Title from books where name = 'A+B'"
	const note = "简体 🐦"
	cases := []struct {
		encoding      ragel.FieldEncoding
		wire, content string
	}{
		{ragel.FieldPercent, url.PathEscape(text), text},
		{ragel.FieldForm, url.QueryEscape(text), text},
		{ragel.FieldJSONString, `\u7b80\u4f53 \ud83d\udc26`, note},
		{ragel.FieldHTMLReferences, `&lt;a title=&quot;Blue&quot;&gt;x&amp;y&lt;/a&gt;`, `<a title="Blue">x&y</a>`},
		{ragel.FieldPercentBase64, url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(text))), text},
		{ragel.FieldDoublePercent, url.PathEscape(url.PathEscape(text)), text},
		{ragel.FieldPercent, "A%25%32%30", "A%20"},
		{ragel.FieldPercent, "x%ff%00Aa", "x\xff\x00Aa"},
		{ragel.FieldPercent, "unchanged", "unchanged"},
	}
	for _, build := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		m, err := build()
		if err != nil {
			t.Fatal(err)
		}
		for _, seq := range []bool{false, true} {
			project := func(b string, enc ragel.FieldEncoding) secvec.FieldVector {
				t.Helper()
				o := ragel.SyntaxOptions{Languages: ragel.SyntaxAll, Field: enc, IncludeBase64: true, Sequence: seq, Footprint: true}
				var old, next secvec.StructureProjection
				a, err := m.DetectPayloadWithStructure([]byte(b), o, func(p secvec.PayloadStructure) { old = p.Structure })
				if err != nil || old.Field != (secvec.FieldVector{}) {
					t.Fatal(err)
				}
				o.FieldProfile = true
				r, err := m.DetectPayloadWithStructure([]byte(b), o, func(p secvec.PayloadStructure) { next = p.Structure })
				if err != nil || !reflect.DeepEqual(a, r) || r.Segments != 1 {
					t.Fatal("changed decision", err)
				}
				got := next.Field
				next.Field = secvec.FieldVector{}
				if old != next || !got.Complete() || got.HasSequence() != seq {
					t.Fatal("missing or changed projection", enc, got[44:48])
				}
				for i, v := range got {
					low := float32(0)
					if i >= 24 && i < 44 {
						low = -1
					}
					if !(low <= v && v <= 1) {
						t.Fatal(i, v)
					}
					if !seq && i >= 48 && i < 80 && v != 0 {
						t.Fatal("unexpected transition")
					}
				}
				return got
			}
			for _, c := range cases {
				a, b := project(c.wire, c.encoding), project(c.content, ragel.FieldIdentity)
				for i, x := range a {
					if x != b[i] {
						t.Fatalf("encoding %d feature %s got %v want %v", c.encoding, names[i], x, b[i])
					}
				}
			}
		}
	}
}

func TestFieldHistogramProjection(t *testing.T) {
	ratio := func(a, b float32) float32 {
		if a <= 0 || b <= 0 {
			return 0
		}
		return min(1, a/b)
	}

	// Check individual bins, empty blocks, mixed binary content and counts
	// on either side of both implementations' logarithm table boundaries.
	check := func(p ragel.FieldProfile) {
		t.Helper()
		projection, ok := secvec.ProjectInterpretation(ragel.FieldView{Summary: &ragel.SyntaxSummary{}, Profile: &p})
		if !ok {
			t.Fatal("profile projection")
		}
		x := projection.Vector[:96]
		var counts [8]int
		var distinct, symbols, vowels, peak int
		for i, c := range p.Frequency {
			if c == 0 {
				continue
			}
			b, n := byte(i), int(c)
			distinct++
			peak = max(peak, n)
			switch {
			case 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z':
				counts[0] += n
				if strings.IndexByte("AEIOUaeiou", b) >= 0 {
					vowels += n
				}
			case '0' <= b && b <= '9':
				counts[1] += n
			case strings.IndexByte(" \t\r\n", b) >= 0:
				counts[2] += n
			case b < 32 || b == 127:
				counts[3] += n
			case b >= 128:
				counts[4] += n
			default:
				counts[5] += n
				symbols++
			}
			switch b {
			case 39, 34, 96:
				counts[6] += n
			case '(', ')', '[', ']', '{', '}', '<', '>':
				counts[7] += n
			}
		}
		n := int(p.Bytes)
		if x[1] != projector.Clamp(p.Entropy()/8) ||
			x[2] != ratio(float32(distinct), float32(n)) ||
			x[3] != ratio(float32(symbols), float32(min(n, 20))) ||
			x[23] != ratio(float32(peak), float32(n)) {
			t.Fatalf("histogram of %d bytes, entropy %g want %g", n, x[1], p.Entropy()/8)
		}
		for j, c := range counts {
			if x[4+j] != ratio(float32(c), float32(n)) {
				t.Fatalf("%d bytes, density %d got %g count %d", n, j, x[4+j], c)
			}
		}
		if n != 0 && x[20] != projector.NaturalTextLike(n, p.ValidUTF8, counts[4], counts[0], vowels, counts[2], counts[5]) {
			t.Fatal("natural text score", n)
		}
	}
	var all ragel.FieldProfile
	check(all)
	for i := range all.Frequency {
		n := [...]uint32{1, 2, 3, 255, 256, 4095, 4096, 4097}[i%8]
		one := ragel.FieldProfile{Bytes: n, ValidUTF8: i < 128}
		one.Frequency[i] = n
		check(one)
		all.Bytes += n
		all.Frequency[i] = n
		check(all)
	}
}

func TestFieldProjectionCoverage(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	var absent *secvec.FieldVector
	if absent.Observed() || absent.Complete() || absent.HasSequence() {
		t.Fatal("nil view")
	}
	observe := func(b string, bytes, tokens int) secvec.StructureProjection {
		o := ragel.SyntaxOptions{Languages: ragel.SyntaxAll, Field: ragel.FieldPercent, Sequence: true, FieldProfile: true, MaxBytes: bytes, MaxTokens: tokens}
		var x secvec.StructureProjection
		if _, err := m.DetectPayloadWithStructure([]byte(b), o, func(p secvec.PayloadStructure) { x = p.Structure }); err != nil {
			t.Fatal(err)
		}
		if !x.Field.Observed() {
			t.Fatal("expected observation")
		}
		return x
	}
	a := observe("A%61aa%2B%00", 0, 0)
	v := a.Field
	if !v.Complete() || !v.HasSequence() || v[19] != 1 || v[4] != 4.0/6 || v[16] != 1.0/3 || v[17] != 2.0/5 || v[15] != 1.0/6 || v[23] != .5 || v[7] != 1.0/6 {
		t.Fatal(v[:24])
	}
	if math.Abs(float64(v[1])-(math.Log2(6)-.5*math.Log2(3))/8) > 1e-6 {
		t.Fatal("entropy", v[1])
	}
	b := observe("x%2", 0, 0)
	if b.FieldErrorAt != 1 || b.Field.Complete() || b.Field[45] != 0 || b.Field[4] != 1 || b.Field[14] != 0 {
		t.Fatal("bad prefix", b.Field)
	}
	c := observe("a%20b", 2, 0)
	if c.Field.Complete() || c.Field[45] != 0 {
		t.Fatal("byte limit")
	}
	d := observe(strings.Repeat("a%20", 50), 0, 1)
	if d.Field.Complete() || d.Field[45] != 1 || d.Field[46] != 0 || d.Field[6] != .5 {
		t.Fatal("unrelated limits", d.Field)
	}
	f := observe("%ff", 0, 0)
	if !f.Field.Complete() || f.Field[19] != 0 || f.Field[8] != 1 {
		t.Fatal("UTF-8 status")
	}
}
