package secvec_tests

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func rankSeal(b []byte) []byte {
	sum := sha256.Sum256(b)
	return append(b, sum[:]...)
}

func roleMember(feature byte, width uint16, bias float64) []byte {
	b := rankFixture(feature)
	b = b[:len(b)-sha256.Size]
	copy(b, "SVPROL01")
	binary.LittleEndian.PutUint16(b[8:], width)
	binary.LittleEndian.PutUint64(b[12:], math.Float64bits(bias))
	return rankSeal(b)
}

func roleSet(members ...[]byte) []byte {
	b := binary.LittleEndian.AppendUint32([]byte("SVPRNK02"), uint32(len(members)))
	for _, f := range members {
		b = binary.LittleEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return rankSeal(b)
}

func TestPayloadRankRoleSchema(t *testing.T) {
	member := roleMember(247, 248, .25)
	b := roleSet(member)
	m, err := secvec.DecodePayloadRankModel(b)
	if err != nil {
		t.Fatal(err)
	}
	if m.SyntaxOptions() != (ragel.SyntaxOptions{Languages: ragel.SyntaxAll, InnerLanguages: ragel.SyntaxAll, Sequence: true, IncludeBase64: true, MarkupRelations: true, SQLRelations: true}) {
		t.Fatal("unexpected training profile")
	}
	old, err := secvec.DecodePayloadRankModel(rankFixture(0))
	if err != nil || old.SyntaxOptions() != (ragel.SyntaxOptions{Languages: ragel.SyntaxAll, IncludeBase64: true, Sequence: true}) {
		t.Fatal("legacy profile changed")
	}
	if _, err := secvec.DecodeHTTPParamModel(b); err == nil {
		t.Fatal("accepted ensemble as HTTP model")
	}
	ext := rankSeal(append(bytes.Clone(b[:len(b)-sha256.Size]), 0))
	badLength := bytes.Clone(b)
	binary.LittleEndian.PutUint32(badLength[12:], math.MaxUint32)
	badLength = rankSeal(badLength[:len(badLength)-sha256.Size])
	b[9] ^= 1
	bad := roleMember(0, 248, .25)
	bad[24] ^= 1
	for i, data := range [][]byte{
		roleSet(), roleSet(member, member), roleSet(member, member, member, member, member, member, member),
		b, ext, badLength, member, roleSet(bad), roleSet(nil), roleSet(b), roleSet(rankFixture(0)),
		roleSet(roleMember(248, 248, 0)), roleSet(roleMember(0, 184, 0)), roleSet(roleMember(0, 240, 0)),
	} {
		if r, e := secvec.DecodePayloadRankModel(data); e == nil || r != nil {
			t.Fatalf("accepted invalid ensemble %d", i)
		}
	}
	// The raw block is distinct from decoded alternatives and from the
	// next segment. Neither missing observer may silently supply zeros.
	var p secvec.PayloadRankSelection
	a := secvec.PayloadStructure{Length: 4}
	a.Structure.Sequence[92] = 1
	a.Structure.SQLRoles[31] = 1
	for _, mask := range []int{3, 1, 2, 0} {
		a.Structure.Markup[0] = float32(mask & 1)
		a.Structure.SQLRoles[32] = float32(mask >> 1)
		p.Observe(0, &a)
		r, e := p.Score(0, m)
		if mask == 3 {
			if e != nil || r.Margin != 1.25 || r.Band != 3 {
				t.Fatalf("last coordinate: %+v %v", r, e)
			}
		} else if e == nil || r.Available {
			t.Fatal("scored a missing observer")
		}
	}
}

func TestPayloadRankReplicaVotes(t *testing.T) {
	// Independently shifted cut points. The median margin belongs to the
	// sole voter in band 3. Median band must still be 1.
	var members [][]byte
	for _, bias := range []float64{1, 3, 5} {
		a := roleMember(184, 248, bias)
		if bias == 5 {
			for j, v := range []float64{3, 5, 6} {
				binary.LittleEndian.PutUint64(a[20+j*8:], math.Float64bits(v))
			}
			a = rankSeal(a[:len(a)-sha256.Size])
		}
		members = append(members, a)
	}
	// First margin is 0, equal to its decision cut. Move that cut to 1.
	binary.LittleEndian.PutUint64(members[0][28:], math.Float64bits(1))
	members[0] = rankSeal(members[0][:len(members[0])-sha256.Size])
	for _, order := range [][]int{{0, 1, 2}, {1, 2, 0}, {1, 2, 0, 2, 0}} {
		var f [][]byte
		for _, i := range order {
			f = append(f, members[i])
		}
		buf := roleSet(f...)
		ranker, err := secvec.DecodePayloadRankModel(buf)
		if err != nil {
			t.Fatal(err)
		}
		clear(buf)
		var p secvec.PayloadRankSelection
		a := secvec.PayloadStructure{Length: 1}
		a.Structure.Markup[0], a.Structure.Sequence[92], a.Structure.SQLRoles[32] = 1, 1, 1
		a.Structure.Markup[secvec.MarkupWidth+4] = 1
		a.Structure.SQLRoles[33] = 1
		p.Observe(0, &a)
		r, e := p.Score(0, ranker)
		if e != nil || !r.Available || r.Margin != 2 || r.Score != 1/(1+math.Exp(-2)) || r.Band != 1 || !r.WinnerLimited || r.Limited != 1 {
			t.Fatalf("independent votes: %+v %v", r, e)
		}
	}
}

func TestPayloadRankRolesSinglePass(t *testing.T) {
	for _, get := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		m, err := get()
		if err != nil {
			t.Fatal(err)
		}
		for _, feature := range []byte{185, 216, 232, 247} {
			f := roleMember(feature, 248, .25)
			a, err := secvec.DecodePayloadRankModel(roleSet(f, f, f))
			if err != nil {
				t.Fatal(err)
			}
			var yes, no bool
			for _, text := range []string{"plain words", "<aside>text</aside>", "select a from table1 where a = 4", "<a>select %20 name</a>", strings.Repeat("外部内容\n\n", 1900) + "\n\nselect a from b"} {
				b := []byte(text)
				original := bytes.Clone(b)
				var seen []float32
				want, e := m.DetectPayloadWithStructure(b, a.SyntaxOptions(), func(s secvec.PayloadStructure) {
					var x [64]float32
					copy(x[:32], s.Structure.Markup[4:36])
					copy(x[32:], s.Structure.SQLRoles[:32])
					seen = append(seen, x[feature-184])
				})
				if e != nil || want.Segments != len(seen) {
					t.Fatalf("observation %v", e)
				}
				got, r, e := m.DetectPayloadWithRank(b, a)
				if e != nil || !reflect.DeepEqual(got, want) || !r.Available || r.Index != want.Evidence.Index || !bytes.Equal(b, original) {
					t.Fatalf("changed detection %v", e)
				}
				high := seen[r.Index] > .5
				yes, no = yes || high, no || !high
				if (r.Margin > 0) != high {
					t.Fatalf("coordinate %d disagrees", feature)
				}
				result, e := m.DetectPayloadResult(b, secvec.PayloadResultOptions{Ranker: a})
				if e != nil || result.RiskSource != secvec.PayloadRankingRisk || result.RiskScore != r.Score || result.AttackProbability != nil || result.Alert != got.Alert || result.Review != got.Review {
					t.Fatalf("result mismatch %+v %v", result, e)
				}
			}
			if !yes || !no {
				t.Fatalf("coordinate %d lacks contrast", feature)
			}
		}
	}
}
