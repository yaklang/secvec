//go:build minirehs_regions && secvec_vector_expanded && secvec_facts_contract

package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
)

// Each panel hash is over frozen 94ab1ff / 1436989 row identities,
// five little-endian counts and ordered SHA-256 digests of the model
// inputs. Inactive columns have an empty digest. We never persist traffic.
type httpFactColumns struct {
	fields [9]httpColumnBytes
	counts [5]int
}

func replayHTTPColumns(t *testing.T, name, digest string, width int, totals [5]int, collect func(*testing.T, int, []byte, *httpFactColumns)) {
	root := os.Getenv("SECVEC_CORPUS")
	panels := expandedManifest(t, root, "http-all.jsonl", "569c41b48496f4e5bb3d0ecbb2581c04322507087f810a7226f19b74c961249f")
	index, err := os.ReadFile("testdata/http_" + name + "_v1.sha256")
	if err != nil {
		t.Fatal(err)
	}
	refs := strings.Fields(string(index))
	if len(refs) != len(panels) || fmt.Sprintf("%x", sha256.Sum256(index)) != digest {
		t.Fatal("wrong HTTP column reference")
	}
	var n int
	var b httpFactColumns
	var sum [5]int
	for j, p := range panels {
		t.Run(p.Name, func(t *testing.T) {
			if p.Kind != "http" {
				t.Fatal("unexpected record kind")
			}
			h := sha256.New()
			expandedRows(t, root, p, func(i int, key [32]byte, raw, ref []byte) {
				b.counts = [5]int{}
				for k := range b.fields {
					b.fields[k] = b.fields[k][:0]
				}
				collect(t, i, raw, &b)
				var row [52 + 32*9]byte
				copy(row[:], key[:])
				for k, x := range b.counts {
					sum[k] += x
					binary.LittleEndian.PutUint32(row[32+k*4:], uint32(x))
				}
				for k, v := range b.fields[:width] {
					digest := sha256.Sum256(v)
					copy(row[52+k*32:], digest[:])
				}
				h.Write(row[:52+width*32])
				n++
			})
			if fmt.Sprintf("%x", h.Sum(nil)) != refs[j] {
				t.Errorf("panel %d %s inputs, presence or metadata changed", j, name)
			}
		})
	}
	t.Logf("requests=%d %s counts=%v", n, name, sum)
	if n != 2601347 || sum != totals {
		t.Errorf("incomplete %s replay", name)
	}
}

// Raw, relation, legacy document and document content in version order.
func TestExpandedHTTPBusinessFacts(t *testing.T) {
	mdl, err := sv.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	w := new(sv.HTTPRegionWorkspace)
	defer w.Close()
	replayHTTPColumns(t, "business", "181fc17672b8a4ae37c7bf9730be2ba0f3610f075d2a7b6c103fe3a29e009eda", 4,
		[5]int{50092947, 7699544413, 627780, 5120526, 36358789},
		func(t *testing.T, row int, raw []byte, b *httpFactColumns) {

			_, v, err := mdl.DetectBusinessInto(raw, cfg, nil, w)
			if err != nil {
				t.Fatalf("row %d business error", row)
			}
			clear(raw)
			b.counts[0] = v.Fields()
			b.counts[1] = int(v.Signals())
			b.counts[2] = int(v.Gaps())
			if v.Conflict() {
				b.counts[3] |= 1
			}
			if v.Complete() {
				b.counts[3] |= 2
			}
			for i := 0; i < 4; i++ {
				x, ok := v.Projection(sv.HTTPBusinessView(i))
				if !ok {
					continue
				}
				b.counts[4] |= 1 << i
				b.fields[i].floats(x[:])
			}
		})
}

// JointRankStructure selects the frozen channels. Include both the
// original transport and selected representation of every retained slot.
func TestExpandedHTTPRankFacts(t *testing.T) {
	mdl, err := sv.DefaultHTTPMultiModel()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	w := new(sv.HTTPRegionWorkspace)
	defer w.Close()
	if err := w.SetStructureOptions(sv.JointRankStructure()); err != nil {
		t.Fatal(err)
	}
	replayHTTPColumns(t, "rank", "5625212dfc9621b2cdf314d8511d56e98375729fa8a22c525ebb9a39b7bf84b7", 9,
		[5]int{4983655, 23913568, 4181395, 4181395, 0},
		func(t *testing.T, row int, raw []byte, b *httpFactColumns) {

			r, data, e := mdl.InspectFactsInto(raw, cfg, nil, w)
			clear(raw)
			if e != nil {
				t.Fatalf("row %d inspection error", row)
			}
			b.counts[0] = len(r.Regions.Fields)
			summary, stat := w.StructureSummary()
			inner, _ := w.InnerSummary()
			b.counts[1] = stat.Observed
			b.counts[2] = stat.Retained
			b.fields[0].floats(summary[:])
			b.fields[0].floats(inner[:])
			for _, word := range [...]int{stat.Admitted, stat.Scalar, stat.Deferred, stat.BudgetSkipped, stat.Limited, stat.FieldErrors, stat.MapLimits, stat.SharedFields} {
				b.fields[0].u(word)
			}
			for i := range r.Regions.Fields {
				f := &r.Regions.Fields[i]
				b.fields[1].u(f.Index)
				b.fields[1].str(string(f.Location))
				b.fields[1].fl(f.Rank)
				observed, ok := data.Structure(i)
				live, present := w.RegionStructure(i)
				if present != ok {
					t.Fatalf("row %d presence", row)
				}
				var p sv.StructureProjection
				if ok && (!observed.ProjectInto(&p) || live.Vector != p.Vector || live.Field != p.Field || live.Sequence != p.Sequence || live.SQLRoles != p.SQLRoles || live.Markup != p.Markup || live.Inner.Vector != p.Inner.Vector) {
					t.Fatalf("row %d columns", row)
				}
				if !ok {
					b.fields[1].u(0)
					continue
				}
				b.fields[1].u(1)
				b.fields[1].u(int(p.FieldEncoding))
				b.fields[1].u(p.FieldErrorAt)
				b.fields[1].u(int(p.Primary))
				b.fields[1].u(int(p.FieldChanges))
				b.fields[1].u(int(p.Mapped))
				for _, flag := range []bool{f.Identifier, p.Limited(), p.MapLimited, p.FieldIsHypothesis(), p.Field.Complete()} {
					if flag {
						b.fields[1].u(1)
					} else {
						b.fields[1].u(0)
					}
				}
				b.fields[2].floats(p.Vector[:])
				b.fields[2].floats(p.Inner.Vector[:])
				b.fields[3].floats(p.Sequence[:])
				b.fields[3].floats(p.Field[:])
				b.fields[4].floats(p.Markup[:])
				b.fields[4].floats(p.SQLRoles[:])
				var x sv.HTTPRankProjection
				if !data.ProjectRankInto(i, &x) || x.Index != f.Index || x.Rank != i+1 || x.Identifier != f.Identifier || x.Hypothesis != p.FieldIsHypothesis() || x.Limited != p.Limited() {
					t.Fatalf("row %d joint", row)
				}
				b.fields[5].floats(x.Wire[:])
				b.fields[6].floats(x.Profile[:])
				b.fields[7].floats(x.Joint[:])
				b.fields[8].floats(x.Original[:])
				b.counts[3]++
				if p.FieldIsHypothesis() {
					b.counts[4]++
				}
			}
		})
}
