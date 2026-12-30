//go:build minirehs_regions && secvec_vector_expanded && secvec_facts_contract

package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
)

// The independent 94ab1ff / 1436989 run used DissectHTTPParamsInto
// and InspectValuesInto with the default screen model on the same raw
// request, nil response and zero FlowMeta. Every float32 is serialized
// little-endian, with lengths before all variable-width strings. Only
// one ordered checksum per panel belongs in the repository.
type httpColumnBytes []byte

func (w *httpColumnBytes) u(x int)      { *w = binary.LittleEndian.AppendUint32(*w, uint32(x)) }
func (w *httpColumnBytes) str(x string) { w.u(len(x)); *w = append(*w, x...) }
func (w *httpColumnBytes) fl(x float32) { w.u(int(math.Float32bits(x))) }
func (w *httpColumnBytes) floats(x []float32) {
	for _, f := range x {
		w.fl(f)
	}
}

type httpColumnsCheck struct {
	slots                    []sv.PVec2x
	fw                       sv.FlowWorkspace
	rw                       sv.HTTPRegionWorkspace
	cfg                      sv.HTTPMultiConfig
	mdl                      *sv.HTTPMultiModel
	fields                   [9]httpColumnBytes
	params, selected, values int
}

func (b *httpColumnsCheck) readParams(t *testing.T, row int, raw, ref []byte) {
	t.Helper()
	d, p, src := sv.DissectHTTPModelWithFacts(raw, nil, &b.fw)
	if len(p) != len(d.Params) || src.FieldCount() != len(p) {
		t.Fatalf("row %d wrong parameter count", row)
	}
	b.params = len(p)
	if cap(b.slots) < len(p) {
		b.slots = make([]sv.PVec2x, len(p))
	} else {
		b.slots = b.slots[:len(p)]
	}
	if dim := expandedDiff(d.Vec2x[:], ref); dim >= 0 {
		t.Fatalf("row %d HTTP128 D%d differs from frozen vector", row, dim)
	}
	var whole sv.PVec2x
	if !src.ProjectAllInto(&whole, b.slots) {
		t.Fatalf("row %d transaction facts incomplete", row)
	}
	for i, x := range whole {
		if math.Float32bits(x) != math.Float32bits(d.Vec2x[i]) || i < 64 && math.Float32bits(x) != math.Float32bits(d.AggPayloadVec[i]) {
			t.Fatalf("row %d transaction projection changed", row)
		}
	}
	b.fields[0].floats(whole[:64])
	b.fields[0].floats(whole[:])
	for i := range p {
		f := &d.Params[i]
		b.fields[1].str(string(f.Location))
		b.fields[1].str(f.Name)
		b.fields[1].str(f.Value)
		for j, x := range b.slots[i] {
			if math.Float32bits(x) != math.Float32bits(f.Vec2x[j]) || j < 64 && math.Float32bits(x) != math.Float32bits(f.Vec[j]) {
				t.Fatalf("row %d contextual slot projection changed", row)
			}
		}
		b.fields[2].floats(b.slots[i][:64])
		b.fields[2].floats(b.slots[i][:])
		var dst sv.HTTPParamVector
		field, found := src.Parameter(i)
		j, ok := field.Index()
		if !found || !ok || j != i || !field.ProjectInto(&dst) {
			t.Fatalf("row %d missing parameter fact", row)
		}
		for k, x := range dst {
			if math.Float32bits(x) != math.Float32bits(p[i][k]) {
				t.Fatalf("row %d parameter projection changed", row)
			}
		}
		b.fields[3].floats(dst[:])
	}
}

func (b *httpColumnsCheck) readMulti(t *testing.T, row int, raw []byte) {
	t.Helper()
	r, snap, e := b.mdl.InspectFactsInto(raw, b.cfg, nil, &b.rw)
	if e != nil {
		t.Fatalf("row %d multi inspection failed", row)
	}
	b.selected = len(r.Regions.Fields)
	b.values = len(r.Values)
	var g sv.HTTPGlobalVector
	var v sv.HTTPMultiVector
	if snap.FieldCount() != len(r.Regions.Fields) || !snap.Global.ProjectInto(&g) || !snap.ProjectInto(&v) {
		t.Fatalf("row %d global or pooled facts incomplete", row)
	}
	for k, x := range v {
		if math.Float32bits(x) != math.Float32bits(r.Vector[k]) || k < len(g) && math.Float32bits(x) != math.Float32bits(g[k]) {
			t.Fatalf("row %d global or pooled projection changed", row)
		}
	}
	b.fields[4].floats(g[:])
	b.fields[5].floats(v[128:])
	for i := range r.Regions.Fields {
		f := &r.Regions.Fields[i]
		b.fields[6].u(f.Index)
		b.fields[6].str(string(f.Location))
		b.fields[6].str(f.Name)
		flag := 0
		if f.Identifier {
			flag = 1
		}
		b.fields[6].u(flag)
		b.fields[6].fl(f.Rank)
		var p sv.HTTPParamVector
		fact, found := snap.Parameter(i)
		j, ok := fact.Index()
		score, win, ident, known := snap.Selection(i)
		if !found || !ok || j != f.Index || !known || math.Float32bits(score) != math.Float32bits(f.Rank) || ident != f.Identifier || win != f.Window || !fact.ProjectInto(&p) {
			t.Fatalf("row %d selection evidence changed", row)
		}
		for k, x := range p {
			if math.Float32bits(x) != math.Float32bits(f.Vector[k]) {
				t.Fatalf("row %d ranked parameter projection changed", row)
			}
		}
		b.fields[7].floats(p[:])
	}
	if len(r.Values) != snap.ValueCount() {
		t.Fatalf("row %d wrong value count", row)
	}
	var dst sv.HTTPValueVector
	for i := range r.Values {
		fact, found := snap.Value(i)
		j, ok := fact.Index()
		if !found || !ok || j != r.Regions.Fields[i].Index || !fact.ProjectInto(&dst) {
			t.Fatalf("row %d missing value fact", row)
		}
		for d, x := range dst {
			if math.Float32bits(x) != math.Float32bits(r.Values[i][d]) {
				t.Fatalf("row %d value projection changed", row)
			}
		}
		b.fields[8].floats(dst[:])
	}
}

// Each row binds request identity, five status/count words and the nine
// independent blocks in the reference. The two reserved status words
// are zero because the reference had no errors. Failure to deliver any
// subscribed fact above is a hard error, even for an empty field list.
func (b *httpColumnsCheck) row(key [32]byte) [340]byte {
	var r [340]byte
	copy(r[:32], key[:])
	binary.LittleEndian.PutUint32(r[36:], uint32(b.params))
	binary.LittleEndian.PutUint32(r[44:], uint32(b.selected))
	binary.LittleEndian.PutUint32(r[48:], uint32(b.values))
	for i, x := range b.fields {
		d := sha256.Sum256(x)
		copy(r[52+32*i:], d[:])
		b.fields[i] = x[:0]
	}
	return r
}

func TestExpandedHTTPModelFacts(t *testing.T) {
	root := os.Getenv("SECVEC_CORPUS")
	panels := expandedManifest(t, root, "http-all.jsonl", "569c41b48496f4e5bb3d0ecbb2581c04322507087f810a7226f19b74c961249f")
	index, err := os.ReadFile("testdata/http_model_v1.sha256")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(index)) != "bc99f4afe29fd0bbaced2cfd2ab84f0ec1e34c475770f417df8d29d3b688c786" {
		t.Fatal("wrong HTTP projection reference")
	}
	refs := strings.Fields(string(index))
	if len(refs) != len(panels) {
		t.Fatal("wrong HTTP panel count")
	}
	b := new(httpColumnsCheck)
	b.mdl, err = sv.DefaultHTTPMultiModel()
	if err != nil {
		t.Fatal(err)
	}
	b.cfg, err = sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var total, params, selected, values int
	for j, p := range panels {
		t.Run(p.Name, func(t *testing.T) {
			if p.Kind != "http" {
				t.Fatal("unexpected input kind")
			}
			h := sha256.New()
			expandedRows(t, root, p, func(i int, key [32]byte, raw, ref []byte) {
				if len(raw) == 0 || len(ref) != 128*4 {
					t.Fatal("incomplete input", i)
				}
				b.readParams(t, i, raw, ref)
				b.readMulti(t, i, raw)
				r := b.row(key)
				h.Write(r[:])
				total++
				params += b.params
				selected += b.selected
				values += b.values
			})
			if fmt.Sprintf("%x", h.Sum(nil)) != refs[j] {
				t.Errorf("panel %d model inputs or field order changed", j)
			}
		})
	}
	t.Logf("requests=%d params=%d selected=%d values=%d", total, params, selected, values)
	if total != 2601347 || params != 33859631 || selected != 4983655 || values != 4983655 {
		t.Fatal("incomplete or changed HTTP projection matrix")
	}
}
