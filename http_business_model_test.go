//go:build minirehs_regions

package secvec

import (
	"bytes"
	"fmt"
	"testing"
)

func businessExample(t testing.TB, raw []byte) HTTPBusinessObservation {
	t.Helper()
	d, cfg := businessWorker(t)
	var w HTTPRegionWorkspace
	defer w.Close()
	_, x, err := d.DetectBusinessInto(raw, cfg, nil, &w)
	if err != nil || !x.Complete() {
		t.Fatalf("observation: complete=%v err=%v", x.Complete(), err)
	}
	return x
}

func TestBusinessLegacyProjection(t *testing.T) {
	o := businessExample(t, businessRequest(`{"sku":"item","qty":2,"document":"{\"lang\":\"es\",\"theme\":1}"}`))
	if o.Signals() != HTTPBusinessOrder|HTTPBusinessDocument || 1<<(bizDocument-bizRelation) != HTTPBusinessDocument {
		t.Fatalf("unexpected document roles %#x", o.Signals())
	}
	var old, current businessVector
	o.project(&old, true)
	o.project(&current, false)
	const order = bizRelation + 6
	if old[order] != old[bizDocument] || old[order] == 0 || current[order] != 4*current[bizDocument] {
		t.Fatal("role and document weights")
	}
	legacy := &HTTPBusinessModel{
		legacy: true, options: HTTPBusinessOptions{MaxCenters: 1, MinGroups: 3, MinSimilarity: 1, MinMargin: .1},
		centers: []businessCenter{{label: "orders", groups: 3, cohesion: 1, vector: old, values: o.values}},
	}
	for _, magic := range []string{legacyBusinessMagic, legacyBoundMagic} {
		if magic == legacyBoundMagic {
			var err error
			legacy, err = legacy.BindVocabulary(nil)
			if err != nil {
				t.Fatal(err)
			}
		}
		data, err := legacy.MarshalBinary()
		if err != nil || !bytes.HasPrefix(data, []byte(magic)) {
			t.Fatal("legacy model format", err)
		}
		m, err := ParseHTTPBusinessModel(data)
		if err != nil || m.Classify(&o).Label != "orders" {
			t.Fatal("legacy document weighting lost", err)
		}
		again, err := m.MarshalBinary()
		if err != nil || !bytes.Equal(again, data) {
			t.Fatal("legacy model rewritten", err)
		}
	}
}

// Independently find the winner and its strongest different-label
// competitor using dense products. Include the sparse/dense crossover,
// same-label ties, exact ties across labels and the last coordinate.
func TestBusinessProduct(t *testing.T) {
	var o HTTPBusinessObservation
	o.complete, o.hasData = true, true
	m := &HTTPBusinessModel{options: HTTPBusinessOptions{MinSimilarity: .1, MinGroups: 2, MinMargin: .02}}
	for i := 0; i < 16; i++ {
		c := businessCenter{label: fmt.Sprint(i / 2), groups: i + 2, cohesion: 1}
		for j := range c.vector {
			c.vector[j] = float32((j*(i+7) + i) % 17)
		}
		scaleBusiness(c.vector[:], 1)
		m.centers = append(m.centers, c)
	}
	// Check all remainders, including a winning center at the tail.
	centers := m.centers
	for count := 1; count <= len(centers); count++ {
		m.centers = centers[:count]
		for _, n := range []int{1, 9, bizSize / 2, bizSize/2 + 1, bizSize} {
			clear(o.vector[:])
			for i := 0; i < n; i++ {
				o.vector[bizSize-1-i] = float32(i%7 + 1)
			}
			scaleBusiness(o.vector[:], 1)
			best, second, at := float32(-1), float32(0), 0
			for i := range m.centers {
				if s := businessCosine(DotSlice(o.vector[:], m.centers[i].vector[:])); s > best {
					best, at = s, i
				}
			}
			for i := range m.centers {
				if m.centers[i].label != m.centers[at].label {
					second = max(second, businessCosine(DotSlice(o.vector[:], m.centers[i].vector[:])))
				}
			}
			got := m.Classify(&o)
			if got.Similarity != best || got.Margin != best-second || got.Support != at+2 {
				t.Fatalf("centers=%d n=%d got %+v want similarity=%g margin=%g index=%d", count, n, got, best, best-second, at)
			}
		}
	}
	o = businessExample(t, businessQuery("q=tea&offset=7"))
	m.centers[0].vector, m.centers[1].vector = o.vector, o.vector
	m.centers[0].values, m.centers[1].values = o.values, o.values
	if r := m.Classify(&o); r.Status != HTTPBusinessMatched || r.Center != 1 {
		t.Fatal(r)
	}
	m.centers[4].vector = o.vector
	m.centers[4].values = o.values
	if r := m.Classify(&o); r.Status != HTTPBusinessAmbiguous || r.Margin != 0 || r.Label != "" || r.Center != 0 {
		t.Fatal(r)
	}
	if a := testing.AllocsPerRun(100, func() { m.Classify(&o) }); a != 0 {
		t.Fatalf("sparse allocs=%g", a)
	}
}
