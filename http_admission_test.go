//go:build minirehs_regions

package secvec

import (
	"bytes"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestAdmissionLayerOwnershipAndSpelling(t *testing.T) {
	w := new(HTTPRegionWorkspace)
	var fields [2 * httpScanLanes]httpFieldMeta
	values := [...]string{"aa%2Bbb+c", "xy%20z", "%00", "%zz", "%2", "ABC%41", "%25", "%ff"}
	for round := 0; round < 2; round++ {
		// A skipped value takes no logical lane away from the next field.
		var skipped httpFieldMeta
		w.admitLayer(&skipped, 0, bytes.Repeat([]byte{'s'}, 4096))
		for i, raw := range values {
			w.admitLayer(&fields[round*httpScanLanes+i], i, []byte(raw))
		}
		if _, _, _, known := w.fieldViews(&skipped).lane[0].Read(containerPlan); known {
			t.Fatal("displaced field borrowed another lane's spelling")
		}
		for i, raw := range values {
			if round > 0 {
				if _, _, _, ok := w.fieldViews(&fields[i]).lane[0].Read(containerPlan); ok {
					t.Fatalf("reused lane %d aliased an earlier owner", i)
				}
			}
			v := w.fieldViews(&fields[round*httpScanLanes+i])
			for _, p := range []*ragel.PercentPlan{containerPlan, printableWirePlan, uriTextPlan, uriProofPlan, formContainerPlan, formTextPlan} {
				var mask [4]uint64
				want, pass := p.Decode(make([]byte, 0, 64), []byte(raw), &mask)
				got, m, ok := v.layer([]byte(raw), nil, p == formContainerPlan || p == formTextPlan, p)
				if ok != pass || ok && (!bytes.Equal(want, got) || m != mask) {
					t.Fatalf("different acceptance or projection on lane %d", i)
				}
				if p == containerPlan && (&got[0] != &w.layers[i].data[0] || v.used[0] != 0) {
					t.Fatalf("did not consume committed layer %d", i)
				}
			}
		}
	}
	w.releaseInput()
	for i, a := range w.layers {
		if a.owner != nil || a.used != 0 || a.data != ([4096]byte{}) {
			t.Fatalf("lane %d retained request bytes or ownership", i)
		}
		if _, _, _, known := a.layer.Read(containerPlan); known {
			t.Fatalf("lane %d retained transfer", i)
		}
	}
}
