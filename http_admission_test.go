//go:build minirehs_regions

package secvec

import (
	"bytes"
	"strings"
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
		w.projectAdmission(&skipped, 0, bytes.Repeat([]byte{'s'}, 4096), true, tagText)
		for i, raw := range values {
			w.projectAdmission(&fields[round*httpScanLanes+i], i, []byte(raw), true, tagText)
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

func TestAdmissionLexicalFacts(t *testing.T) {
	w := new(HTTPRegionWorkspace)
	f := httpParamRef{loc: LocQuery, name: "colors"}
	for _, tc := range []struct {
		value string
		valid bool
	}{
		{"color:red,size:small", true}, {"color:red,size:small,", true},
		{"xv:one,two:a:b", true}, {"aa:bbb,c:ezz", false},
		{"color:red,,size:small", false}, {"color:red,size:/shoe", false},
		{"color:red,size:shoe--a", false}, {"color:red,size:s//s", false},
		{"color:red,size:..", false}, {"color:red|size:foo", false},
		{"color:red%2csize:small", true}, {"color%3Ared%2csize%3Asmall", false}, {"color%253Ared%2csize%3Asmall", false},
		{"color:red,size:%", false}, {"color:red,size:", false},
		{strings.Repeat("x", 32) + ":red,size:small", true},
		{strings.Repeat("x", 33) + ":red,size:small", false},
		{"color:red,size:" + strings.Repeat("x", 128), true},
		{"color:red,size:" + strings.Repeat("x", 129), false},
	} {
		b := []byte(tc.value)
		rm := computeBytePresenceMask(b)
		m := new(httpFieldMeta)
		got := w.tagField(m, 0, b, &rm, f)
		if got != tc.valid {
			t.Errorf("%q=%t", b, got)
		}
		if !maskHas(&rm, '%') && w.scannedTags(m, b, &rm, f, false) != got {
			t.Fatalf("inconsistent handoff %q", b)
		}
	}
	// A grammar match alone must not override independent transfer evidence.
	if x, ok := w.projectAdmission(new(httpFieldMeta), 0, []byte("color%3Ared%2csize%3Asmall"), true, tagText); !ok || x.forms == 0 {
		t.Fatal("missing transferred shape")
	}
	for _, n := range []int{33, 34, 35, 36} {
		for _, sep := range []string{":", "%3A", "%3a"} {
			if tagPrefix([]byte(strings.Repeat("w", n)+sep+"blue")) != (n < 35) {
				t.Fatal("activation", n, sep)
			}
		}
	}
}

func TestAdmissionTelemetryLayers(t *testing.T) {
	w := new(HTTPRegionWorkspace)
	w.engine = getRulesEngine()
	defer w.Close()
	for _, tc := range []struct {
		src, plain string
		pass       bool
	}{
		{"uid%3D123%3AT%3Dabc", "uid=123:T=abc", true},
		{"id%3D123%3At%3Dabc%2B", "id=123:t=abc+", false},
		{"lang=en%26mode%3Dfull", "lang=en&mode=full", true},
		{"lang=en%2526mode%3dfull", "lang=en%26mode=full", false},
		{"lang=en%26mode%3d%00", "lang=en&mode=\x00", false},
		{"lang=en%26mode%3d%zz", "lang=en&mode=%zz", false},
	} {
		raw := []byte(tc.src)
		rm := computeBytePresenceMask(raw)
		for _, active := range []bool{true, false} {
			m := new(httpFieldMeta)
			if active {
				w.projectAdmission(m, 0, raw, true, cookieRecordText)
			}
			if pass := w.telemetryField(m, 0, raw, &rm, "pref"); pass != tc.pass {
				t.Errorf("%s pass=%v", tc.src, pass)
			}
			v := w.fieldViews(m)
			data, _, ok, known := v.lane[0].Read(containerPlan)
			if !known || !ok || string(data) != tc.plain || v.used[0] != 0 {
				t.Errorf("%s lost wire projection %q", tc.src, data)
			}
		}
	}
}
