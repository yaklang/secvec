//go:build minirehs_regions

package secvec

import (
	"bytes"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func TestAdmissionLayerOwnershipAndSpelling(t *testing.T) {
	var lanes [httpScanLanes]admissionColumn
	var fields [2 * httpScanLanes]httpFieldMeta
	values := [...]string{"aa%2Bbb+c", "xy%20z", "%00", "%zz", "%2", "ABC%41", "%25", "%ff"}
	for round := 0; round < 2; round++ {
		// A skipped value takes no logical lane away from the next field.
		var skipped httpFieldMeta
		lanes[0].capture(&skipped, bytes.Repeat([]byte{'s'}, 4096), true, tagText)
		for i, raw := range values {
			lanes[i].capture(&fields[round*httpScanLanes+i], []byte(raw), true, tagText)
		}
		if _, known := lanes[0].projectionFor(&skipped, containerPlan); known {
			t.Fatal("displaced field borrowed another lane's spelling")
		}
		for i, raw := range values {
			if round > 0 {
				if _, ok := lanes[i].projectionFor(&fields[i], containerPlan); ok {
					t.Fatalf("reused lane %d aliased an earlier owner", i)
				}
			}
			owner := &fields[round*httpScanLanes+i]
			for _, p := range []*ragel.PercentPlan{containerPlan, printableColumn, uriTextPlan, uriProofPlan, formContainerPlan, formTextPlan} {
				var mask [4]uint64
				want, pass := p.Decode(make([]byte, 0, 64), []byte(raw), &mask)
				v, bound := lanes[i].projectionFor(owner, p)
				got, m, ok, known := v.Read(p)
				if !bound || !known || ok != pass || ok && (!bytes.Equal(want, got) || m != mask) {
					t.Fatalf("different acceptance or projection on lane %d", i)
				}
				if p == containerPlan && (len(got) == 0 || &got[0] != &lanes[i].storage[0][0] || !v.CoversLexicon(recordWords, got)) {
					t.Fatalf("did not consume committed layer %d", i)
				}
			}
		}
	}
	for i := range lanes {
		lanes[i].release()
	}
	for i, a := range lanes {
		if a.owner != nil || a.used != 0 || a.storage != ([3][4096]byte{}) || a.origin != ([4096]uint16{}) {
			t.Fatalf("lane %d retained request bytes or ownership", i)
		}
		if _, _, _, known := a.primary.Read(containerPlan); known {
			t.Fatalf("lane %d retained transfer", i)
		}
	}
}

func TestAdmissionLexicalFacts(t *testing.T) {
	var column admissionColumn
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
		observed := column.capture(m, b, true, tagText)
		if vecplan.FoldedMask(observed.source) != rm {
			t.Fatalf("wrong original alphabet %q", b)
		}
		got := tagAdmission(observed, f)
		if got != tc.valid {
			t.Errorf("%q=%t classes=%x wordsRejected=%v forms=%x valid=%t", b, got, observed.classes, observed.wordRejected, observed.forms, observed.valid)
		}
		if !maskHas(&rm, '%') && tagAdmission(column.capture(m, b, false, tagText), f) != got {
			t.Fatalf("inconsistent handoff %q", b)
		}
	}
	// A grammar match alone must not override independent transfer evidence.
	if x := column.capture(new(httpFieldMeta), []byte("color%3Ared%2csize%3Asmall"), true, tagText); !x.valid || x.forms == 0 {
		t.Fatal("missing transferred shape")
	}
	for _, n := range []int{33, 34, 35, 36} {
		for _, sep := range []string{":", "%3A", "%3a"} {
			if roles, _ := tagStart.LongestPrefix([]byte(strings.Repeat("w", n) + sep + "blue")); (roles != 0) != (n < 35) {
				t.Fatal("activation", n, sep)
			}
		}
	}
}

func TestAdmissionTelemetryLayers(t *testing.T) {
	var column admissionColumn
	defer column.release()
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
			column.release()
			if active {
				column.capture(m, raw, true, vecplan.TelemetryFields())
			}
			if !active {
				if _, published := column.telemetry(m, len(raw)); published {
					t.Fatal("read before delivery")
				}
				column.capture(m, raw, true, vecplan.TelemetryFields())
			}
			if pass, committed := column.telemetry(m, len(raw)); !committed || pass != tc.pass || vecplan.FoldedMask(column.facts.source) != rm {
				t.Errorf("%s pass=%v", tc.src, pass)
			}
			v, bound := column.projectionFor(m, containerPlan)
			data, _, ok, known := v.Read(containerPlan)
			if !bound || !known || !ok || string(data) != tc.plain || len(data) == 0 || &data[0] != &column.storage[0][0] || !v.CoversLexicon(recordWords, data) {
				t.Errorf("%s lost wire projection %q", tc.src, data)
			}
		}
	}
}
