//go:build minirehs_regions && secvec_training

package secvec_tests

import (
	"errors"
	"math"
	"reflect"
	"slices"
	"testing"

	"github.com/yaklang/secvec"
)

func TestPayloadPositionObservations(t *testing.T) {
	read := func(raw string) []float32 {
		t.Helper()
		var x []float32
		err := secvec.WalkPayloadRelations([]byte(raw), func(r secvec.HTTPFeatureObservation) error {
			if r.Stage != "position" {
				return nil
			}
			if r.Field != 0 || r.Bytes != len(raw) || len(r.Vector) != secvec.AuditPositionDim || x != nil {
				t.Fatalf("unexpected local scope %d/%d", r.Field, r.Bytes)
			}
			x = slices.Clone(r.Vector)
			if (r.Flags&secvec.AuditDecoded != 0) != (x[16] != 0) {
				t.Fatal("track metadata disagrees")
			}
			for _, v := range x {
				if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
					t.Fatal("nonfinite coordinate")
				}
			}
			return nil
		})
		if err != nil || x == nil {
			t.Fatal("missing complete row", err)
		}
		return x
	}
	if x := read("plain words"); x[0] != 0 || x[8] != 0 || x[9] != 0 || x[20] != 0 {
		t.Fatal(x)
	}
	const unit = "library|head|sections"
	x := read(unit)
	if x[0] != 1 || x[1] != 1 || x[4] != float32(7)/float32(len(unit)) || x[6] != float32(6)/float32(len(unit)) || x[8] != 0 || x[9] != 0 || x[14] != 1 || x[15] != 1 || x[18] != 1 || x[19] != 0 {
		t.Fatal(x)
	}
	x = read("library%7Chead%7Csections")
	if x[0] != 1 || x[16] != 1 || x[17] != 1 || x[18] != 0 || x[19] != 1 || x[20] != 0 {
		t.Fatal(x)
	}
	x = read("%61" + unit)
	if x[0] != 1 || x[18] != 1 || x[19] != 1 || x[20] != 1 || x[21] != 1 || x[22] != 1 {
		t.Fatal(x)
	}
	x = read(unit + " " + unit + " " + unit)
	if x[0] != 3 || x[1] != 3 || x[8] == 0 || x[9] != 0 {
		t.Fatal(x)
	}
	stop := errors.New("halt positions")
	if err := secvec.WalkPayloadRelations([]byte(unit), func(r secvec.HTTPFeatureObservation) error {
		if r.Stage == "position" {
			return stop
		}
		return nil
	}); !errors.Is(err, stop) {
		t.Fatal(err)
	}
}

func TestHTTPPositionObservations(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w, serving secvec.HTTPRegionWorkspace
	defer w.Close()
	defer serving.Close()
	raw := []byte("GET /topics?tag=library%7Chead%7Csections&ref=docs HTTP/1.1\r\nHost: demo.invalid\r\nCookie: a=help%20page\r\n\r\n")
	want, err := d.DetectInto(raw, cfg, nil, &serving)
	if err != nil {
		t.Fatal(err)
	}
	stop := errors.New("stop at position")
	_, err = d.WalkHTTPRelations(raw, cfg, &w, func(a secvec.HTTPFeatureObservation) error {
		if a.Stage == "position" {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) || w.FeatureAuditActive() {
		t.Fatal("failed to reset after position callback", err)
	}
	seen := map[int]secvec.HTTPFeatureObservation{}
	hits := 0
	got, err := d.WalkHTTPRelations(raw, cfg, &w, func(a secvec.HTTPFeatureObservation) error {
		switch a.Stage {
		case "field":
			a.Vector = nil
			seen[a.Field] = a
		case "position":
			b, ok := seen[a.Field]
			if !ok || a.Bytes != b.Bytes || a.Location != b.Location || a.Container != b.Container || a.Flags != b.Flags ||
				a.Flags&(secvec.AuditFast|secvec.AuditTruncated|secvec.AuditBroken) != 0 || len(a.Vector) != secvec.AuditPositionDim {
				t.Fatal("invalid relation join")
			}
			if a.Vector[0] > 0 {
				hits++
			}
			delete(seen, a.Field)
		}
		return nil
	})
	if err != nil || !reflect.DeepEqual(got, want) || hits != 1 {
		t.Fatalf("serving parity or hit count mismatch, hits=%d err=%v", hits, err)
	}
}
