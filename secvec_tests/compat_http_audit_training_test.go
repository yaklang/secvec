//go:build minirehs_regions && secvec_training

package secvec_tests

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/yaklang/secvec"
)

func TestHTTPAuditServingParity(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w, s secvec.HTTPRegionWorkspace
	defer w.Close()
	defer s.Close()
	stop := errors.New("stop")
	if err := w.SetHeaderCache(1); err != nil {
		t.Fatal(err)
	}
	if _, err := d.WalkHTTPFeatures(nil, cfg, &w, func(secvec.HTTPFeatureObservation) error { return nil }); err == nil {
		t.Fatal("accepted cached workspace in feature audit")
	}
	if err := w.SetHeaderCache(0); err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{
		verifiedReviewRequest(),
		[]byte("GET /search?q=Learn%20Go+and+SQL&t=42 HTTP/1.1\r\nHost: demo.invalid\r\nCookie: a=b; lang=zh\r\n\r\n"),
		[]byte("POST / HTTP/1.1\r\nHost: demo.invalid\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"x\":1}"),
		[]byte("GET /docs?example=SELECT%20name%20FROM%20books HTTP/1.1\r\nHost: a.invalid\r\n\r\n"),
		[]byte("GET / HTTP/1.1\r\n\r\n"),
		nil,
	} {
		want, e := d.DetectInto(raw, cfg, nil, &s)
		seen := map[int][]float32{}
		multi, selected := 0, 0
		got, err := d.WalkHTTPFeatures(raw, cfg, &w, func(a secvec.HTTPFeatureObservation) error {
			switch a.Stage {
			case "field":
				if _, ok := seen[a.Field]; ok || len(a.Vector) != 136 {
					t.Fatal("missing or duplicated field")
				}
				seen[a.Field] = slices.Clone(a.Vector[:88])
			case "multi":
				multi++
			case "content":
				if len(a.Vector) != len(secvec.ContentVector{}) || seen[a.Field] == nil {
					t.Fatal("content without a field")
				}
			case "selected", "review", "value":
				if !slices.Equal(a.Vector[:88], seen[a.Field]) {
					t.Fatal("prefix changed after top K")
				}
				if a.Stage == "selected" {
					selected++
				}
			default:
				t.Fatalf("unknown stage %s", a.Stage)
			}
			return nil
		})
		if !reflect.DeepEqual(got, want) || (err == nil) != (e == nil) {
			t.Errorf("serving mismatch, errors %v and %v", err, e)
		}
		if err == nil && (len(seen) != got.Regions.Stats.InputFields || selected != len(got.Regions.Fields) || multi != 1) {
			t.Errorf("inconsistent counts %d/%d/%d", len(seen), selected, multi)
		}
		if err == nil {
			_, err = d.WalkHTTPFeatures(raw, cfg, &w, func(secvec.HTTPFeatureObservation) error { return stop })
			if !errors.Is(err, stop) || w.FeatureAuditActive() {
				t.Fatal("callback not released on error")
			}
		}
	}
}
