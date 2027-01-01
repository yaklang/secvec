//go:build minirehs_regions && secvec_accuracy_wip

package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestCurve(t *testing.T) {
	dir := t.TempDir()
	fixture(t, dir, "train", 0, 64)
	fixture(t, dir, "validation", 1000, 40)
	fixture(t, dir, "observe", 2000, 32)
	opt := options{dir: dir, sizes: "0,10,64", eval: "validation", observe: true, sample: 4}
	var details bytes.Buffer
	r, err := run(opt, json.NewEncoder(&details))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Curve) != 3 || strings.Count(details.String(), "\n") != 3*40 || r.ObservationFields == 0 || r.MinK != 2 || r.MaxK != 32 {
		t.Fatal("invalid accounting")
	}
	if strings.Contains(details.String(), "prefs") || strings.Contains(details.String(), "&quot;") {
		t.Fatal("reported request bytes")
	}
	cold := r.Curve[0].Windows["validation"]
	steady := r.Curve[2].Windows["validation"]
	if cold.Known != 0 || cold.Observed == 0 || cold.ProfileResolved != 0 || steady.Known == 0 || steady.ProfileResolved < steady.IncrementalResolved || steady.IncrementalResolved == 0 || steady.Review != cold.Review || steady.N != 40 {
		t.Fatal(cold, steady)
	}
	opt.observe = false
	p, err := run(opt, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range p.Curve {
		a, b := v.Windows["validation"], r.Curve[i].Windows["validation"]
		b.Observed = 0
		if a != b || !reflect.DeepEqual(v.Accepted, r.Curve[i].Accepted) {
			t.Fatal("passive statistics changed learning")
		}
	}
	for _, sizes := range []string{"", "1,1", "4,3", "-1", "65", "65537"} {
		opt.sizes = sizes
		if _, err = run(opt, nil); err == nil {
			t.Fatal("accepted invalid prefixes", sizes)
		}
	}
	opt.sizes = "64"
	fixture(t, dir, "validation", 45, 4)
	if _, err = run(opt, nil); err == nil {
		t.Fatal("accepted overlapping windows")
	}
}

func TestEdgeTiming(t *testing.T) {
	dir := t.TempDir()
	fixture(t, dir, "data", 1000, 200)
	var buf bytes.Buffer
	if err := timing(filepath.Join(dir, "data.bin"), "base,live,shadow,sample,sampled,shared,dedicated", 2, 1, 4, &buf); err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(&buf)
	for i := 0; i < 7; i++ {
		var r perfReport
		if err := d.Decode(&r); err != nil {
			t.Fatal(err)
		}
		if r.Requests != 200 || r.Mbps <= 0 || r.P50 > r.P999 || r.Incomplete != 0 || r.CompleteBytes != r.InputBytes {
			t.Fatal("timing accounting")
		}
		if r.Case != "base" && r.Fixture != "edge-preference-list-v1" {
			t.Fatal("unversioned training fixture")
		}
		switch r.Case {
		case "sampled":
			if r.Captures == 0 || r.Captures > 5 || r.ObservedFields == 0 {
				t.Fatal("observation queue not exercised")
			}
		case "sample":
			if r.Captures != 200 {
				t.Fatal("expected every sample")
			}
		case "shadow":
			if r.ShadowResolved == 0 || r.Resolved != 0 {
				t.Fatal("invalid shadow")
			}
		case "live":
			if r.Resolved == 0 {
				t.Fatal("no local model matches")
			}
		}
	}
}
