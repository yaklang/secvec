//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestArgumentTrackIsolation(t *testing.T) {
	f, cfg, w := screenWorker(t)
	query := func(q string) []byte { return []byte("GET /reports?" + q + " HTTP/1.1\r\nHost: example.test\r\n\r\n") }
	form := func(v string) []byte {
		return []byte(fmt.Sprintf("POST /reports HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(v), v))
	}
	jsonBody := func(s string) []byte {
		return []byte(fmt.Sprintf("POST /reports HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(s), s))
	}
	for _, o := range []secvec.HTTPStructureOptions{
		{}, {Mode: secvec.HTTPStructureSelected}, {Mode: secvec.HTTPStructureAdaptive}, {Mode: secvec.HTTPStructureAll},
		{Mode: secvec.HTTPStructureAll, MaxBytes: 2, MaxFields: 1},
		{Mode: secvec.HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxSQL, MaxTokens: 2}}, {},
	} {
		if e := w.SetStructureOptions(o); e != nil {
			t.Fatal(e)
		}
		for j, v := range []struct {
			input []byte
			kind  secvec.HTTPBehavior
			loc   secvec.ParamLocation
		}{
			{query("q=dir+C%3A%5Cwork"), secvec.HTTPBehaviorCommand, secvec.LocQuery},
			{query("q=dir+C%3A&next=%5Cwork"), 0, ""},
			{form("data=DiR%20C%3a%5cwork"), secvec.HTTPBehaviorCommand, secvec.LocBody},
			{query("q=dir%2520C%253A%255Cwork"), 0, ""},
			{query("q=dir%20C%3A%5Cwork%"), 0, ""},
			{query("q=dir%20C%3A%5Cwork%20items"), 0, ""},
			{query("q=dir%20C%3A%5C&folder=work"), secvec.HTTPBehaviorCommand, secvec.LocQuery},
			{query("q=directory+listing"), 0, ""},
			{query("q=ls+-a+%2Fdocs%2F"), 0, ""},
			{query("unused=%7C&q=ls+-a+%2Fdocs"), 0, ""},
			{form("q=ls+-l+%2Fexamples%2Fphotos&suffix=%2A"), 0, ""},
			{query("q=ls+-l+%2Fexamples%2F%2A"), secvec.HTTPBehaviorCommand, secvec.LocQuery},
			{query("q=ls+-l+%2F"), secvec.HTTPBehaviorCommand, secvec.LocQuery},
			{query("q=ls+-l+%2Fexamples%2F%2A+items"), 0, ""},
			{query("q=dir%20C%3A%5Cwork%0A"), 0, ""},
			{jsonBody(`{"note":"dir C:\\work"}`), secvec.HTTPBehaviorCommand, secvec.LocBody},
			{jsonBody(`{"note":"dir C:","folder":"\\work"}`), 0, ""},
			{jsonBody(`{"note":"dir%20C%3A%5Cwork"}`), 0, ""},
			{query("q=SELECT+count%28product%29+FROM+catalog"), 0, ""},
			{query("q=SELECT+name+FROM+products+WHERE+active%3D1"), 0, ""},
			{query("q=sort+by+category"), 0, ""},
			{query("q=1+OR+2"), 0, ""},
			{query("q=%3Cp%3Ecalendar%3C%2Fp%3E"), 0, ""},
			{query("q=%3Ca+href%3D%22https%3A%2F%2Fexample.test%2F%22%3EView%3C%2Fa%3E"), 0, ""},
			{query("q=ordinary"), 0, ""},
			{query("q=net+view"), 0, ""},
			{query("q=book+%26+net+share"), 0, ""},
			{query("q=show+net+accounts"), 0, ""},
			{query("q=paint%28palette.rgb%281%2C2%2C3%29%29"), 0, ""},
			{query("q=%5Bcolor%3Dblue%5Dlabel%5B%2Fcolor%5D"), 0, ""},
			{query("q=%3Cbutton+onclick%3D%22paint%28color%281%29%29%22%3Enext%3C%2Fbutton%3E"), 0, ""},
			{jsonBody(`{"text":"<span style=\"width: calc(100% - 2px)\">label</span>"}`), 0, ""},
		} {
			r, err := f.ScreenInto(v.input, cfg, nil, w)
			if err != nil || r.Evidence.Kind != v.kind || v.kind != 0 && (!r.Alert || r.Review || r.Evidence.Location != v.loc || r.Evidence.Track != ragel.TrackRaw) {
				t.Errorf("mode %d case %d evidence %+v alert %v review %v err %v", o.Mode, j, r.Evidence, r.Alert, r.Review, err)
			}
		}
	}
}

func TestCookieArgumentViews(t *testing.T) {
	f, cfg, w := screenWorker(t)
	var mapping secvec.HTTPSourceMap
	cfg.Selection = ragel.RegionSelection{MaxK: 1}
	const listing = "dir%20C%3A%5Cwork"
	const selectValue = "SELECT%20count%28item%29%20FROM%20catalog"
	for _, mode := range []secvec.HTTPStructureOptions{
		{}, {Mode: secvec.HTTPStructureAll}, {Mode: secvec.HTTPStructureSelected}, {Mode: secvec.HTTPStructureAdaptive},
		{Mode: secvec.HTTPStructureAll, MaxFields: 1, MaxBytes: 8},
		{Mode: secvec.HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxSQL, MaxTokens: 1}}, {},
	} {
		if err := w.SetStructureOptions(mode); err != nil {
			t.Fatal(err)
		}
		for j, tc := range []struct {
			cookie string
			want   secvec.HTTPBehavior
		}{
			{"pref=" + listing, secvec.HTTPBehaviorCommand},
			{"pref=dir C:\\work", secvec.HTTPBehaviorCommand},
			{"pref=dir+C%3A%5Cwork", 0},
			{"pref=dir%2520C%253A%255Cwork", 0},
			{"pref=" + listing + "%", 0},
			{"pref=" + listing + "%00", 0},
			{"pref=dir%20C%3A; next=%5Cwork", 0},
			{"pref=dir%20C%; next=3A%5Cwork", 0},
			{"pref=blue; alt=" + listing + "; other=teal", secvec.HTTPBehaviorCommand},
			{"pref=" + selectValue, 0},
			{"pref=green", 0},
		} {
			raw := []byte("GET / HTTP/1.1\r\nCookie: " + tc.cookie + "\r\n\r\n")
			r, err := f.ScreenInto(raw, cfg, nil, w)
			if err != nil || r.Evidence.Kind != tc.want || tc.want != 0 && (!r.Alert || r.Review || r.Evidence.Location != secvec.LocCookie || r.Evidence.Track != ragel.TrackRaw) {
				t.Errorf("mode %d case %d evidence %+v alert %v review %v err %v", mode.Mode, j, r.Evidence, r.Alert, r.Review, err)
			}
			if j == 0 || j == 1 {
				d, err := secvec.DefaultHTTPDetector()
				if err != nil {
					t.Fatal(err)
				}
				traced, _, err := d.DetectSourceTraceInto(raw, cfg, nil, w, nil, &mapping)
				if err != nil || traced.Evidence != r.Evidence {
					t.Fatal("traced argument", j, err)
				}
				o := mapping.Fields[traced.Evidence.Index]
				if j == 0 && (o.ArgumentEncoding != ragel.FieldPercent || o.ArgumentChanges != 3) ||
					j == 1 && (o.ArgumentEncoding != ragel.FieldIdentity || o.ArgumentChanges != 0) {
					t.Errorf("mode %d case %d encoding %d edits %d", mode.Mode, j, o.ArgumentEncoding, o.ArgumentChanges)
				}
			}
			if mode.Mode == secvec.HTTPStructureAll && mode.MaxBytes == 0 && mode.Track.MaxTokens == 0 && tc.cookie == "pref="+selectValue {
				p, ok := w.RegionStructure(0)
				const decoded = "SELECT count(item) FROM catalog"
				if !ok || p.FieldEncoding != ragel.FieldPercent || p.Limited() || p.FieldChanges != 5 ||
					p.Tracks[secvec.StructureRaw].Bytes != uint64(len(selectValue)) || p.Tracks[secvec.StructureField].Bytes != uint64(len(decoded)) ||
					p.Tracks[secvec.StructureField].Languages&ragel.SyntaxSQL == 0 {
					t.Errorf("cookie syntax missing or conflated (%v, %d, %d, %d, %d)", ok, p.FieldEncoding, p.FieldChanges, p.Tracks[secvec.StructureRaw].Bytes, p.Tracks[secvec.StructureField].Bytes)
				}
			}
		}
	}
}
