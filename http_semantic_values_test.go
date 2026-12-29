//go:build minirehs_regions

package secvec

import (
	"errors"
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func valueObserverFixture(t testing.TB, feature uint16) (*HTTPDetector, HTTPMultiConfig, *HTTPSemanticRankModel) {
	t.Helper()
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	teacher := semanticTeacher(t)
	m, err := DecodeHTTPSemanticRankModel(semanticHTTPBundle(teacher, semanticHTTPMember(feature, 0, 0)), teacher)
	if err != nil {
		t.Fatal(err)
	}
	return d, cfg, m
}

const observedRequest = "POST /?selection=blue%20sky+today&k=same%20thing&k=same%20thing&bad=%xz HTTP/1.1\r\n" +
	"Cookie: selection=red+green; k=%xz; pref=blue%20sky; q=bird%25; n=7\r\n" +
	"Content-Type: application/x-www-form-urlencoded\r\n\r\n" +
	"selection=snow+and%20ice&note=%2520sun+moon"

func TestHTTPSemanticValueOptions(t *testing.T) {
	d, cfg, model := valueObserverFixture(t, 87)
	var w HTTPSemanticWorkspace
	defer w.Close()
	if (*HTTPSemanticWorkspace)(nil).SetValueObserver(HTTPSemanticValueOptions{}) == nil ||
		w.work.SetStructureOptions(HTTPStructureOptions{Mode: HTTPStructureAll, Track: ragel.SyntaxOptions{SuffixStart: 1}}) == nil {
		t.Fatal("unexpected observer or suffix accepted")
	}
	raw := []byte(observedRequest)
	want, ref, err := d.DetectSemanticResultInto(raw, cfg, nil, &w, HTTPInputComplete, model)
	if err != nil {
		t.Fatal(err)
	}
	stop := errors.New("stop")
	visits := 0
	visit := func(HTTPSemanticValue) error { visits++; return stop }
	if err := w.SetValueObserver(HTTPSemanticValueOptions{Visit: visit, Reserve: 4}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []HTTPSemanticValueOptions{{Reserve: -1, Visit: visit}, {Reserve: 1}, {KeepRawCookies: true}} {
		if w.SetValueObserver(bad) == nil {
			t.Fatal("bad options accepted")
		}
	}
	got, q, err := d.DetectSemanticResultInto(raw, cfg, nil, &w, HTTPInputComplete, model)
	if !errors.Is(err, stop) || visits != 1 || !reflect.DeepEqual(want, got) || ref != q || w.state.projection != httpProjectionWire {
		t.Fatal("visitor error changed scoring", err, visits)
	}
	if err := w.SetValueObserver(HTTPSemanticValueOptions{}); err != nil {
		t.Fatal(err)
	}
	got, q, err = d.DetectSemanticResultInto(raw, cfg, nil, &w, HTTPInputComplete, model)
	if err != nil || visits != 1 || !reflect.DeepEqual(want, got) || ref != q || w.state.values != nil || w.work.structure.options.Track.FieldGrams {
		t.Fatal("observer was not fully disabled")
	}
}
