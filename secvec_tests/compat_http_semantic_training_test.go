//go:build minirehs_regions && secvec_training

package secvec_tests

import (
	"errors"
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestHTTPSemanticValueExport(t *testing.T) {
	d, cfg, _, teacher := valueObserverFixture(t, 358)
	cfg.Selection = ragel.RegionSelection{MaxK: 4}
	raw := []byte(observedRequest)
	var w secvec.HTTPSemanticWorkspace
	defer w.Close()
	type row struct {
		index, rank int
		vector      [secvec.HTTPSemanticWidth]float32
	}
	var rows []row
	export := func(v secvec.HTTPSemanticObservation) error {
		rows = append(rows, row{v.Index, v.Rank, [secvec.HTTPSemanticWidth]float32(v.Vector)})
		return nil
	}
	run := func(visit func(secvec.HTTPSemanticObservation) error) (secvec.DetectionResult, secvec.HTTPSemanticRanking, error) {
		return d.ObserveSemanticInto(raw, cfg, nil, &w, secvec.HTTPInputComplete, teacher, visit)
	}
	want, orig, err := run(export)
	if err != nil || len(rows) == 0 || orig.Scored != len(rows) {
		t.Fatal("invalid control", err, orig)
	}
	ref := rows
	rows = nil
	stop := errors.New("stop on extra")
	extra := 0
	if err := w.SetValueObserver(secvec.HTTPSemanticValueOptions{Reserve: 2, KeepRawCookies: true, Visit: func(v secvec.HTTPSemanticValue) error {
		if len(rows) != len(ref) {
			t.Fatal("values emitted before primary export")
		}
		if v.ReserveRank > 0 {
			extra++
			return stop
		}
		return nil
	}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := run(func(secvec.HTTPSemanticObservation) error { return stop }); !errors.Is(err, stop) || extra != 0 {
		t.Fatal("ignored primary error")
	}
	got, q, err := run(export)
	if !errors.Is(err, stop) || extra != 1 || !reflect.DeepEqual(ref, rows) || !reflect.DeepEqual(want, got) || orig != q {
		t.Fatal("primary export changed", err, q)
	}
}
