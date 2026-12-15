//go:build minirehs_regions

package main

import (
	"errors"

	"github.com/yaklang/secvec"
)

// This is only the request forest evaluated on a second pool. It has
// no confirmation, recovery, policy, review or final attack decision.
type probeRow struct {
	Order     string  `json:"order"`
	Min       int     `json:"min_k"`
	Max       int     `json:"max_k"`
	Expand    float32 `json:"expand_at"`
	Values    []int   `json:"value_indices"`
	Discarded int     `json:"discarded"`
	Highest   float32 `json:"max_deselected"`
	Capped    bool    `json:"capped"`
	Score     float64 `json:"request_model_score"`
	Positive  bool    `json:"request_model_positive"`
}

func (o options) probeConfig() (*secvec.HTTPSelectionProbe, error) {
	if o.probeOrder == "" && o.probeK == 0 {
		return nil, nil
	}
	p := &secvec.HTTPSelectionProbe{Selection: o.cfg.Selection}
	switch o.probeOrder {
	case "wire":
		p.Order = secvec.HTTPSelectionWire
	case "length":
		p.Order = secvec.HTTPSelectionLength
	case "window":
		p.Order = secvec.HTTPSelectionWindow
	default:
		return nil, errors.New("specify -selection-probe wire, length or window")
	}
	if k := o.probeK; k != 0 {
		p.Selection.MinK, p.Selection.MaxK, p.Selection.ExpandAt = k, k, 0
	}
	if p.Selection.MaxK < 1 || p.Selection.MaxK > 256 {
		return nil, errors.New("probe requires a maximum K in 1..256")
	}
	return p, nil
}

func (s *httpStream) enableProbe() error {
	p, err := s.o.probeConfig()
	if err != nil || p == nil {
		return err
	}
	s.probeModel, err = secvec.DefaultHTTPMultiModel()
	if err != nil {
		return err
	}
	s.probe = probeRow{Order: s.o.probeOrder, Min: p.Selection.MinK, Max: p.Selection.MaxK, Expand: p.Selection.ExpandAt, Values: make([]int, 0, p.Selection.MaxK)}
	p.Visit = s.sample
	return s.w.SetSelectionProbe(p)
}

func (s *httpStream) sample(a secvec.HTTPSelectionSample) {
	r := &s.probe
	r.Values = r.Values[:0]
	for _, f := range a.Fields {
		r.Values = append(r.Values, f.Index)
	}
	r.Discarded, r.Highest, r.Capped = a.Deselected, a.MaxDeselected, a.SelectionCapped
	p := s.probeModel.Predict(&a.Vector)
	r.Score, r.Positive = p.Score, p.IsAttack
}
