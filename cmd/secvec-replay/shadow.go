//go:build minirehs_regions

package main

import (
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/offline"
)

// Deliberately separate from field-level diagnostics. A row contains no
// names, data or input digest unless the latter is explicitly requested.
type shadowRow struct {
	FieldRank *secvec.HTTPFieldRanking `json:"field_rank,omitempty"`
	record
	Input         string                    `json:"input"`
	Policy        secvec.HTTPContextFlags   `json:"policy_violation"`
	Protocol      bool                      `json:"protocol_anomaly"`
	Signals       secvec.HTTPContextFlags   `json:"signals"`
	BaseAlert     bool                      `json:"base_alert"`
	Fields        int                       `json:"fields"`
	Omitted       int                       `json:"omitted"`
	K             int                       `json:"k"`
	MaxDeselected float32                   `json:"max_deselected"`
	ReviewReasons secvec.HTTPReviewReason   `json:"review_reasons"`
	Outcome       secvec.HTTPReviewOutcome  `json:"outcome"`
	Shadow        secvec.HTTPShadowDecision `json:"shadow"`
}

func (s *httpStream) shadowRow(f offline.Frame) error {
	opts := secvec.HTTPShadowOptions{Scores: true}
	switch s.o.shadow {
	case "complete":
		opts.Input = secvec.HTTPInputComplete
	case "partial":
		opts.Input = secvec.HTTPInputPartial
	}
	r, a, err := s.d.ShadowInto(f.Raw, s.o.cfg, s.profile, &s.w, opts)
	if err != nil {
		if len(f.Raw) != 0 {
			return err
		}
		// Retain missing observations in paired denominators.
		r.Incomplete, r.Review, r.Outcome = true, true, secvec.HTTPReviewProtected
		r.Regions.Stats.Incomplete, r.Regions.Stats.Issues = true, secvec.HTTPInputMissing
	}
	stats := r.Regions.Stats
	o := shadowRow{
		record: s.o.record(f), Input: s.o.shadow, Policy: r.PolicyViolation, Protocol: stats.ProtocolAnomaly(),
		Signals: r.Signals, BaseAlert: r.BaseAlert, Fields: stats.InputFields, Omitted: stats.OmittedFields,
		K: len(r.Regions.Fields), MaxDeselected: r.Regions.MaxDeselected, ReviewReasons: r.ReviewReasons(),
		Outcome: r.Outcome, Shadow: a,
	}
	o.Schema = "secvec.shadow.v1"
	if s.ranker != nil {
		var ranking secvec.HTTPFieldRanking
		if err == nil {
			ranking, err = s.ranker.RankSelected(&s.w, nil)
			if err != nil {
				return err
			}
		}
		o.FieldRank = &ranking
	}
	o.Alert, o.Review, o.Incomplete = r.Alert, r.Review, r.Incomplete
	o.Issues, o.PayloadBytes = uint32(r.Regions.CoverageIssues()), stats.PayloadBytes
	return s.enc.Encode(o)
}
