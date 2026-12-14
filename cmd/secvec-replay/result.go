//go:build minirehs_regions

package main

import (
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/offline"
)

// Keep original decisions and completeness separate. A partial capture
// is incomplete even when every byte submitted to the detector was used.
type resultRecord struct {
	record
	Input        string                         `json:"input,omitempty"`
	Result       secvec.DetectionResult         `json:"result"`
	FieldRank    *secvec.HTTPFieldRanking       `json:"field_rank,omitempty"`
	JointRank    *secvec.HTTPJointRanking       `json:"joint_rank,omitempty"`
	HTTPSemantic *secvec.HTTPSemanticRanking    `json:"http_semantic_rank,omitempty"`
	ViewRank     *secvec.PayloadViewRanking     `json:"view_rank,omitempty"`
	SemanticRank *secvec.PayloadSemanticRanking `json:"semantic_rank,omitempty"`
}

func (o options) resultRecord(f offline.Frame, r secvec.DetectionResult) resultRecord {
	base := o.record(f)
	base.Schema = "secvec.result.v1"
	base.Alert, base.Review, base.Incomplete = r.Alert, r.Review, !r.Coverage.Complete
	base.Issues, base.PayloadBytes = uint32(r.Coverage.Issues), r.Coverage.PayloadBytes
	return resultRecord{record: base, Input: o.capture, Result: r}
}

func (s *httpStream) resultRow(f offline.Frame) error {
	input := secvec.HTTPInputUnknown
	switch s.o.capture {
	case "complete":
		input = secvec.HTTPInputComplete
	case "partial":
		input = secvec.HTTPInputPartial
	}
	var r secvec.DetectionResult
	var err error
	var rank *secvec.HTTPJointRanking
	var semantic *secvec.HTTPSemanticRanking
	if s.semantic != nil {
		semantic = new(secvec.HTTPSemanticRanking)
		r, *semantic, err = s.d.DetectSemanticResultInto(f.Raw, s.o.cfg, s.profile, s.semanticWork, input, s.semantic)
	} else if s.joint != nil {
		rank = new(secvec.HTTPJointRanking)
		r, *rank, err = s.d.DetectRankedResultInto(f.Raw, s.o.cfg, s.profile, &s.w, input, s.joint)
	} else {
		r, err = s.d.DetectResultInto(f.Raw, s.o.cfg, s.profile, &s.w, input)
	}
	if err != nil && len(f.Raw) > 0 {
		return err
	}
	out := s.o.resultRecord(f, r)
	out.JointRank = rank
	out.HTTPSemantic = semantic
	if s.ranker != nil {
		var ranking secvec.HTTPFieldRanking
		if err == nil {
			ranking, err = s.ranker.RankSelected(&s.w, nil)
			if err != nil {
				return err
			}
		}
		out.FieldRank = &ranking
	}
	return s.enc.Encode(out)
}
