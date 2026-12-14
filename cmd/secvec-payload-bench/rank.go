package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/offline"
)

type detector struct {
	model    *secvec.Model
	source   secvec.RiskSource
	digest   string
	rank     *secvec.PayloadRankModel
	views    *secvec.PayloadViewRankModel
	semantic *secvec.PayloadSemanticRankModel
}

// Load the ranker before warming the detector. Do not time model decoding
// or silently fall back to unranked detection on a bad file.
func newDetector(m *secvec.Model, o options) (detector, error) {
	d := detector{model: m}
	if o.rankModel == "" {
		if o.result {
			d.source = secvec.PayloadEvidenceRisk
		}
		return d, nil
	}
	data, err := offline.ReadRanker(o.rankModel)
	if err != nil {
		return detector{}, err
	}
	sum := sha256.Sum256(data)
	d.digest = hex.EncodeToString(sum[:])
	switch string(data[:min(len(data), 8)]) {
	case "SVPRNK01", "SVPRNK02":
		d.source = secvec.PayloadRankingRisk
		d.rank, err = secvec.DecodePayloadRankModel(data)
	case "SVVRNK01", "SVSEMR01":
		if o.dim != 128 {
			return detector{}, errors.New("view and semantic rankers require 128d")
		}
		if string(data[:8]) == "SVVRNK01" {
			d.source = secvec.PayloadViewRisk
			d.views, err = secvec.DecodePayloadViewRankModel(data)
		} else {
			d.source = secvec.PayloadSemanticRisk
			d.semantic, err = secvec.DecodePayloadSemanticRankModel(data)
		}
	default:
		return detector{}, errors.New("unknown payload rank model")
	}
	return d, err
}

func (d *detector) detect(raw []byte) (verdict, int, error) {
	var r secvec.DetectionResult
	var err error
	switch d.source {
	case "":
		v, e := d.model.DetectPayload(raw)
		return verdict{v.Family, v.Source, v.Evidence, v.Segments, float64(v.Risk), v.Alert, v.Review, v.Incomplete}, v.ScannedBytes, e
	case secvec.PayloadSemanticRisk:
		r, _, err = d.model.DetectPayloadSemanticResult(raw, d.semantic)
	case secvec.PayloadViewRisk:
		r, _, err = d.model.DetectPayloadViewResult(raw, d.views)
	default:
		r, err = d.model.DetectPayloadResult(raw, secvec.PayloadResultOptions{Ranker: d.rank})
	}
	if err != nil {
		return verdict{}, 0, err
	}
	if r.Coverage.Complete && (r.RiskSource != d.source || !(r.RiskScore >= 0 && r.RiskScore <= 1)) {
		return verdict{}, 0, errors.New("missing or invalid payload risk")
	}
	e := r.Evidence
	match := secvec.PayloadMatch{Index: e.Segment, ByteStart: e.Start, ByteEnd: e.End, DominantChain: e.Chain, Localized: e.Localized, Decoded: e.Decoded}
	return verdict{r.Family, secvec.PayloadSource(r.Attribution), match, r.Coverage.Segments, r.RiskScore, r.Alert, r.Review, !r.Coverage.Complete}, r.Coverage.PayloadBytes, nil
}
