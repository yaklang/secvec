//go:build minirehs_regions

package main

import sv "github.com/yaklang/secvec"

type jointLane struct {
	cfg   sv.HTTPWorkerConfig
	input sv.HTTPInputState
	rank  *sv.HTTPSemanticRankModel
	work  sv.HTTPSemanticWorkspace
}

func configureJoint(s settings, cfg sv.HTTPWorkerConfig, input sv.HTTPInputState, hashes map[string]string, rank *sv.PayloadSemanticRankModel) (setup, error) {
	// Validate before opening the joint model or buffering the corpus.
	limits := sv.HTTPInterpretationLimits{MaxFieldEdits: s.FieldEdits, MaxTokens: s.SyntaxTokens}
	var check sv.HTTPSemanticWorkspace
	if err := check.SetInterpretationLimits(limits); err != nil {
		return setup{}, err
	}
	b, h, err := modelFile(s.joint)
	if err != nil {
		return setup{}, err
	}
	m, err := sv.DecodeHTTPSemanticRankModel(b, rank)
	if err != nil {
		return setup{}, err
	}
	hashes["joint"] = h
	return setup{hashes: hashes, makeLane: func() (lane, error) {
		w := &jointLane{cfg: cfg, input: input, rank: m}
		w.work.SetFramingOptions(cfg.Framing)
		if err := w.work.SetByteBudget(cfg.Budget); err != nil {
			return nil, err
		}
		if err := w.work.SetInterpretationLimits(limits); err != nil {
			return nil, err
		}
		return w, nil
	}}, nil
}

func (w *jointLane) close() error { return w.work.Close() }
func (w *jointLane) detect(b []byte) (observation, error) {
	if len(b) == 0 {
		return missingHTTP(), nil
	}
	r, q, err := w.cfg.Detector.DetectSemanticResultInto(b, w.cfg.Multi, nil, &w.work, w.input, w.rank)
	v := httpObservation(r)
	v.Support, v.Confirmation = q.Best.Margin, q.Bound.Margin
	v.Available, v.Bound = q.Best.Available, q.Bound.Available
	v.Unavailable, v.Scored, v.Scalars, v.Identifiers = q.Unavailable, q.Scored, q.Scalars, q.Identifiers
	v.Flags |= uint64(q.Best.Index)<<32 | uint64(q.Best.Terminal)<<24
	return v, err
}
