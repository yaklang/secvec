//go:build minirehs_regions

package main

import (
	"context"
	"flag"
	"fmt"

	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/cmd/internal/benchflag"
)

type framingOptions = sv.HTTPFramingOptions

func bindFraming(f *flag.FlagSet, o *framingOptions) { benchflag.BindFraming(f, o) }

type httpLane struct {
	cfg   sv.HTTPWorkerConfig
	input sv.HTTPInputState
	work  sv.HTTPRegionWorkspace
}

type shadowLane struct {
	plan   *sv.HTTPPlan
	input  sv.HTTPInputState
	worker sv.HTTPWorker
}

func configureHTTP(s settings, hashes map[string]string, rank *sv.PayloadSemanticRankModel) (setup, error) {
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		return setup{}, err
	}
	a, b, c, e := sv.EmbeddedHTTPModelHashes()
	for name, h := range map[string][32]byte{"selector": a, "request": b, "value": c, "review": e} {
		hashes[name] = fmt.Sprintf("%x", h)
	}
	m, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		return setup{}, err
	}
	m.Selection.MaxK = s.MaxK
	m.Selection.MinK = min(m.Selection.MinK, s.MaxK)
	if s.MinK != 0 {
		m.Selection.MinK = s.MinK
	}
	m.Limits.MaxRegions = s.MaxFields
	m.Limits.MaxBytes, m.MaxDecodeBytes = s.StageBytes, s.StageBytes
	cfg := sv.HTTPWorkerConfig{Detector: d, Multi: m, Version: 1, MaxRequestBytes: int(s.Frame), Representation: sv.HTTPRecord1}
	cfg.Budget = sv.HTTPByteBudget{StandardBytes: s.StandardBytes, RecordReserve: s.RecordReserve}
	if s.Framing != nil {
		cfg.Framing = *s.Framing
	}
	if s.Wire {
		cfg.Representation = sv.HTTPWire1
		cfg.Framing.WireMessage = true
	}
	plan, err := sv.NewHTTPPlan(cfg)
	if err != nil {
		return setup{}, err
	}
	input := sv.HTTPInputUnknown
	if s.Capture {
		input = sv.HTTPInputComplete
	}
	if rank != nil {
		return configureJoint(s, cfg, input, hashes, rank)
	}
	return setup{hashes: hashes, makeLane: func() (lane, error) {
		if s.Mode == "shadow" {
			return &shadowLane{plan: plan, input: input}, nil
		}
		w := &httpLane{cfg: cfg, input: input}
		w.work.SetFramingOptions(cfg.Framing)
		if err := w.work.SetByteBudget(cfg.Budget); err != nil {
			return nil, err
		}
		return w, nil
	}}, nil
}

func (w *httpLane) close() error   { return w.work.Close() }
func (w *shadowLane) close() error { return w.worker.Close() }

func (w *shadowLane) detect(b []byte) (observation, error) {
	if len(b) == 0 {
		return missingHTTP(), nil
	}
	r, err := w.worker.Inspect(context.Background(), w.plan, b, sv.HTTPShadowOptions{Input: w.input})
	a := r.Advice
	return observation{Alert: r.Alert, Review: r.Review, Incomplete: !r.Ran || w.input != sv.HTTPInputComplete || a.Status&sv.HTTPStatusIncomplete != 0,
		Protocol: a.Status&sv.HTTPStatusProtocolError != 0,
		Payload:  r.Stats.PayloadBytes, Fields: r.Stats.InputFields, Selected: r.Kept, Issues: uint32(a.Issues),
		Policy: uint16(r.PolicyViolation), WouldBlock: a.WouldBlock(), AdviceReview: a.Action == sv.HTTPReview,
		Source: string(a.Source), Family: a.Family, Index: a.Index, Flags: uint64(a.Status) | uint64(a.Reasons)<<16}, err
}

func (w *httpLane) detect(b []byte) (observation, error) {
	if len(b) == 0 {
		return missingHTTP(), nil
	}
	// Check the capture envelope as well as the detector's scan limits.
	// Plain and augmented measurements return the same core result.
	r, err := w.cfg.Detector.DetectResultInto(b, w.cfg.Multi, nil, &w.work, w.input)
	return httpObservation(r), err
}

func httpObservation(r sv.DetectionResult) observation {
	v := observation{Alert: r.Alert, Review: r.Review, Incomplete: !r.Coverage.Complete,
		Payload: r.Coverage.PayloadBytes, Fields: r.Coverage.Fields, Selected: r.Coverage.Selected, Issues: uint32(r.Coverage.Issues),
		Policy: r.PolicyViolation, Protocol: r.ProtocolAnomaly, Source: r.Attribution, Family: r.Family, Score: r.RiskScore,
		Start: r.Evidence.Start, End: r.Evidence.End, Flags: uint64(r.Uncertainty)}
	if r.Evidence.Field != nil {
		v.Index = r.Evidence.Field.Index
	}
	return v
}

func missingHTTP() observation {
	return observation{Incomplete: true, Review: true, Issues: uint32(sv.HTTPInputMissing)}
}
