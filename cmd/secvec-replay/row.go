//go:build minirehs_regions

package main

import (
	"encoding/json"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/offline"
)

type record struct {
	Schema       string `json:"schema"`
	Mode         string `json:"mode"`
	ID           uint32 `json:"id"`
	Y            byte   `json:"y"`
	Bytes        int    `json:"bytes"`
	InputSHA256  string `json:"input_sha256,omitempty"`
	PayloadBytes int    `json:"payload_bytes"`
	Alert        bool   `json:"alert"`
	Review       bool   `json:"review"`
	Incomplete   bool   `json:"incomplete"`
	Issues       uint32 `json:"issues"`
}

type payloadRow struct {
	Source           secvec.PayloadSource `json:"source,omitempty"`
	ClassifierFamily string               `json:"classifier_family,omitempty"`
	ClassifierScore  float32              `json:"classifier_score"`
	record
	Detected    bool                  `json:"detected"`
	Family      string                `json:"family"`
	Score       float32               `json:"score"`
	Credibility float32               `json:"credibility"`
	Tier        string                `json:"tier"`
	Segments    int                   `json:"segments"`
	Evidence    []secvec.PayloadMatch `json:"evidence"`
}

type field struct {
	Component       string               `json:"component"`
	Index           int                  `json:"index"`
	Location        secvec.ParamLocation `json:"location"`
	Name            *string              `json:"name,omitempty"`
	Occurrence      int                  `json:"occurrence"`
	Rank            int                  `json:"rank"`
	RankScore       float32              `json:"rank_score"`
	Risk            float32              `json:"risk"`
	Bytes           int                  `json:"bytes"`
	Layers          uint8                `json:"layers"`
	FormPlus        bool                 `json:"form_plus,omitempty"`
	InferredPlus    bool                 `json:"inferred_plus,omitempty"`
	NormalizedBytes int                  `json:"normalized_bytes,omitempty"`
	Container       string               `json:"container"`
	Broken          bool                 `json:"broken"`
	Truncated       bool                 `json:"truncated"`
}

type evidence struct {
	Source   secvec.HTTPAlertSource `json:"source"`
	Index    int                    `json:"index"`
	Location secvec.ParamLocation   `json:"location"`
	Kind     secvec.HTTPBehavior    `json:"kind"`
	Track    uint8                  `json:"track"`
}

type httpRow struct {
	record
	Policy        secvec.HTTPContextFlags  `json:"policy_violation"`
	Protocol      bool                     `json:"protocol_anomaly"`
	Signals       secvec.HTTPContextFlags  `json:"signals"`
	BaseAlert     bool                     `json:"base_alert"`
	Fields        int                      `json:"fields"`
	Omitted       int                      `json:"omitted"`
	K             int                      `json:"k"`
	RequestTrees  int                      `json:"request_trees"`
	ValueTrees    int                      `json:"value_trees"`
	Scored        int                      `json:"scored_values"`
	ReviewTrees   int                      `json:"review_trees"`
	ReviewFields  int                      `json:"review_fields"`
	Outcome       secvec.HTTPReviewOutcome `json:"outcome"`
	ReviewReasons secvec.HTTPReviewReason  `json:"review_reasons,omitempty"`
	Resolution    secvec.HTTPResolution    `json:"resolution"`
	Evidence      evidence                 `json:"evidence"`
	Retained      []field                  `json:"retained"`
	Candidates    *[]field                 `json:"candidates,omitempty"`
}

type httpStream struct {
	o         options
	d         *secvec.HTTPDetector
	profile   *secvec.HTTPProfile
	w         secvec.HTTPRegionWorkspace
	trace     []secvec.HTTPFieldTrace
	enc       *json.Encoder
	kept, all []field
}

func (s *httpStream) field(i int) field {
	f := &s.trace[i]
	r := field{
		Component: f.Component, Index: i, Location: f.Location, Occurrence: f.Occurrence,
		Rank: f.Rank, RankScore: f.RankScore, Risk: f.Risk,
		Bytes: f.Bytes, Layers: f.Layers, Container: f.Container,
		FormPlus: f.FormPlus, InferredPlus: f.InferredPlus, NormalizedBytes: f.NormalizedBytes,
		Broken: f.Broken, Truncated: f.Truncated,
	}
	if s.o.names {
		r.Name = &f.Name
	}
	return r
}

func (s *httpStream) row(f offline.Frame) error {
	// A complete zero-length frame is a missing observation. Preserve
	// its position in paired results and never count it as a pass.
	if len(f.Raw) == 0 {
		out := httpRow{record: s.o.record(f), Retained: []field{}, Outcome: secvec.HTTPReviewProtected}
		out.Incomplete, out.Review, out.Issues = true, true, uint32(secvec.HTTPInputMissing)
		out.ReviewReasons = secvec.ReviewCoverageIncomplete | secvec.ReviewInputMissing
		if s.o.all {
			out.Candidates = &[]field{}
		}
		return s.enc.Encode(&out)
	}
	r, trace, err := s.d.DetectTraceInto(f.Raw, s.o.cfg, s.profile, &s.w, s.trace)
	if err != nil {
		return err
	}
	s.trace = trace
	e := r.Evidence
	k := len(r.Regions.Fields)
	stats := r.Regions.Stats
	out := httpRow{
		record: s.o.record(f), Policy: r.PolicyViolation, Signals: r.Signals, BaseAlert: r.BaseAlert,
		K: k, Fields: stats.InputFields, Omitted: stats.OmittedFields,
		RequestTrees: r.RequestTrees, ValueTrees: r.ValueTrees, Scored: r.ScoredValues,
		ReviewTrees: r.ReviewTrees, ReviewFields: r.ReviewFields, Outcome: r.Outcome, Resolution: r.Resolution,
		ReviewReasons: r.ReviewReasons(),
		Evidence:      evidence{r.Attribution.Source, r.Attribution.Index, r.Attribution.Location, e.Kind, uint8(e.Track)},
	}
	issues := r.Regions.CoverageIssues()
	out.Issues = uint32(issues)
	// Describe the observed wire image. A length mismatch can also be a
	// truncated capture. Unsupported encodings, malformed application data
	// and local resource limits alone do not establish an HTTP violation.
	const wire = secvec.HTTPMalformedHeader | secvec.HTTPFramingConflict |
		secvec.HTTPBodyLengthMismatch | secvec.HTTPChunkFraming
	out.Protocol = issues&wire != 0
	out.Incomplete, out.Review, out.PayloadBytes = r.Incomplete, r.Review, stats.PayloadBytes
	// Closed-service replay runs the full attack path in the same pass.
	out.Alert = r.Alert
	if s.kept == nil {
		s.kept = make([]field, 0, k)
	}
	clear(s.kept)
	s.kept = s.kept[:0]
	for _, region := range r.Regions.Fields {
		s.kept = append(s.kept, s.field(region.Index))
	}
	out.Retained = s.kept
	if s.o.all {
		if s.all == nil {
			s.all = make([]field, 0, len(trace))
		}
		clear(s.all)
		s.all = s.all[:0]
		for i := range trace {
			s.all = append(s.all, s.field(i))
		}
		out.Candidates = &s.all
	}
	return s.enc.Encode(&out)
}
