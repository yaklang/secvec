package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

// RiskSource identifies the quantity on which thresholds operate. Cuts
// are specific to a source and model version. None of these quantities
// includes a deployment prior. An empty source means no usable score.
type RiskSource string

const (
	PayloadEvidenceRisk RiskSource = "payload_evidence" // final document evidence strength
	PayloadRankingRisk  RiskSource = "payload_ranking"  // optional winner forest, sigmoid of its margin
	PayloadViewRisk     RiskSource = "payload_views"    // conditional ranking of whole-value interpretations
	PayloadSemanticRisk RiskSource = "payload_semantic" // structure and lexical agreement across readings
	HTTPRequestRisk     RiskSource = "http_request"     // pooled request forest before contextual resolution
	HTTPJointRisk       RiskSource = "http_joint"       // native ordering with conditional field support
)

// DetectionCoverage refers to the captured input and the main detector.
// PayloadBytes counts submitted payload bytes, including decoded fields.
// Deselected fields participated in selection and may contribute global
// evidence. Omitted fields have no vector. Syntax has separate limits.
type DetectionCoverage struct {
	Complete               bool          `json:"complete"`
	InputBytes             int           `json:"input_bytes"`
	PayloadBytes           int           `json:"payload_bytes"`
	Segments               int           `json:"segments,omitempty"`
	Fields                 int           `json:"fields,omitempty"`
	Selected               int           `json:"selected,omitempty"`
	Deselected             int           `json:"deselected,omitempty"`
	Omitted                int           `json:"omitted,omitempty"`
	Issues                 HTTPScanIssue `json:"issues,omitempty"`
	UnsupportedRequestLine bool          `json:"unsupported_request_line,omitempty"`
}

// DetectionField refers exclusively to the attributed field. Rank is
// one-based or zero if the field did not survive selection. A missing
// attribution is never filled from the top-ranked candidate.
type DetectionField struct {
	Index     int           `json:"index"`
	Location  ParamLocation `json:"location"`
	Component string        `json:"component"`
	Container string        `json:"container"`
	Position  string        `json:"position,omitempty"`
	Role      HTTPParamRole `json:"role"`
	Rank      int           `json:"rank"`
	Layers    uint8         `json:"layers"`
}

// DetectionEvidence uses original, half-open byte coordinates. End <=
// Start means no proven wire interval. Localized denotes a matched chain
// or a bounded expression anchored in one field.
// Otherwise the range covers a whole field or segment, never a guessed
// subexpression. Decoded describes the evidence, not the range.
type DetectionEvidence struct {
	Start     int             `json:"start"`
	End       int             `json:"end"`
	Localized bool            `json:"localized"`
	Decoded   bool            `json:"decoded"`
	Chain     string          `json:"chain,omitempty"`
	Segment   int             `json:"segment,omitempty"`
	Field     *DetectionField `json:"field,omitempty"`
}

// DetectionSyntax summarizes the primary syntax track of the winning
// segment or attributed field. The track can differ from the decision's
// evidence. A syntax match alone does not imply a security classification.
type DetectionSyntax struct {
	Track           StructureTrack       `json:"track"`
	Languages       ragel.SyntaxLanguage `json:"languages"`
	Alternatives    ragel.SyntaxLanguage `json:"alternatives"`
	Status          ragel.SyntaxStatus   `json:"status"`
	Bytes           uint64               `json:"bytes"`
	Processed       uint32               `json:"processed"`
	Limited         bool                 `json:"limited"`
	FieldHypothesis bool                 `json:"field_hypothesis"`
}

func detectionSyntax(p *StructureProjection) DetectionSyntax {
	t := &p.Tracks[p.Primary]
	return DetectionSyntax{Track: p.Primary, Languages: t.Languages, Alternatives: t.Alternatives, Status: t.Status, Bytes: t.Bytes, Processed: t.Processed, Limited: p.Limited(), FieldHypothesis: p.FieldIsHypothesis()}
}

// DetectionUncertainty flags can coexist. Context and family uncertainty
// describe an attribution, independently of input completeness.
type DetectionUncertainty uint16

const (
	UnverifiedCapture DetectionUncertainty = 1 << iota
	IncompleteDetection
	PendingReview
	UnknownFamily
	AmbiguousContext
	LimitedSyntax
	MissingScore
	// RequiresFieldContext forbids converting an isolated literal into
	// a blocking decision, including under an explicit score policy.
	RequiresFieldContext
	// ConfusableFieldName marks a visual conflict between distinct
	// spellings. It never establishes duplicate key identity.
	ConfusableFieldName
)

// ClassConfidence refers only to the winning segment's classifier label.
// Contextual detection can choose a different family or no family.
type ClassConfidence struct {
	Label string  `json:"label"`
	Score float32 `json:"score"`
}

// DetectionResult is detached from the input and workspace. Alert and
// Review are original decisions, before applying a caller's thresholds.
// AttackProbability stays nil unless an independently calibrated estimate
// exists. The built-in adapters supply no such estimate. Confidence is
// absent for detectors without a class confidence. Neither field is used
// to infer risk. PolicyViolation contains HTTPContextFlags, separate from
// protocol anomalies and evidence of an attack.
type DetectionResult struct {
	RiskScore         float64                `json:"risk_score"`
	RiskSource        RiskSource             `json:"risk_source"`
	AttackProbability *float64               `json:"attack_probability,omitempty"`
	Confidence        *ClassConfidence       `json:"confidence,omitempty"`
	Family            string                 `json:"family,omitempty"`
	Attribution       string                 `json:"attribution,omitempty"`
	Evidence          DetectionEvidence      `json:"evidence"`
	Syntax            *DetectionSyntax       `json:"syntax,omitempty"`
	Coverage          DetectionCoverage      `json:"coverage"`
	Uncertainty       DetectionUncertainty   `json:"uncertainty"`
	Alert             bool                   `json:"alert"`
	Review            bool                   `json:"review"`
	ProtocolAnomaly   bool                   `json:"protocol_anomaly"`
	PolicyViolation   uint16                 `json:"policy_violation"`
	SerializedContent SerializedContentFlags `json:"serialized_content,omitempty"`
}

// HasSerializedContent reports whether format-verified serialized data (such as Java
// 0xACED0005, Pickle, Ruby Marshal, PHP serialize, .NET, or polymorphic JSON/XML)
// was observed, even when no dangerous gadget chain triggered an Alert.
func (r DetectionResult) HasSerializedContent() bool {
	return r.SerializedContent != 0
}

// SerializedFormats returns stable format identifiers for any serialized content observed.
func (r DetectionResult) SerializedFormats() []string {
	return r.SerializedContent.Formats()
}

func (r *DetectionResult) summarize() {
	if !r.Coverage.Complete {
		r.Uncertainty |= IncompleteDetection
	}
	if r.Review {
		r.Uncertainty |= PendingReview
	}
	if (r.Alert || r.Review) && r.Family == "" {
		r.Uncertainty |= UnknownFamily
	}
	if r.RiskSource == "" {
		r.Uncertainty |= MissingScore
	}
	if r.Syntax != nil {
		if r.Syntax.Limited {
			r.Uncertainty |= LimitedSyntax
		}
		if r.Syntax.FieldHypothesis || r.Syntax.Alternatives != 0 {
			r.Uncertainty |= AmbiguousContext
		}
	}
}

// DetectionPolicy is advisory. Its zero value preserves native alerts
// on complete inputs, reviews unresolved or incomplete observations
// and disables blocking. To threshold a ranking, choose a
// matching Source and a positive AlertAt. ReviewAt and BlockAt are
// optional. Zero disables that band. Threshold comparisons include ties.
// Calibrate the cuts on a representative, disjoint reference population.
type DetectionPolicy struct {
	Source   RiskSource `json:"source"`
	ReviewAt float64    `json:"review_at"`
	AlertAt  float64    `json:"alert_at"`
	BlockAt  float64    `json:"block_at"`
}

func (p DetectionPolicy) Validate() error {
	if p == (DetectionPolicy{}) {
		return nil
	}
	valid := p.Source == PayloadEvidenceRisk || p.Source == PayloadRankingRisk || p.Source == PayloadViewRisk ||
		p.Source == PayloadSemanticRisk || p.Source == HTTPRequestRisk || p.Source == HTTPJointRisk
	if !valid || !(p.AlertAt > 0 && p.AlertAt <= 1 && p.ReviewAt >= 0 && p.ReviewAt <= p.AlertAt &&
		(p.BlockAt == 0 || p.BlockAt >= p.AlertAt && p.BlockAt <= 1)) {
		return errors.New("secvec: invalid risk source or threshold order")
	}
	return nil
}

// Recommendation applies to this observation only. Block implies Alert.
// Review is exclusive of both. No recommendation changes traffic.
type Recommendation struct {
	Alert  bool `json:"alert"`
	Review bool `json:"review"`
	Block  bool `json:"block"`
}

// Recommend keeps unknown coverage and unresolved reviews visible.
// An invalid configuration returns an error and a review recommendation.
// An explicit score policy reclassifies complete decisions, so it can
// differ from Alert in either direction, especially for HTTPRequestRisk.
// A partial optional rank is never used to authorize a decision.
func (r DetectionResult) Recommend(p DetectionPolicy) (Recommendation, error) {
	review := Recommendation{Review: true}
	if err := p.Validate(); err != nil {
		return review, err
	}
	if !r.Coverage.Complete || r.Review || r.Coverage.Issues != 0 || r.Coverage.UnsupportedRequestLine ||
		r.Uncertainty&(IncompleteDetection|UnverifiedCapture|PendingReview) != 0 {
		return review, nil
	}
	if p == (DetectionPolicy{}) {
		return Recommendation{Alert: r.Alert}, nil
	}
	if p.Source != r.RiskSource || r.Uncertainty&MissingScore != 0 || !(r.RiskScore >= 0 && r.RiskScore <= 1) {
		return review, errors.New("secvec: missing or incompatible risk score")
	}
	if r.Uncertainty&RequiresFieldContext != 0 && p.BlockAt > 0 && r.RiskScore >= p.BlockAt {
		return review, nil
	}
	if p.Source == PayloadRankingRisk && r.Uncertainty&LimitedSyntax != 0 {
		return review, nil
	}
	hit := r.RiskScore >= p.AlertAt
	return Recommendation{
		Alert:  hit,
		Review: !hit && p.ReviewAt > 0 && r.RiskScore >= p.ReviewAt,
		Block:  hit && p.BlockAt > 0 && r.RiskScore >= p.BlockAt,
	}, nil
}

func (r DetectionResult) ShouldAlert(p DetectionPolicy) bool { v, _ := r.Recommend(p); return v.Alert }
func (r DetectionResult) ShouldReview(p DetectionPolicy) bool {
	v, _ := r.Recommend(p)
	return v.Review
}
func (r DetectionResult) ShouldBlock(p DetectionPolicy) bool { v, _ := r.Recommend(p); return v.Block }

// DetectionSyntax snapshots the primary syntax evidence without retaining
// the projection. A nil projection or invalid track has no evidence.
func (p *StructureProjection) DetectionSyntax() DetectionSyntax {
	if p == nil || uint(p.Primary) >= uint(len(p.Tracks)) {
		return DetectionSyntax{}
	}
	return detectionSyntax(p)
}
