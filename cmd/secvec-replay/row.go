//go:build minirehs_regions

package main

import (
	"encoding/json"

	"github.com/yaklang/minirehs/ragel"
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
	Rank             *secvec.PayloadRank  `json:"payload_rank,omitempty"`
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
	Spans       []segmentSyntax       `json:"segment_spans,omitempty"`
	Evidence    []secvec.PayloadMatch `json:"evidence"`
}

// Span is the complete interval submitted to the lexical scanner. Processed
// is the separate, optional grammar budget actually consumed in each view.
// A raw observer stopped by its token limit may have seen a partial token.
type segmentSyntax struct {
	Relations *secvec.SQLRelationProjection   `json:"sql_relations,omitempty"`
	HTML      *secvec.HTMLAttributeProjection `json:"html_attributes,omitempty"`
	Resources *secvec.ResourceProjection      `json:"resources,omitempty"`
	Span      [2]int                          `json:"span"`
	Languages [4]uint8                        `json:"languages"`
	Processed [4]uint32                       `json:"processed"`
	Primary   secvec.StructureTrack           `json:"primary"`
	Limited   bool                            `json:"limited"`
	Requests  []requestSyntax                 `json:"requests,omitempty"`
	Origins   *syntaxOrigins                  `json:"origins,omitempty"`
	Inner     *innerSyntax                    `json:"inner,omitempty"`
}

// Keep the lexical scanner's coordinates separate from both the derived
// track and the original HTTP request. Clients can compose the raw span
// with a segment's start or the source map returned for a field.
type syntaxOrigins struct {
	Base64Boundary uint16          `json:"base64_boundary,omitempty"`
	Base64Repeated bool            `json:"base64_repeated,omitempty"`
	Events         [4]uint32       `json:"events"`
	Anchors        []anchor        `json:"anchors"`
	Flow           *sqlFlow        `json:"sql_flow,omitempty"`
	Comparisons    *sqlComparisons `json:"sql_comparisons,omitempty"`
}

type sqlComparisons struct {
	Schema string                     `json:"schema"`
	View   secvec.StructureTrack      `json:"view"`
	Vector secvec.SQLComparisonVector `json:"vector"`
	Tracks []sqlPairCounts            `json:"tracks"`
}

type sqlPairCounts struct {
	Track            secvec.StructureTrack `json:"track"`
	Status           uint16                `json:"status"`
	ColumnValues     uint16                `json:"column_values"`
	ColumnPairs      uint16                `json:"column_pairs"`
	ColumnParameters uint16                `json:"column_parameters"`
	ColumnCalls      uint16                `json:"column_calls"`
	CallValues       uint16                `json:"call_values"`
	LiteralPairs     uint16                `json:"literal_pairs"`
	Scoped           uint16                `json:"scoped"`
	Linked           uint16                `json:"linked"`
}

// SQL observations are per-track totals. No examples are synthesized
// when a token interval has fallen outside the retained anchors.
type sqlFlow struct {
	Schema string                `json:"schema"`
	View   secvec.StructureTrack `json:"view"`
	Vector secvec.SQLFlowVector  `json:"vector"`
	Tracks []sqlCalls            `json:"tracks"`
}

type sqlCalls struct {
	Track               secvec.StructureTrack `json:"track"`
	Status              uint16                `json:"status"`
	Calls               uint16                `json:"calls"`
	Arguments           uint16                `json:"arguments"`
	ColumnArguments     uint16                `json:"column_arguments"`
	ColumnCalls         uint16                `json:"column_calls"`
	ProjectedCalls      uint16                `json:"projected_calls"`
	Computations        uint16                `json:"computations"`
	SourcedComputations uint16                `json:"sourced_computations"`
}

type anchor struct {
	Track    secvec.StructureTrack `json:"track"`
	Language uint8                 `json:"language"`
	Role     uint8                 `json:"role"`
	Depth    uint8                 `json:"depth"`
	Span     [2]uint32             `json:"span"`
	Raw      *[2]uint32            `json:"raw,omitempty"`
}

func origins(p *secvec.StructureProjection) *syntaxOrigins {
	o := &syntaxOrigins{Base64Boundary: p.Base64Boundary, Base64Repeated: p.Base64Repeated}
	n := 0
	for i := range p.Tracks {
		o.Events[i] = p.Tracks[i].Events
		n += int(p.Tracks[i].Retained)
	}
	o.Anchors = make([]anchor, 0, n)
	for i := range p.Tracks {
		t := &p.Tracks[i]
		if q := &t.SQL; q.Calls != 0 {
			if o.Flow == nil {
				o.Flow = &sqlFlow{Schema: secvec.SQLFlowVersion, View: p.FieldView(), Vector: p.SQLFlow()}
			}
			o.Flow.Tracks = append(o.Flow.Tracks, sqlCalls{
				Track: secvec.StructureTrack(i), Status: uint16(q.Status), Calls: q.Calls, Arguments: q.Arguments,
				ColumnArguments: q.Flow.ColumnArguments, ColumnCalls: q.Flow.ColumnCalls, ProjectedCalls: q.Flow.ProjectedCalls,
				Computations: q.Flow.Computations, SourcedComputations: q.Flow.SourcedComputations,
			})
		}
		if c := t.SQL.Pairs; c != (ragel.SQLComparisonFlow{}) {
			if o.Comparisons == nil {
				o.Comparisons = &sqlComparisons{Schema: secvec.SQLComparisonVersion, View: p.FieldView(), Vector: p.SQLComparisons()}
			}
			o.Comparisons.Tracks = append(o.Comparisons.Tracks, sqlPairCounts{
				Track: secvec.StructureTrack(i), Status: uint16(t.SQL.Status),
				ColumnValues: c.ColumnValues, ColumnPairs: c.ColumnPairs, ColumnParameters: c.ColumnParameters,
				ColumnCalls: c.ColumnCalls, CallValues: c.CallValues, LiteralPairs: c.LiteralPairs,
				Scoped: c.Scoped, Linked: c.Linked,
			})
		}
		for _, a := range t.Evidence[:t.Retained] {
			e := a.Event
			v := anchor{Track: secvec.StructureTrack(i), Role: uint8(e.Role), Language: uint8(e.Language), Depth: e.Depth, Span: [2]uint32{e.From, e.To}}
			if a.RawFrom < a.RawTo {
				v.Raw = &[2]uint32{a.RawFrom, a.RawTo}
			}
			o.Anchors = append(o.Anchors, v)
		}
	}
	return o
}

// Offsets are local to Track. Never mix a normalized body offset with
// a raw wire position, even if both views recognized a request head.
type requestSyntax struct {
	Track      secvec.StructureTrack `json:"track"`
	LineEnd    uint32                `json:"line_end"`
	HeadEnd    uint32                `json:"head_end"`
	Fields     uint16                `json:"fields"`
	HeadTokens uint16                `json:"head_tokens"`
	HeadEvents uint32                `json:"head_events"`
	Head       scopeSyntax           `json:"head"`
	Body       scopeSyntax           `json:"body"`
}

type scopeSyntax struct {
	Languages    uint8  `json:"languages"`
	Alternatives uint8  `json:"alternatives"`
	Status       uint16 `json:"status"`
	Depth        uint8  `json:"depth"`
}

func appendRequest(dst []requestSyntax, i int, t secvec.TrackStructure) []requestSyntax {
	h := t.Request
	if h.HeadEnd == 0 {
		return dst
	}
	return append(dst, requestSyntax{
		Track: secvec.StructureTrack(i), LineEnd: h.LineEnd, HeadEnd: h.HeadEnd, Fields: h.Fields, HeadTokens: h.HeadTokens, HeadEvents: h.HeadEvents,
		Head: scopeSyntax{uint8(h.Head.Languages), uint8(h.Head.Alternatives), uint16(h.Head.Status), h.Head.Depth},
		Body: scopeSyntax{uint8(h.Body.Languages), uint8(h.Body.Alternatives), uint16(h.Body.Status), h.Body.Depth},
	})
}

func (r *payloadRow) observe(s secvec.PayloadStructure, withOrigins bool) {
	p := &s.Structure
	v := segmentSyntax{Span: [2]int{s.Offset, s.Offset + s.Length}, Primary: p.Primary, Limited: p.Limited()}
	v.Inner = describeInner(&p.Inner, withOrigins)
	if h := p.HTMLAttributes; h.Retained != 0 || h.Unfinished != 0 {
		v.HTML = &h
	}
	if u := p.ResourceLinks; u.Retained != 0 || u.Unfinished != 0 {
		v.Resources = &u
	}
	if p.SQLRelations.Retained > 0 || p.SQLRelations.Omitted != 0 {
		q := p.SQLRelations
		v.Relations = &q
	}
	if withOrigins {
		v.Origins = origins(p)
	}
	for i, t := range p.Tracks {
		v.Languages[i], v.Processed[i] = uint8(t.Languages), t.Processed
		v.Requests = appendRequest(v.Requests, i, t)
	}
	r.Spans = append(r.Spans, v)
}

type field struct {
	Syntax           *fieldSyntax         `json:"syntax,omitempty"`
	ArgumentEncoding uint8                `json:"argument_encoding,omitempty"`
	ArgumentChanges  uint32               `json:"argument_changes,omitempty"`
	Component        string               `json:"component"`
	Index            int                  `json:"index"`
	Location         secvec.ParamLocation `json:"location"`
	Name             *string              `json:"name,omitempty"`
	Occurrence       int                  `json:"occurrence"`
	Rank             int                  `json:"rank"`
	RankScore        float32              `json:"rank_score"`
	Risk             float32              `json:"risk"`
	Bytes            int                  `json:"bytes"`
	Layers           uint8                `json:"layers"`
	FormPlus         bool                 `json:"form_plus,omitempty"`
	Unfolded         bool                 `json:"unfolded,omitempty"`
	InferredPlus     bool                 `json:"inferred_plus,omitempty"`
	NormalizedBytes  int                  `json:"normalized_bytes,omitempty"`
	Container        string               `json:"container"`
	PositionRole     string               `json:"position_role,omitempty"`
	Broken           bool                 `json:"broken"`
	Truncated        bool                 `json:"truncated"`
	Span             *[2]int              `json:"wire_span,omitempty"`
	EntitySpan       *[2]int              `json:"entity_span,omitempty"`
}

type bodyMapping struct {
	BodyStart       int  `json:"body_start"`
	EntityBytes     int  `json:"entity_bytes"`
	Dechunked       bool `json:"dechunked,omitempty"`
	Inflated        bool `json:"inflated,omitempty"`
	Transcoded      bool `json:"transcoded,omitempty"`
	Base64JSONBytes int  `json:"base64_json_bytes,omitempty"`
	TrustedContent  bool `json:"trusted_content,omitempty"`
	Limited         bool `json:"chunk_map_limited,omitempty"`
	// Each tuple is (request offset, transfer-decoded offset, byte length).
	Chunks [][3]int `json:"chunks,omitempty"`
}

type evidence struct {
	Source   secvec.HTTPAlertSource `json:"source"`
	Index    int                    `json:"index"`
	Location secvec.ParamLocation   `json:"location"`
	Kind     secvec.HTTPBehavior    `json:"kind"`
	Track    uint8                  `json:"track"`
}

type httpRow struct {
	FieldRank *secvec.HTTPFieldRanking   `json:"field_rank,omitempty"`
	Probe     *probeRow                  `json:"selection_probe,omitempty"`
	Structure *secvec.HTTPStructureStats `json:"structure,omitempty"`
	Inner     *secvec.HTTPInnerStats     `json:"inner,omitempty"`
	Source    *bodyMapping               `json:"source_map,omitempty"`
	record
	Policy           secvec.HTTPContextFlags  `json:"policy_violation"`
	Protocol         bool                     `json:"protocol_anomaly"`
	UnfoldedHeaders  int                      `json:"unfolded_headers,omitempty"`
	JSONRecordBreaks int                      `json:"json_record_breaks,omitempty"`
	JSONSingleQuoted int                      `json:"json_single_quoted,omitempty"`
	JSONBareKeys     int                      `json:"json_bare_keys,omitempty"`
	Base64JSONBytes  int                      `json:"base64_json_bytes,omitempty"`
	UnfoldedBytes    int                      `json:"unfolded_bytes,omitempty"`
	Signals          secvec.HTTPContextFlags  `json:"signals"`
	BaseAlert        bool                     `json:"base_alert"`
	Fields           int                      `json:"fields"`
	Omitted          int                      `json:"omitted"`
	K                int                      `json:"k"`
	RequestTrees     int                      `json:"request_trees"`
	ValueTrees       int                      `json:"value_trees"`
	Scored           int                      `json:"scored_values"`
	ReviewTrees      int                      `json:"review_trees"`
	ReviewFields     int                      `json:"review_fields"`
	Outcome          secvec.HTTPReviewOutcome `json:"outcome"`
	ReviewReasons    secvec.HTTPReviewReason  `json:"review_reasons,omitempty"`
	Resolution       secvec.HTTPResolution    `json:"resolution"`
	Evidence         evidence                 `json:"evidence"`
	Retained         []field                  `json:"retained"`
	Candidates       *[]field                 `json:"candidates,omitempty"`
}

type httpStream struct {
	ranker       *secvec.HTTPFieldRankModel
	joint        *secvec.HTTPJointRankModel
	semantic     *secvec.HTTPSemanticRankModel
	semanticWork *secvec.HTTPSemanticWorkspace
	probeModel   *secvec.HTTPMultiModel
	probe        probeRow
	observed     map[int]fieldSyntax
	o            options
	d            *secvec.HTTPDetector
	profile      *secvec.HTTPProfile
	w            secvec.HTTPRegionWorkspace
	trace        []secvec.HTTPFieldTrace
	spans        []secvec.HTTPFieldSpan
	mapping      secvec.HTTPSourceMap
	enc          *json.Encoder
	kept, all    []field
}

// Leaf ranges are relative to the scanned field. A missing wire span
// means that they cannot be projected onto a raw HTTP request.
type fieldSyntax struct {
	Relations  *secvec.SQLRelationProjection   `json:"sql_relations,omitempty"`
	HTML       *secvec.HTMLAttributeProjection `json:"html_attributes,omitempty"`
	Resources  *secvec.ResourceProjection      `json:"resources,omitempty"`
	XMLContent *ragel.XMLContentSet            `json:"xml_content,omitempty"`
	Languages  [4]uint8                        `json:"languages"`
	Processed  [4]uint32                       `json:"processed"`
	Primary    secvec.StructureTrack           `json:"primary"`
	Limited    bool                            `json:"limited"`
	FieldError bool                            `json:"field_error,omitempty"`
	LeafCount  uint16                          `json:"leaf_count,omitempty"`
	FieldView  secvec.StructureTrack           `json:"field_view,omitempty"`
	Leaves     [][2]uint32                     `json:"leaves,omitempty"`
	Requests   []requestSyntax                 `json:"requests,omitempty"`
	Origins    *syntaxOrigins                  `json:"origins,omitempty"`
	Inner      *innerSyntax                    `json:"inner,omitempty"`
}

func (s *httpStream) observe(i int, p secvec.StructureProjection) {
	a := fieldSyntax{Primary: p.Primary, Limited: p.Limited(), FieldError: p.FieldErrorAt >= 0, LeafCount: p.LeafCount, FieldView: p.FieldView()}
	a.Inner = describeInner(&p.Inner, s.o.origins)
	if h := p.HTMLAttributes; h.Retained != 0 || h.Unfinished != 0 {
		a.HTML = &h
	}
	if u := p.ResourceLinks; u.Retained != 0 || u.Unfinished != 0 {
		a.Resources = &u
	}
	if p.SQLRelations.Retained > 0 || p.SQLRelations.Omitted != 0 {
		q := p.SQLRelations
		a.Relations = &q
	}
	if p.XMLContent.Count != 0 {
		x := p.XMLContent
		a.XMLContent = &x
	}
	if s.o.origins {
		a.Origins = origins(&p)
	}
	for j, t := range p.Tracks {
		a.Languages[j] = uint8(t.Languages)
		a.Processed[j] = t.Processed
		a.Requests = appendRequest(a.Requests, j, t)
	}
	a.Leaves = append(a.Leaves, p.LeafBody[:min(int(p.LeafCount), len(p.LeafBody))]...)
	s.observed[i] = a
}

func (s *httpStream) field(i int) field {
	f := &s.trace[i]
	r := field{
		Component: f.Component, Index: i, Location: f.Location, Occurrence: f.Occurrence,
		Rank: f.Rank, RankScore: f.RankScore, Risk: f.Risk,
		Bytes: f.Bytes, Layers: f.Layers, Container: f.Container, PositionRole: f.PositionRole,
		FormPlus: f.FormPlus, Unfolded: f.Unfolded, InferredPlus: f.InferredPlus, NormalizedBytes: f.NormalizedBytes,
		Broken: f.Broken, Truncated: f.Truncated,
	}
	if s.o.names {
		r.Name = &f.Name
	}
	if x, ok := s.observed[i]; ok {
		r.Syntax = &x
	}
	var wire secvec.HTTPFieldSpan
	if s.o.sourceMap {
		x := s.mapping.Fields[i]
		wire = x.Wire
		r.ArgumentEncoding, r.ArgumentChanges = uint8(x.ArgumentEncoding), x.ArgumentChanges
		if b := x.Entity; b.End > b.Start {
			r.EntitySpan = &[2]int{b.Start, b.End}
		}
	} else if s.o.spans {
		wire = s.spans[i]
	}
	if wire.End > wire.Start {
		r.Span = &[2]int{wire.Start, wire.End}
	}
	return r
}

func (s *httpStream) row(f offline.Frame) error {
	clear(s.observed)
	// A complete zero-length frame is a missing observation. Preserve
	// its position in paired results and never count it as a pass.
	if len(f.Raw) == 0 {
		out := httpRow{record: s.o.record(f), Retained: []field{}, Outcome: secvec.HTTPReviewProtected}
		out.Incomplete, out.Review, out.Issues = true, true, uint32(secvec.HTTPInputMissing)
		if s.ranker != nil {
			out.FieldRank = &secvec.HTTPFieldRanking{}
		}
		out.ReviewReasons = secvec.ReviewCoverageIncomplete | secvec.ReviewInputMissing
		if s.o.all {
			out.Candidates = &[]field{}
		}
		return s.enc.Encode(&out)
	}
	var r secvec.HTTPDetection
	var trace []secvec.HTTPFieldTrace
	var err error
	if s.o.sourceMap {
		r, trace, err = s.d.DetectSourceTraceInto(f.Raw, s.o.cfg, s.profile, &s.w, s.trace, &s.mapping)
	} else if s.o.spans {
		r, trace, s.spans, err = s.d.DetectSpanTraceInto(f.Raw, s.o.cfg, s.profile, &s.w, s.trace, s.spans)
	} else {
		r, trace, err = s.d.DetectTraceInto(f.Raw, s.o.cfg, s.profile, &s.w, s.trace)
	}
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
	if s.ranker != nil {
		ranking, err := s.ranker.RankSelected(&s.w, nil)
		if err != nil {
			return err
		}
		out.FieldRank = &ranking
	}
	if s.probeModel != nil {
		out.Probe = &s.probe
	}
	if s.o.sourceMap {
		m := &s.mapping
		out.Source = &bodyMapping{
			BodyStart: m.BodyStart, EntityBytes: m.EntityBytes, Dechunked: m.Dechunked,
			Inflated: m.Inflated, Transcoded: m.Transcoded, TrustedContent: m.TrustedContent, Limited: m.ChunkMapLimited,
			Base64JSONBytes: m.Base64JSONBytes,
		}
		for _, c := range m.Chunks {
			out.Source.Chunks = append(out.Source.Chunks, [3]int{c.WireStart, c.TransferStart, c.Bytes})
		}
	}
	if s.observed != nil {
		_, a := s.w.StructureSummary()
		out.Structure = &a
		if s.o.limits.InnerLanguages != 0 {
			_, x := s.w.InnerSummary()
			out.Inner = &x
		}
	}
	out.Issues = uint32(issues)
	out.UnfoldedHeaders, out.UnfoldedBytes = stats.UnfoldedHeaders, stats.UnfoldedBytes
	out.JSONRecordBreaks = stats.JSONRecordBreaks
	out.JSONSingleQuoted, out.JSONBareKeys = stats.JSONSingleQuoted, stats.JSONBareKeys
	out.Base64JSONBytes = stats.Base64JSONBytes
	out.Protocol = stats.ProtocolAnomaly()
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
