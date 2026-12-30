package secvec

import (
	"math"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// StructuralVector is an independent projection of a single lane. The
// prefixes of width 16, 32 and 64 are separate ablation candidates. No
// coordinate of a legacy embedding is overwritten. All entries are
// bounded to [0,1]. Language recognition alone is not a risk score.
type StructuralVector [128]float32

const StructuralVersion = "secvec.structure.v1"

// StructuralFeatureNames returns a detached, ordered schema for exporters.
func StructuralFeatureNames() [128]string {
	return [128]string{
		"sql", "html", "javascript", "css", "xml", "json", "complete", "partial",
		"ambiguous", "error", "limited", "token_coverage", "depth", "node_density", "parent_fraction", "role_changes",
		"sql_keywords", "sql_projections", "sql_clauses", "sql_linked", "sql_comparisons", "sql_boolean", "sql_qualified", "sql_calls",
		"sql_comments", "sql_literals", "sql_recovery", "js_calls", "js_members", "js_statements", "js_assignments", "js_templates",
		"tags", "elements", "attributes", "quoted_attributes", "entities", "script_attributes", "script_elements", "embedded_bytes",
		"style_declarations", "style_functions", "style_embedded", "json_objects", "json_arrays", "json_pairs", "json_escapes", "json_unicode",
		"largest_node", "mean_node_width", "sibling_fraction", "mean_node_gap", "sd_node_gap", "max_node_gap", "parent_lead", "parent_trail",
		"first_token", "last_token", "mean_token_distance", "sd_token_gap", "max_token_gap", "sql_continuity", "js_continuity", "tag_density",
		"words", "numbers", "separators", "line_breaks", "quotes", "comments", "expressions", "operators",
		"js_keywords", "js_methods", "js_writes", "js_substitutions", "js_pairs", "js_escapes", "js_recovery", "js_embedded",
		"sql_anchor_distance", "sql_anchor_gap_sd", "js_anchor_distance", "js_anchor_gap_sd",
		"tag_distance", "tag_gap_sd", "property_distance", "property_gap_sd",
		"key_distance", "key_gap_sd", "sql_statements", "sql_casts", "sql_aliases", "sql_groups", "sql_lists", "sql_terminators",
		"raw_languages", "field_languages", "normalized_languages", "base64_languages",
		"new_field_language", "lost_field_language", "new_normalized_language", "lost_normalized_language",
		"token_delta", "role_delta", "length_delta", "depth_delta", "normalized_recovery", "field_error", "escape_density", "map_limit",
		"loc_path", "loc_query", "loc_body", "loc_header", "loc_cookie", "name_only", "joint_pair", "filename",
		"form", "json_container", "multipart", "rpc", "opaque", "container_depth", "container_issue", "form_plus",
	}
}

// StructureTrack identifies a coordinate space. Deep normalization can
// remove quoting or change capitalization. Keep the interpretation used
// for local geometry separate from the per-stage diagnostics.
type StructureTrack uint8

const (
	StructureRaw StructureTrack = iota
	StructureField
	StructureNormalized
	StructureBase64
	structureTracks
)

// StructureEvidence is one retained syntax event. Event offsets are local
// to its track. [RawFrom, RawTo) refers to the enclosing payload segment
// or scanned HTTP field. An empty interval has no proven source, for
// example when the event crosses two separate Base64 candidates.
type StructureEvidence struct {
	Event          ragel.SyntaxEvent
	RawFrom, RawTo uint32
}

type TrackStructure struct {
	Bytes                   uint64
	Processed               uint32
	Tokens                  uint16
	Status                  ragel.SyntaxStatus
	Languages, Alternatives ragel.SyntaxLanguage
	Depth                   uint8
	Present                 bool
	SQL                     SQLTrack
	// If the observation contains a complete request-shaped prefix,
	// retain the head and body claims in this track's coordinates.
	Request ragel.RequestHint
	// Only Evidence[:Retained] is populated. Events counts all observed
	// events. Missing examples cannot establish absence of a role.
	Events   uint32
	Retained uint8
	Evidence [ragel.MaxSyntaxEvidence]StructureEvidence
}

// StructureProjection contains no input bytes. Leaf intervals refer
// to the raw field, never directly to the enclosing request. Projection
// limits describe optional syntax coverage independently of the verdict.
type StructureProjection struct {
	Vector               StructuralVector
	Tracks               [structureTracks]TrackStructure
	Primary              StructureTrack
	FieldEncoding        ragel.FieldEncoding
	FieldErrorAt         int // -1 when no error was reported
	FieldChanges, Mapped uint32
	MapLimited           bool
	// A nonzero Base64Boundary identifies a synthetic space in the
	// Base64 track. Base64Repeated marks two views of the same bytes.
	// A joined track is not a single source for a syntax relation.
	Base64Boundary uint16
	Base64Repeated bool
	LeafCount      uint16
	LeafBody       [4][2]uint32
	// XMLContent has field-relative coordinates on the raw track.
	// SQLRelations and HTMLAttributes sample evidence on FieldView only.
	// These observers are independent of the legacy vector.
	XMLContent     ragel.XMLContentSet
	SQLRelations   SQLRelationProjection
	HTMLAttributes HTMLAttributeProjection
	// ResourceLinks samples the FieldView. Resources keeps separate
	// per-track statistics. Enable with SyntaxOptions.ResourceRelations.
	ResourceLinks ResourceProjection
	Resources     ResourceVector
	// Sequence is independent of the v1 coordinates. It is zero
	// unless the caller enables SyntaxOptions.Sequence.
	Sequence SequenceVector
	// Field is the declared interpretation, even when an error caused
	// FieldView to fall back to raw. Enable SyntaxOptions.FieldProfile.
	// Check FieldIsHypothesis before treating it as protocol content.
	Field FieldVector
	// Markup preserves container and sibling relations per track when
	// MarkupRelations is enabled. It does not affect track selection.
	Markup MarkupVector
	// Script separates primary and possible standalone call structure
	// per track. Enable with SyntaxOptions.JavaScriptRelations.
	Script ScriptVector
	// SQLRoles uses the same opt-in observer as SQLRelations. It
	// projects each track separately before any evidence sampling.
	SQLRoles SQLRoleVector
	// Footprint keeps the field and normalized observations separate,
	// even when the primary grammar is shared. Opt in with Footprint.
	Footprint FootprintVector
	// Inner is a separate observer. Its limits never change the
	// original projection or its coverage accounting.
	Inner InnerProjection
}

// FieldIsHypothesis identifies optional transformations selected by
// HTTP framing without an application contract. A Cookie value may be
// examined as percent-encoded either by a private argument observer or
// by explicit request. Both cases remain hypotheses, even on successful
// decoding. An explicit standalone Payload decoder is caller-specified.
func (p *StructureProjection) FieldIsHypothesis() bool {
	// The v1 location suffix spans path, query, body, header, cookie.
	return p != nil && p.Vector[116] != 0 && p.FieldEncoding != ragel.FieldIdentity
}

func (p *StructureProjection) Limited() bool {
	if p.MapLimited || p.FieldEncoding != ragel.FieldIdentity && p.FieldErrorAt >= 0 {
		return true
	}
	for i := range p.Tracks {
		if p.Tracks[i].Status.Incomplete() {
			return true
		}
	}
	return false
}

// FieldView picks a content coordinate space independently of which
// track won the syntax score. It accepts at most the configured field
// transformation and never promotes a second heuristic decoding. In
// cookies this is an application hypothesis. Consult Limited and the
// raw view as well. A limited offset map may still cover the text but
// cannot prove an arbitrary source range.
func (p *StructureProjection) FieldView() StructureTrack {
	f := &p.Tracks[StructureField]
	if f.Present && p.FieldErrorAt < 0 && p.FieldChanges != 0 &&
		!f.Status.Incomplete() && uint64(f.Processed) == f.Bytes {
		return StructureField
	}
	return StructureRaw
}

func structureCount[T ~uint16 | ~uint32 | ~uint8](n T) float32 {
	x := float32(n)
	return x / (x + 2)
}
func structureRatio(a, b float32) float32 {
	if b <= 0 || a <= 0 {
		return 0
	}
	return min(1, a/b)
}
func structureDelta(a, b float32) float32 {
	return structureRatio(max(a, b)-min(a, b), max(a, b))
}
func structureDistance(p *ragel.SyntaxPositions, size float32) (float32, float32) {
	if p.Count < 2 {
		return 0, 0
	}
	return structureRatio(float32(p.MeanDistance()), size), structureRatio(float32(math.Sqrt(p.GapVariance())), size)
}
func syntaxQuality(t *ragel.SyntaxSummary) int {
	if t == nil {
		return -1
	}
	if t.Status.Incomplete() {
		return 0
	}
	if t.Languages == 0 {
		return 1
	}
	if t.Status&ragel.SyntaxComplete == 0 {
		return 2
	}
	return 3
}

func syntaxSource(facts *ragel.SyntaxFacts, field *ragel.FieldSyntax, track StructureTrack, from, to uint32) (uint32, uint32) {
	if track == StructureField {
		a, b, ok := field.RawRange(from, to)
		if ok {
			return a, b
		}
		return 0, 0
	}
	kinds := [structureTracks]ragel.TrackKind{
		StructureRaw: ragel.TrackRaw, StructureNormalized: ragel.TrackDecoded, StructureBase64: ragel.TrackBase64,
	}
	a, b, ok := facts.TrackRawRange(kinds[track], int(from), int(to))
	if !ok {
		return 0, 0
	}
	return uint32(a), uint32(b)
}

func (dst *TrackStructure) observe(t *ragel.SyntaxSummary) {
	*dst = TrackStructure{
		Bytes: t.Bytes, Processed: t.Processed, Tokens: t.Tokens, Status: t.Status,
		Languages: t.Languages, Alternatives: t.Alternatives, Depth: t.Depth, Present: true,
		Request: t.Request, Events: t.Events, Retained: t.Retained,
		SQL: SQLTrack{Flow: t.SQL.Flow, Pairs: t.SQL.Pairs, Calls: t.SQL.Calls, Arguments: t.SQL.Arguments, Status: t.SQL.Status},
	}
}

// Optional grammar consumers share caller-owned projection memory. An
// ordinary field, a full projection and a multiple-view ranker have
// different demands. Only reserve space for active subscriptions.
type structureBuffers struct {
	retained     *coordinateFacts
	input        structureInput
	visitor      *ragel.InterpretationStorage
	alternatives *interpretationInputs
}

func (b *structureBuffers) viewStorage() *ragel.InterpretationStorage {
	if b.visitor == nil {
		b.visitor = new(ragel.InterpretationStorage)
	}
	return b.visitor
}
func (b *structureBuffers) inputs() *interpretationInputs {
	if b.alternatives == nil {
		b.alternatives = new(interpretationInputs)
	}
	return b.alternatives
}

func (w *embedWorkspace) structureBuffers() *structureBuffers {
	if w.projection == nil {
		w.projection = new(structureBuffers)
	}
	return w.projection
}

// Select the same principal track for compact inference diagnostics
// and detached exports. Preserve identity when no decoder forked.
type structureInput struct {
	summaries [structureTracks]ragel.SyntaxSummary
	mapping   ragel.FieldSyntax
}

func (b *structureInput) selectTracks(src *ragel.SyntaxFacts, extraField bool) (tracks [structureTracks]*ragel.SyntaxSummary, field *ragel.FieldSyntax, primary StructureTrack) {
	raw := src.Raw.Summary.Read(&b.summaries[StructureRaw])
	if raw == nil {
		return
	}
	tracks[StructureRaw] = raw
	tracks[StructureNormalized] = src.Decoded.Summary.Read(&b.summaries[StructureNormalized])
	tracks[StructureBase64] = src.Base64.Summary.Read(&b.summaries[StructureBase64])
	field = src.Mapping(&b.mapping, &b.summaries[StructureField])
	if field != nil {
		if src.Shared {
			field.Summary = raw
		}
		tracks[StructureField] = field.Summary
	}
	best := syntaxQuality(raw)
	for i := StructureField; i < structureTracks; i++ {
		t := tracks[i]
		if t == nil || i == StructureField && (extraField || field.ErrorAt >= 0) {
			continue
		}
		// A useful explicit transformation wins a tie. A supplemental
		// cookie interpretation must never displace a native winner.
		if q := syntaxQuality(t); q > best || i == StructureField && t != raw && q == best && q > 0 {
			primary, best = i, q
		}
	}
	return
}

// An additional cookie hypothesis is visible to FieldView. It must
// not displace the legacy winning track or change the 128 coordinates.
func (input *structureInput) projectTracks(facts *ragel.SyntaxFacts, out *StructureProjection, extraField bool) {
	*out = StructureProjection{FieldErrorAt: -1}
	tracks, field, primary := input.selectTracks(facts, extraField)
	raw := tracks[StructureRaw]
	if raw == nil {
		return
	}
	out.Primary = primary
	if field != nil {
		out.FieldEncoding, out.FieldErrorAt, out.FieldChanges, out.Mapped, out.MapLimited = field.Encoding, field.ErrorAt, field.Changes, field.Mapped, field.MapLimited
	}
	out.LeafCount, out.LeafBody = raw.Markup.LeafCount, raw.Markup.LeafBody
	if x := facts.Raw.XML.Copy(); x != nil {
		out.XMLContent = *x
	}
	if tracks[StructureBase64] != nil {
		offset, repeated := facts.Base64Boundary()
		out.Base64Boundary, out.Base64Repeated = uint16(offset), repeated
	}
	for i, t := range tracks {
		if t == nil {
			continue
		}
		dst := &out.Tracks[i]
		dst.observe(t)
		for j, event := range t.Evidence[:t.Retained] {
			a := &dst.Evidence[j]
			a.Event = event
			a.RawFrom, a.RawTo = syntaxSource(facts, field, StructureTrack(i), event.From, event.To)
		}
	}
	v := &out.Vector
	if p := facts.Profile.Copy(); p != nil {
		out.Field.project(facts, p, raw, field)
	}
	if facts.Raw.Footprint.Present() {
		out.Footprint.project(facts)
	}
	if rawSequence := facts.Raw.Sequence.Copy(); rawSequence != nil {
		out.projectSequence(facts, &tracks, rawSequence)
	}
	if a := facts.Raw.Markup.Copy(); a != nil {
		out.Markup.project(facts, &tracks, a)
	}
	if a := facts.Raw.Resources.Copy(); a != nil {
		out.projectResources(facts, field, &tracks, a)
	}
	if a := facts.Raw.Script.Copy(); a != nil {
		out.Script.project(facts, &tracks, a)
	}
	if a := facts.Raw.SQL.Copy(); a != nil {
		out.SQLRoles.project(facts, &tracks, a)
		out.projectSQLRelations(facts, field, a)
	}
	t := tracks[out.Primary]
	projectGrammar(v, t)
	if extraField {
		tracks[StructureField] = nil
	}
	projectTrackDelta(v, &tracks, out)
	if a := facts.Raw.Attributes.Copy(); a != nil {
		out.projectHTMLAttributes(facts, field, a)
	}
	if inner := facts.Raw.Inner.Copy(); inner != nil {
		out.projectInner(facts, field, inner)
	}
}

func grammarPrefix(v []float32, t *ragel.SyntaxSummary) {
	p, r := &t.Positions, &t.Relations
	n, tokens := float32(t.Processed), float32(t.Tokens)
	for i := 0; i < 6; i++ {
		v[i] = contentBit(t.Languages&(1<<i) != 0)
	}
	v[6] = contentBit(t.Status&ragel.SyntaxComplete != 0)
	v[7] = contentBit(t.Status&ragel.SyntaxPartial != 0)
	v[8] = contentBit(t.Status&ragel.SyntaxAmbiguous != 0)
	v[9] = contentBit(t.Status&ragel.SyntaxError != 0)
	v[10] = contentBit(t.Status.Incomplete())
	v[11] = structureRatio(float32(p.Covered), n)
	v[12] = structureCount(t.Depth)
	v[13] = structureRatio(float32(r.Nodes), tokens)
	v[14] = structureRatio(float32(r.Parents), float32(r.Nodes))
	v[15] = structureRatio(float32(r.RoleChanges), float32(r.Nodes))
}

func projectGrammar(v *StructuralVector, t *ragel.SyntaxSummary) {
	grammarPrefix(v[:16], t)
	grammarBody((*[96]float32)(v[:]), t)
}

// grammarBody fills coordinates 16..95. The field vector already
// contains the same 16-coordinate prefix in its last block.
func grammarBody(v *[96]float32, t *ragel.SyntaxSummary) {
	q, j, m, c, g := &t.SQL, &t.JavaScript, &t.Markup, &t.CSS, &t.JSON
	p, r := &t.Positions, &t.Relations
	n, tokens := float32(t.Processed), float32(t.Tokens)
	values := [32]uint16{q.Keywords, q.Projections, q.Clauses, q.LinkedClauses, q.Comparisons, q.BooleanLinks, q.QualifiedNames, q.Calls,
		q.Comments, q.Literals, q.Recoveries, j.Calls, j.Members, j.Statements, j.Assignments, j.Templates,
		m.Tags.Count, m.Elements, m.Attributes, m.Quoted, m.Entities, m.ScriptAttrs, m.Scripts, 0,
		c.Declarations, c.Functions, c.Embedded, g.Objects, g.Arrays, g.Pairs, g.Escapes, g.UnicodeEscapes}
	for i, x := range values {
		v[16+i] = structureCount(x)
	}
	v[39] = structureRatio(float32(m.EmbeddedBytes), n)
	v[48] = structureRatio(float32(r.MaxSpan), n)
	v[49] = structureRatio(float32(r.SpanBytes), float32(r.Nodes)*n)
	v[50] = structureRatio(float32(r.Siblings), float32(r.Nodes))
	v[51] = structureRatio(float32(r.GapBytes), float32(r.Siblings)*n)
	v[52] = structureRatio(float32(math.Sqrt(r.GapVariance())), n)
	v[53] = structureRatio(float32(r.MaxGap), n)
	v[54] = structureRatio(float32(r.ParentLead), float32(r.Parents)*n)
	v[55] = structureRatio(float32(r.ParentTrail), float32(r.Parents)*n)
	v[56] = structureRatio(float32(p.First), n)
	v[57] = structureRatio(float32(p.Last), n)
	v[58], v[59] = structureDistance(p, n)
	v[60] = structureRatio(float32(p.MaxGap), n)
	v[61] = structureRatio(float32(q.Longest), n)
	v[62] = structureRatio(float32(j.Longest), n)
	v[63] = structureRatio(float32(m.Tags.Covered), n)
	v[64] = structureRatio(float32(t.Words), tokens)
	v[65] = structureRatio(float32(t.Numbers), tokens)
	v[66] = structureRatio(float32(t.Separators), tokens)
	v[67] = structureRatio(float32(t.Newlines), tokens)
	v[68] = structureRatio(float32(q.QuotedNames)+float32(j.Strings)+float32(g.Strings)+float32(m.Quoted)+float32(c.Strings), tokens)
	v[69] = structureRatio(float32(t.Roles[ragel.RoleComment]), tokens)
	v[70] = structureRatio(float32(t.Roles[ragel.RoleExpression]), tokens)
	v[71] = structureRatio(float32(t.Roles[ragel.RoleOperator]), tokens)
	for i, x := range [...]uint16{j.Keywords, j.Methods, j.PropertyWrites, j.Substitutions, j.Pairs, j.Escapes, j.Recoveries, j.Embedded} {
		v[72+i] = structureCount(x)
	}
	for i, a := range [...]*ragel.SyntaxPositions{&q.Anchors, &j.Anchors, &m.Tags, &c.Positions, &g.KeyPositions} {
		v[80+2*i], v[81+2*i] = structureDistance(a, n)
	}
	for i, x := range [...]uint16{q.Statements, q.Casts, q.Aliases, q.Groups, q.Lists, q.Terminators} {
		v[90+i] = structureCount(x)
	}
}

func projectTrackDelta(v *StructuralVector, tracks *[structureTracks]*ragel.SyntaxSummary, o *StructureProjection) {
	raw, f, n := tracks[StructureRaw], tracks[StructureField], tracks[StructureNormalized]
	for i, t := range tracks {
		if t != nil {
			v[96+i] = float32(bits.OnesCount8(uint8(t.Languages))) / 6
		}
	}
	if f != nil {
		v[100] = contentBit(f.Languages&^raw.Languages != 0)
		v[101] = contentBit(raw.Languages&^f.Languages != 0)
		v[109] = contentBit(o.FieldErrorAt >= 0)
		v[110] = structureRatio(float32(o.FieldChanges), float32(raw.Bytes))
		v[111] = contentBit(o.MapLimited)
	} else {
		f = raw
	}
	if n != nil {
		v[102] = contentBit(n.Languages&^f.Languages != 0)
		v[103] = contentBit(f.Languages&^n.Languages != 0)
		v[108] = structureCount(n.Roles[ragel.RoleRecovery])
	} else if f != raw {
		n, f = f, raw
	} else {
		return
	}
	v[104] = structureDelta(float32(f.Tokens), float32(n.Tokens))
	var total uint32
	for i, a := range f.Roles {
		b := n.Roles[i]
		total += max(a, b) - min(a, b)
	}
	v[105] = structureRatio(float32(total), float32(f.Events+n.Events))
	v[106] = structureDelta(float32(f.Bytes), float32(n.Bytes))
	v[107] = structureDelta(float32(f.Depth), float32(n.Depth))
}
