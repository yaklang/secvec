package secvec

import "github.com/yaklang/minirehs/ragel"

// SQLTrack preserves counts per view. A syntactic column is an operand
// role, not a resolved database object. Partial parses can contain local
// evidence. Consult Status and the containing track's limits.
type SQLTrack struct {
	Flow             ragel.SQLValueFlow
	Pairs            ragel.SQLComparisonFlow
	Calls, Arguments uint16
	Status           ragel.SyntaxStatus
}

// SQLFlowVector is a detached schema. The first 16 entries describe the
// field interpretation. The two remaining groups describe changes from
// raw to field and from field to the heuristic normalized view.
type SQLFlowVector [32]float32

const SQLFlowVersion = "secvec.structure.sql-flow.v1"

func SQLFlowFeatureNames() [32]string {
	return [32]string{
		"column_arguments", "column_calls", "projected_calls", "computed_columns", "sourced_computations",
		"column_argument_fraction", "column_call_fraction", "projection_call_fraction", "computed_fraction", "sourced_fraction",
		"sql_complete", "sql_partial", "sql_ambiguous", "sql_error", "field_applied", "field_limited",
		"field_column_argument_delta", "field_column_call_delta", "field_projection_delta", "field_computation_delta", "field_source_delta",
		"field_source_gain", "field_source_loss", "field_flow_change",
		"normalized_column_argument_delta", "normalized_column_call_delta", "normalized_projection_delta", "normalized_computation_delta", "normalized_source_delta",
		"normalized_source_gain", "normalized_source_loss", "normalized_flow_change",
	}
}

// SQLFlow uses one view at a time, even when they share a byte range.
// No inferred decoding may replace the carrier's view. Base64 can hold
// several independent spans and is deliberately outside this comparison.
func (p *StructureProjection) SQLFlow() (v SQLFlowVector) {
	view := p.FieldView()
	track := &p.Tracks[view]
	q := &track.SQL
	active := track.Languages&ragel.SyntaxSQL != 0
	raw, norm := &p.Tracks[StructureRaw], &p.Tracks[StructureNormalized]
	if !active && (raw.Languages|norm.Languages)&ragel.SyntaxSQL == 0 {
		return v
	}
	a := q.Flow
	if active {
		v[0] = structureCount(a.ColumnArguments)
		v[1] = structureCount(a.ColumnCalls)
		v[2] = structureCount(a.ProjectedCalls)
		v[3] = structureCount(a.Computations)
		v[4] = structureCount(a.SourcedComputations)
		v[5] = structureRatio(float32(a.ColumnArguments), float32(q.Arguments))
		v[6] = structureRatio(float32(a.ColumnCalls), float32(q.Calls))
		v[7] = structureRatio(float32(a.ProjectedCalls), float32(q.Calls))
		v[8] = structureRatio(float32(a.Computations), float32(a.ProjectedCalls))
		v[9] = structureRatio(float32(a.SourcedComputations), float32(a.Computations))
		v[10] = contentBit(q.Status&ragel.SyntaxComplete != 0)
		v[11] = contentBit(q.Status&ragel.SyntaxPartial != 0)
		v[12] = contentBit(q.Status&ragel.SyntaxAmbiguous != 0)
		v[13] = contentBit(q.Status&ragel.SyntaxError != 0)
	}
	v[14] = contentBit(view == StructureField)
	v[15] = contentBit(p.Limited())
	// A comparison through a missing, malformed or unmapped field
	// would attribute a carrier failure to normalization. Still expose
	// the best available local observations and the limit indicator.
	if !p.comparableSQLView(view) {
		v[15] = 1
		return v
	}
	if view == StructureField {
		flowDelta(v[16:24], raw, track)
	}
	if norm.Present {
		flowDelta(v[24:], track, norm)
	}
	return v
}

func (p *StructureProjection) comparableSQLView(view StructureTrack) bool {
	return !p.MapLimited && (p.FieldEncoding == ragel.FieldIdentity || p.FieldErrorAt < 0) &&
		(view == StructureField || p.FieldChanges == 0 && !p.Tracks[StructureField].Status.Incomplete())
}

func completeSQL(t *TrackStructure) bool {
	return t.Present && !t.Status.Incomplete() && !t.SQL.Status.Incomplete() && uint64(t.Processed) == t.Bytes
}

func flowDelta(v []float32, before, after *TrackStructure) {
	// A cut track cannot establish loss or gain through decoding.
	if !completeSQL(before) || !completeSQL(after) {
		return
	}
	var a, b ragel.SQLValueFlow
	if before.Languages&ragel.SyntaxSQL != 0 {
		a = before.SQL.Flow
	}
	if after.Languages&ragel.SyntaxSQL != 0 {
		b = after.SQL.Flow
	}
	v[0] = structureDelta(float32(a.ColumnArguments), float32(b.ColumnArguments))
	v[1] = structureDelta(float32(a.ColumnCalls), float32(b.ColumnCalls))
	v[2] = structureDelta(float32(a.ProjectedCalls), float32(b.ProjectedCalls))
	v[3] = structureDelta(float32(a.Computations), float32(b.Computations))
	v[4] = structureDelta(float32(a.SourcedComputations), float32(b.SourcedComputations))
	v[5] = contentBit(a.SourcedComputations == 0 && b.SourcedComputations != 0)
	v[6] = contentBit(a.SourcedComputations != 0 && b.SourcedComputations == 0)
	v[7] = contentBit(a != b)
}
