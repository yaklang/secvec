package secvec

import "github.com/yaklang/minirehs/ragel"

// SQLComparisonVector separates direct comparison operands from
// general call and keyword counts. Local pairs can occur outside SQL.
// The language and ambiguity bits preserve that distinction.
type SQLComparisonVector [32]float32

const SQLComparisonVersion = "secvec.structure.sql-comparison.v1"

func SQLComparisonFeatureNames() [32]string {
	return [32]string{
		"column_value", "column_column", "column_parameter", "column_call",
		"call_value", "literal_literal", "scoped", "linked",
		"column_fraction", "call_fraction", "scoped_fraction", "linked_fraction",
		"sql_active", "sql_ambiguous", "field_applied", "limited",
		"field_column_value_delta", "field_column_column_delta", "field_column_parameter_delta", "field_column_call_delta",
		"field_call_value_delta", "field_literal_literal_delta", "field_scoped_delta", "field_linked_delta",
		"normalized_column_value_delta", "normalized_column_column_delta", "normalized_column_parameter_delta", "normalized_column_call_delta",
		"normalized_call_value_delta", "normalized_literal_literal_delta", "normalized_scoped_delta", "normalized_linked_delta",
	}
}

func comparisonCounts(t *TrackStructure) [8]uint16 {
	c := t.SQL.Pairs
	return [8]uint16{c.ColumnValues, c.ColumnPairs, c.ColumnParameters, c.ColumnCalls,
		c.CallValues, c.LiteralPairs, c.Scoped, c.Linked}
}

// SQLComparisons reports counts and fractions in the field view,
// followed by absolute relative changes between complete adjacent
// views. Absent or interrupted decoders cannot establish a change.
// A field consisting only of a comparison can be ambiguous even if
// the grammar recognized both operands.
func (p *StructureProjection) SQLComparisons() (v SQLComparisonVector) {
	view := p.FieldView()
	t := &p.Tracks[view]
	raw, norm := &p.Tracks[StructureRaw], &p.Tracks[StructureNormalized]
	empty := ragel.SQLComparisonFlow{}
	if t.SQL.Pairs == empty && raw.SQL.Pairs == empty && norm.SQL.Pairs == empty {
		return v
	}
	c := comparisonCounts(t)
	for i, n := range c {
		v[i] = structureCount(n)
	}
	columns := float32(c[0]) + float32(c[1]) + float32(c[2]) + float32(c[3])
	total := columns + float32(c[4]) + float32(c[5])
	v[8] = structureRatio(columns, total)
	v[9] = structureRatio(float32(c[3])+float32(c[4]), total)
	v[10] = structureRatio(float32(c[6]), total)
	v[11] = structureRatio(float32(c[7]), total)
	v[12] = contentBit(t.Languages&ragel.SyntaxSQL != 0)
	v[13] = contentBit(t.SQL.Status&ragel.SyntaxAmbiguous != 0)
	v[14] = contentBit(view == StructureField)
	v[15] = contentBit(p.Limited() || !completeSQL(t))
	if !p.comparableSQLView(view) {
		v[15] = 1
		return v
	}
	if view == StructureField {
		comparisonDelta(v[16:24], raw, t)
	}
	if norm.Present {
		comparisonDelta(v[24:32], t, norm)
	}
	return v
}

func comparisonDelta(dst []float32, before, after *TrackStructure) {
	if !completeSQL(before) || !completeSQL(after) {
		return
	}
	a, b := comparisonCounts(before), comparisonCounts(after)
	for i := range a {
		dst[i] = structureDelta(float32(a[i]), float32(b[i]))
	}
}
