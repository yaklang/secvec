package secvec

import "github.com/yaklang/minirehs/ragel"

// SQLRoleVector captures local query structure independently for raw,
// declared, normalized and Base64 views in StructureTrack order. Set
// SyntaxOptions.SQLRelations to collect it. The first 32 entries of a
// track combine role indicators with bounded densities. Use entry 32
// to distinguish a missing observer from an observed empty input.
// Neither a complete query nor a particular predicate implies intent.
type SQLRoleVector [4 * SQLRoleWidth]float32

const (
	SQLRoleVersion = "secvec.sql.role.v1"
	SQLRoleWidth   = 44
)

// SQLRoleFeatureNames returns the ordered schema for a single track.
// Ratios saturate at one. Comparison geometry covers the whole observed
// prefix, including direct comparisons beyond evidence capacity.
func SQLRoleFeatureNames() [SQLRoleWidth]string {
	return [SQLRoleWidth]string{
		"statement", "projection", "source", "target", "mutation", "prefix_clause", "terminator", "comment",
		"broken_scope", "literal", "nested_call", "context_call", "compared_subquery", "system_variable", "column_argument", "sourced_computation",
		"direct_pair", "literal_pair", "column_pair", "call_value", "scoped", "linked", "anchor_density", "max_pair_width",
		"pair_density", "scoped_fraction", "linked_clause_fraction", "projection_density", "keyword_density", "comment_density", "recovery_density", "sources_per_statement",
		"observed", "limited", "omitted_fraction", "geometry_fraction", "and_fraction", "or_fraction", "adjacent_fraction", "nested_fraction",
		"negated_fraction", "max_gap", "pair_range", "first_pair_offset",
	}
}

func (m *SQLRoleVector) observe(track StructureTrack, t *ragel.SyntaxSummary, r *ragel.SQLRelations) {
	v := m[int(track)*SQLRoleWidth:][:SQLRoleWidth]
	sqlRoleBlock(v, t, r)
}

func sqlRoleBlock(v []float32, t *ragel.SyntaxSummary, r *ragel.SQLRelations) {
	if t == nil || r == nil {
		return
	}
	q := &t.SQL
	b, f, p, g := &q.Bindings, &q.Flow, &q.Pairs, &r.Geometry
	// Each direct pair consumes at least one distinct token.
	n := p.ColumnValues + p.ColumnPairs + p.ColumnParameters + p.ColumnCalls + p.CallValues + p.LiteralPairs
	for i, x := range [...]uint16{
		q.Statements, q.Projections, b.Sources, b.Targets, b.Mutations, q.PrefixClauses, q.Terminators, q.Comments,
		q.BrokenScopes, q.Literals, b.NestedCalls, b.ContextCalls, b.ComparedSubqueries, b.SystemVariables, f.ColumnArguments, f.SourcedComputations,
		n, p.LiteralPairs, p.ColumnPairs, p.CallValues, p.Scoped, p.Linked,
	} {
		v[i] = contentBit(x != 0)
	}
	size, tok := float32(t.Processed), float32(t.Tokens)
	v[22] = structureRatio(float32(q.Anchors.Covered), size)
	v[23] = structureRatio(float32(g.MaxWidth), size)
	v[24] = structureRatio(float32(n), tok)
	v[25] = structureRatio(float32(p.Scoped), float32(n))
	v[26] = structureRatio(float32(q.LinkedClauses), float32(max(1, q.Clauses)))
	v[27] = structureRatio(float32(q.Projections), tok)
	v[28] = structureRatio(float32(q.Keywords), tok)
	v[29] = structureRatio(float32(q.Comments), tok)
	v[30] = structureRatio(float32(q.Recoveries), tok)
	v[31] = structureRatio(float32(b.Sources), float32(max(1, q.Statements)))
	v[32], v[33] = 1, contentBit((t.Status | q.Status).Incomplete())
	v[34] = structureRatio(float32(r.OmittedComparisons), float32(n))
	v[35] = structureRatio(float32(g.Count), float32(n))
	if g.Count != 0 {
		for i, x := range [...]uint16{g.And, g.Or, g.Adjacent, g.Nested, g.Negated} {
			v[36+i] = structureRatio(float32(x), float32(g.Count))
		}
		v[41] = structureRatio(float32(g.MaxGap), size)
		v[42] = structureRatio(float32(g.Last-g.First), size)
		v[43] = structureRatio(float32(g.First), size)
	}
}

func (m *SQLRoleVector) project(sc *ragel.Scratch, tracks *[structureTracks]*ragel.SyntaxSummary, raw *ragel.SQLRelations) {
	m.observe(StructureRaw, tracks[StructureRaw], raw)
	m.observe(StructureField, tracks[StructureField], sc.FieldSQLRelations())
	m.observe(StructureNormalized, tracks[StructureNormalized], sc.SQLRelations(ragel.TrackDecoded))
	m.observe(StructureBase64, tracks[StructureBase64], sc.SQLRelations(ragel.TrackBase64))
}
