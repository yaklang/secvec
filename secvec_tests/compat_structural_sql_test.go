package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestSQLComparisonCoverage(t *testing.T) {
	var p secvec.StructureProjection
	if p.SQLComparisons() != (secvec.SQLComparisonVector{}) {
		t.Fatal("empty comparison state")
	}
	raw, field, norm := &p.Tracks[secvec.StructureRaw], &p.Tracks[secvec.StructureField], &p.Tracks[secvec.StructureNormalized]
	p.FieldChanges, p.FieldEncoding, p.FieldErrorAt = 1, ragel.FieldPercent, -1
	*raw = secvec.TrackStructure{Present: true, Processed: 5, Bytes: 5}
	*field = secvec.TrackStructure{Present: true, Processed: 3, Bytes: 3, SQL: secvec.SQLTrack{Status: ragel.SyntaxAmbiguous, Pairs: ragel.SQLComparisonFlow{LiteralPairs: 1}}}
	*norm = secvec.TrackStructure{Present: true, Processed: 3, Bytes: 3}
	if v := p.SQLComparisons(); v[12] != 0 || v[13] != 1 || v[21] != 1 || v[29] != 1 || v[15] != 0 {
		t.Fatal("carrier and semantic views", v)
	}
	norm.SQL.Status = ragel.SyntaxDepthLimit
	if v := p.SQLComparisons(); v[21] != 1 || v[29] != 0 {
		t.Fatal("incomplete normalization", v)
	}
	norm.SQL.Status = 0
	p.MapLimited = true
	if v := p.SQLComparisons(); v[15] != 1 || v[21] != 0 || v[29] != 0 {
		t.Fatal("unmapped observation", v)
	}
}

func TestSQLFlowCoverage(t *testing.T) {
	var p secvec.StructureProjection
	if p.SQLFlow() != (secvec.SQLFlowVector{}) {
		t.Fatal("empty")
	}
	p.FieldEncoding, p.FieldChanges, p.FieldErrorAt = ragel.FieldPercent, 1, -1
	raw, field, norm := &p.Tracks[secvec.StructureRaw], &p.Tracks[secvec.StructureField], &p.Tracks[secvec.StructureNormalized]
	*raw = secvec.TrackStructure{Present: true, Bytes: 14, Processed: 14}
	*field = secvec.TrackStructure{Present: true, Bytes: 12, Processed: 12, Languages: ragel.SyntaxSQL, SQL: secvec.SQLTrack{Flow: ragel.SQLValueFlow{SourcedComputations: 1}}}
	*norm = secvec.TrackStructure{Present: true, Bytes: 9, Processed: 9}
	if v := p.SQLFlow(); v[21] != 1 || v[30] != 1 || v[23] != 1 || v[31] != 1 {
		t.Fatal(v)
	}
	norm.Present = false
	if v := p.SQLFlow(); v[21] != 1 || v[30] != 0 || v[31] != 0 {
		t.Fatal("absent norm", v)
	}
	norm.Present = true
	norm.Processed--
	if v := p.SQLFlow(); v[21] != 1 || v[30] != 0 || v[31] != 0 {
		t.Fatal("cut norm", v)
	}
	norm.Processed++
	raw.Status = ragel.SyntaxByteLimit
	if v := p.SQLFlow(); v[21] != 0 || v[30] != 1 || v[15] != 1 {
		t.Fatal("cut raw", v)
	}
	raw.Status = 0
	for _, cut := range []func(){func() { p.MapLimited = true }, func() { p.FieldErrorAt = 3 }, func() { field.Status = ragel.SyntaxTokenLimit }, func() { field.Processed = 10 }} {
		keep := p
		cut()
		v := p.SQLFlow()
		for i, a := range v[16:] {
			if a != 0 {
				t.Fatal(i, "unprovable delta", v)
			}
		}
		p = keep
	}
}
