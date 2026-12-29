package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"

	"github.com/yaklang/secvec/internal/fieldplan"
)

type projectionRecorder struct{ rows []projectedField }

func (s *projectionRecorder) acceptField(v projectedField) { s.rows = append(s.rows, v) }

func TestFactProjectionHasNoSource(t *testing.T) {
	var dst projectionRecorder
	p := fieldProjection{dst: &dst}
	origin := fieldOrigin{start: 7, end: 8}
	facts := ragel.TerminalFacts{Forms: fieldplan.ScalarInteger, Rollup: ragel.Rollup{Width: 1, Complete: true}}
	p.consume(origin, facts)
	if p.coverage.incomplete() || len(dst.rows) != 1 || dst.rows[0].origin != origin || dst.rows[0].vector[DimNumericPurity] != 1 {
		t.Fatal("committed numeric facts lost")
	}
	facts.Rollup.Complete = false
	p.consume(origin, facts)
	if !p.coverage.incomplete() || len(dst.rows) != 1 {
		t.Fatal("missing evidence treated as success")
	}
}
