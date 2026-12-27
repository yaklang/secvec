package secvec

import (
	"errors"
	"github.com/yaklang/minirehs/ragel"
)

// Only the framing adapter owns an input cursor. A user of the
// projections cannot obtain its unread suffix, prior values or scratch.
type fieldSession struct {
	cursor   ragel.FlowCursor
	consumer fieldProjection
}

func (s *fieldSession) start(kind ragel.FlowKind, base int, dst fieldOutput) error {
	if dst == nil {
		return errors.New("secvec: field output is required")
	}
	plan, err := compiledFieldPlan()
	if err != nil {
		return err
	}
	if err = s.cursor.Reset(plan, kind, base, &s.consumer); err != nil {
		return err
	}
	s.consumer = fieldProjection{dst: dst}
	return nil
}

func (s *fieldSession) feed(data []byte, final bool) (int, error) {
	return s.cursor.Feed(data, final)
}

func (s *fieldSession) coverage() projectionCoverage {
	result := s.consumer.coverage
	result.status |= s.cursor.Status()
	return result
}
