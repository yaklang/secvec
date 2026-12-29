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
	return s.begin(kind, base, dst, nil)
}
func (s *fieldSession) begin(kind ragel.FlowKind, base int, dst fieldOutput, observe func(FieldResult)) error {
	return s.bind(compiledFieldPlan, kind, base, dst, observe)
}
func (s *fieldSession) bind(resolve func() (*ragel.FlowPlan, error), kind ragel.FlowKind, base int, dst fieldOutput, observe func(FieldResult)) error {
	if dst == nil && observe == nil {
		return errors.New("secvec: field output is required")
	}
	plan, err := resolve()
	if err != nil {
		return err
	}
	if err = s.cursor.Reset(plan, kind, base, &s.consumer); err != nil {
		return err
	}
	s.consumer = fieldProjection{dst: dst, observe: observe, fold: s.consumer.fold}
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
