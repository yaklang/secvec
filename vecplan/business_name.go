package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// BusinessName combines a folded relation with independent, case-sensitive
// syntax. An alias can affect the relation but never the wire spelling.
type BusinessName uint8

const (
	relationMask BusinessName = 31
	plainText    BusinessName = 1 << 5
	variables    BusinessName = 1 << 6
	operator     BusinessName = 1 << 7
)

// ProjectBusinessName takes the committed original name, never its value.
func ProjectBusinessName(width int, c ragel.Class, forms uint64) BusinessName {
	b := BusinessName(forms/fieldplan.RelationBase) & relationMask
	if forms&fieldplan.FormText != 0 {
		b |= plainText
	}
	if forms&fieldplan.FormVariables != 0 {
		b |= variables
	}
	if width > 1 && c&fieldplan.KeyDollarPrefix != 0 {
		b |= operator
	}
	return b
}

func (b BusinessName) Index() int      { return int(b&relationMask) - 1 }
func (b BusinessName) Text() bool      { return b&plainText != 0 }
func (b BusinessName) Variables() bool { return b&variables != 0 }
func (b BusinessName) Operator() bool  { return b&operator != 0 }
func (b BusinessName) WithRelation(other BusinessName) BusinessName {
	return b&^relationMask | other&relationMask
}
