package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Validate tokens as they are extracted. Parent containers are tracked
// by the leaf scanner, so no parse tree or second validation pass is needed.
type jsonGrammar struct {
	observed                          segmentFlags
	state                             ragel.JSONState
	bad                               bool
	quotedRecord                      bool
	linkedTypes                       uint8
	layoutEscapes                     uint16
	letterEscapes                     int
	dotQuote, keyEscape, keySurrogate bool
	realNumber                        bool
	decimal                           ragel.JSONScalar
	escapedScalar                     escapedMemberValue
}

// Token order is shared with the structural observer. Keep evaluating
// transitions after an error so local recovery sees the correct context.
func (g *jsonGrammar) value(next byte) { g.bad = !g.state.Value(next) || g.bad }
func (g *jsonGrammar) key()            { g.bad = !g.state.Key() || g.bad }
func (g *jsonGrammar) colon()          { g.bad = !g.state.Colon() || g.bad }
func (g *jsonGrammar) comma(depth int, array bool) {
	g.bad = !g.state.Comma(depth, array) || g.bad
}
func (g *jsonGrammar) close(c byte) { g.bad = !g.state.Close(c) || g.bad }

var (
	jsonText       = plans.JSONValues()
	jsonMemberText = plans.JSONKeys()
	jsonScalars    = plans.JSONNumbers()
)

func jsonDigit(c byte) bool { return '0' <= c && c <= '9' }
