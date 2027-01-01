package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// HeaderOperands binds the physical spelling used to build parameter rows.
// Framing and trust consumers still receive the complete original value.
// List members have their own grammar. Deferred controls have a different
// lifetime from ordinary rows and do not borrow the current line.
func HeaderOperands(a *ragel.FlowActionPlan) (*ragel.PropertyTokenPlan, error) {
	p, err := ragel.CompileTokenColumn(ragel.TokenColumnSpec{Grammar: vecplan.View(ragel.PercentView), Actions: a, Role: HeaderValue, Kind: FlowRequest, Part: ragel.FlowContent})
	if err != nil {
		return nil, err
	}
	return RequestHead().program.CompileTokens(ragel.PropertyTokenSpec{
		Column: p, FoldedPrefixes: []string{"bearer ", "basic "},
		Select: func(f ragel.PropertyIdentity) ragel.PropertyTokenMode {
			switch f.Role {
			case HeaderOrigin, HeaderTransferEncoding, HeaderCookie, HeaderSignature:
				return ragel.OmitToken
			case HeaderAuth, HeaderAPIKey, HeaderToken:
				return ragel.SuffixToken
			}
			return ragel.WholeToken
		},
	})
}
