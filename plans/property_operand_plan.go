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

// The dissection API returns credentials without a recognized scheme.
// The detector's independent whole-property grammar is unchanged.
// Ambiguous and empty suffixes keep the original spelling. No part of
// the prefix enters the lexical column before the decision is known.
func credentialOperand(s ragel.States) string {
	const start = "credential"
	publish, take, emit := ragel.PublishPrefix(HeaderValue), ragel.Take(HeaderValue), ragel.Emit(HeaderValue)
	done := []ragel.Edge{
		ragel.On("\r", "line-lf", publish, emit),
		ragel.On("\n", "header", publish, emit),
		ragel.AtEnd(publish, emit, malformed),
	}
	s[start] = []ragel.Edge{ragel.On(" \t", "")}
	// The common-prefix trie is built at plan construction, not at runtime.
	names := []string{start}
	terminal := make(map[string]bool)
	for _, word := range []string{"basic", "bearer"} {
		terminal[start+word] = true
		for i := 0; i < len(word); i++ {
			from, to := start+word[:i], start+word[:i+1]
			if _, ok := s[to]; ok {
				continue
			}
			letter := word[i]
			s[from] = append(s[from], ragel.On(string([]byte{letter, letter - 'a' + 'A'}), to, ragel.Withhold()))
			s[to] = nil
			names = append(names, to)
		}
	}
	for _, name := range names {
		row := append(s[name], done...)
		if terminal[name] {
			row = append(row, ragel.On(" \t", "credential-space"))
		} else if name != start {
			row = append(row, ragel.On(" \t", "value", publish, ragel.Pad(HeaderValue)))
		}
		s[name] = append(row, ragel.Otherwise("value", publish, take))
	}
	s["credential-space"] = append(append([]ragel.Edge{}, done...), ragel.On(" \t", ""), ragel.Otherwise("value", ragel.DropPrefix(), take))
	return start
}
