//go:build minirehs_regions

package secvec

import (
	"net/netip"
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// CSP reports are untrusted. Only resolve an otherwise undecided
// connection to a loopback root in a flat, redacted network report.
// A sample, nested data, duplicate, extra primitive or non-report field
// with risk invalidates the entire interpretation before Top-K.
type policyEvidence struct {
	active, numericScope bool
	seen                 uint16
	scheme               string
}

const (
	policyDocument uint16 = 1 << iota
	policySource
	policyReferrer
	policyDirective
	policyEffective
	policyText
	policyStatus
	policyDisposition
	policyBlocked
	policySample
	policyLine
	policyColumn
)

func (p *policyEvidence) complete() bool {
	const required = policyDocument | policyDirective | policyEffective | policyText | policyStatus | policyDisposition | policyBlocked
	return p.seen&required == required
}

func (p *policyEvidence) field(f httpParamRef, m *httpFieldMeta, v *PVec2x, st *ragel.StreamStats, acts ragel.ActionFacts, e *payloadRulesEngine) {
	if f.loc != LocBody {
		// A collector can carry a single decimal stream ID on the
		// endpoint. No parameters with a second interpretation.
		if f.loc == LocQuery && !p.numericScope && m.component == httpValueOnly && m.risk == 0 &&
			v[DimNumericPurity] == 1 && len(f.value) > 0 && len(f.value) <= 20 && isAllDigits(f.value) && len(f.name) > 0 && len(f.name) <= 32 {
			for i := range f.name {
				if !isASCIIAlphaByte(f.name[i]) && f.name[i] != '_' {
					p.active = false
					return
				}
			}
			p.numericScope = true
			return
		}
		if f.loc != LocHeader || m.risk != 0 {
			p.active = false
		}
		return
	}
	if m.container != httpJSON || m.depth != 2 || m.component != httpValueOnly || m.filename ||
		m.risk != 0 && f.name != "blocked-uri" && f.name != "original-policy" {
		p.active = false
		return
	}
	var bit uint16
	if m.literal {
		switch f.name {
		case "status-code":
			if f.value == "0" {
				bit = policyStatus
			}
		case "line-number", "column-number":
			if len(f.value) <= 10 && isAllDigits(f.value) {
				bit = policyLine
				if f.name == "column-number" {
					bit = policyColumn
				}
			}
		}
	} else {
		switch f.name {
		case "document-uri", "source-file":
			// Non-HTTP source URLs can be stripped to their scheme.
			switch f.value {
			case "blob", "data", "about", "file":
				if p.scheme == "" || p.scheme == f.value {
					p.scheme = f.value
					bit = policyDocument
					if f.name == "source-file" {
						bit = policySource
					}
				}
			}
		case "referrer", "script-sample":
			if f.value == "" {
				bit = policyReferrer
				if f.name == "script-sample" {
					bit = policySample
				}
			}
		case "violated-directive", "effective-directive":
			if f.value == "connect-src" {
				bit = policyDirective
				if f.name == "effective-directive" {
					bit = policyEffective
				}
			}
		case "disposition":
			if f.value == "report" || f.value == "enforce" {
				bit = policyDisposition
			}
		case "original-policy":
			// A partial time-probe chain in a long list is ambiguous.
			// No decoded view, completed chain or hard SQL evidence.
			if m.policyList && st != nil && !st.HasDecoded && st.B64Len == 0 && simpleHTTPText(st) &&
				m.risk < .5 && singleFamily(v[:], timeHints) &&
				!acts.AnyFlag(e.flags.hardSQLCore) && !acts.AnyFlag(e.flags.hardSQLConfirm) && !acts.AnyFlag(e.flags.doubleDash) &&
				!completedPolicyChain(acts, e) {
				bit = policyText
			}
		case "blocked-uri":
			if m.risk >= minHTTPValueRisk && singleFamily(v[:], networkID) && loopbackRoot(f.value) {
				bit = policyBlocked
			}
		}
	}
	if bit == 0 || p.seen&bit != 0 {
		p.active = false
	}
	p.seen |= bit
}

func completedPolicyChain(acts ragel.ActionFacts, e *payloadRulesEngine) bool {
	for i := 0; i < e.prog.NumChains(); i++ {
		if acts.Chain(ragel.TrackRaw, ragel.ChainID(i)).Hits != 0 {
			return true
		}
	}
	return false
}

func loopbackRoot(s string) bool {
	if len(s) == 0 || len(s) > 64 || s[len(s)-1] != '/' {
		return false
	}
	scheme, host, ok := strings.Cut(s[:len(s)-1], "://")
	if !ok || (scheme != "ws" && scheme != "wss" && scheme != "http" && scheme != "https") {
		return false
	}
	addr, err := netip.ParseAddrPort(host)
	return err == nil && addr.Addr().Zone() == "" && addr.Addr().IsLoopback() && addr.Port() != 0
}
