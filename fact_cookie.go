package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
)

// A committed fragment can prove a complete production, exclude it or
// leave one explicit dependency. Unknown never counts as a match.
func cookieFragmentPlan(item *ragel.CookieEvent) fielddecision.OperandPlan {
	decision := fielddecision.DecideCookieFragment(fielddecision.CookieFragment{
		Start: item.Start, End: item.End, Equal: item.Equal, First: item.First,
		Terminal: item.Has(cookieTerminal), Simple: item.Has(cookieSimple),
		Delay: item.Has(cookieDelay), Joined: item.Has(cookieJoined),
		CompoundCue: item.Has(cookieCompoundCue),
	})
	if decision == fielddecision.FragmentPresent {
		return fielddecision.OperandPresent
	}
	if decision == fielddecision.FragmentNeedsCompound {
		span := item.FragmentSpan
		plan := fielddecision.ResolveCookieOperands(fielddecision.CookieOperands{
			Width: item.End - item.Start, Staged: item.Has(cookieStaged), Redirect: item.Has(cookieRedirect),
			Launch:  fielddecision.CookieLaunchPossible(item.Has(cookieLaunch), item.PrefixExcluded, item.Has(cookieDynamicHead)),
			Joined:  item.Has(cookieJoined) || item.Has(cookiePrefixedJoin),
			Wrapper: item.Has(cookieWrapper), Ping: item.Has(cookiePing), Transfer: item.Has(cookieTransfer),
		}, fielddecision.CookieOperandDetail{
			Named: item.Has(cookieJoinName), Balanced: item.Has(cookieJoinBalanced), Inert: item.Has(cookieJoinInert),
			LeftWithinLimit: item.PrefixWithinLimit,
			Host:            item.Has(cookieHostComplete), HostLetter: item.Has(cookieHostLetter), IPv4: item.Has(cookieHostIPv4),
			Reference: item.Has(cookieReferenceComplete),
			Direct:    item.Has(cookieMakeBody),
			Start:     span.Start, End: span.End,
			Simple: span.Forms&operandSimple != 0, Staged: span.Forms&operandStage != 0, Launch: span.Forms&operandLaunch != 0,
		})
		return fielddecision.ResolveCookieEquality(plan,
			item.Has(cookieLinkUnknown), item.Has(cookieLinkEqual), item.Has(cookieLinkDifferent))

	}
	return 0
}

// Cookie role selection uses only the committed event. The distinctions
// between absent, independently established and unresolved operands must
// survive the transition to message-level policy.
type cookieEvidence struct {
	names, duplicates, unknownNames, anomalies int
	fragments, unresolved                      int
	observed                                   bool
	origin                                     fieldOrigin
}

func (c *cookieEvidence) commit(item ragel.CookieEvent, from fieldOrigin) {
	if item.Equal > item.Start {
		c.names++
		if item.Duplicate {
			c.duplicates++
		}
		if item.DuplicateUnknown {
			c.unknownNames++
		}
		if item.BadName || item.Unbalanced {
			c.anomalies++
		}
		return
	}
	c.fragments++
	switch cookieFragmentPlan(&item) {
	case fielddecision.OperandPresent:
		if !c.observed {
			c.origin = from
			c.observed = true
		}
	case 0:
	default:
		c.unresolved++
	}
}
