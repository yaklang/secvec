package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/cookieplan"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// A committed fragment can prove a complete production, exclude it or
// leave one explicit dependency. Unknown never counts as a match.
func cookieFragmentPlan(item *ragel.CookieEvent) fielddecision.OperandPlan {
	decision := fielddecision.DecideCookieFragment(fielddecision.CookieFragment{
		Start: item.Start, End: item.End, Equal: item.Equal, First: item.First,
		Terminal: item.Has(cookieplan.Terminal), Simple: item.Has(cookieplan.Simple),
		Delay: item.Has(cookieplan.Delay), Joined: item.Has(cookieplan.Joined),
		CompoundCue: item.Has(cookieplan.CompoundCue),
	})
	if decision == fielddecision.FragmentPresent {
		return fielddecision.OperandPresent
	}
	if decision == fielddecision.FragmentNeedsCompound {
		span := item.FragmentSpan
		plan := fielddecision.ResolveCookieOperands(fielddecision.CookieOperands{
			Width: item.End - item.Start, Staged: item.Has(cookieplan.Staged), Redirect: item.Has(cookieplan.Redirect),
			Launch:  fielddecision.CookieLaunchPossible(item.Has(cookieplan.Launch), item.PrefixExcluded, item.Has(cookieplan.DynamicHead)),
			Joined:  item.Has(cookieplan.Joined) || item.Has(cookieplan.PrefixedJoin),
			Wrapper: item.Has(cookieplan.Wrapper), Ping: item.Has(cookieplan.Ping), Transfer: item.Has(cookieplan.Transfer),
		}, fielddecision.CookieOperandDetail{
			Named: item.Has(cookieplan.JoinName), Balanced: item.Has(cookieplan.JoinBalanced), Inert: item.Has(cookieplan.JoinInert),
			LeftWithinLimit: item.PrefixWithinLimit,
			Host:            item.Has(cookieplan.HostComplete), HostLetter: item.Has(cookieplan.HostLetter), IPv4: item.Has(cookieplan.HostIPv4),
			Reference: item.Has(cookieplan.ReferenceComplete),
			Direct:    item.Has(cookieplan.MakeBody),
			Start:     span.Start, End: span.End,
			Simple: span.Forms&cookieplan.OperandSimple != 0, Staged: span.Forms&cookieplan.OperandStage != 0, Launch: span.Forms&cookieplan.OperandLaunch != 0,
		})
		plan = fielddecision.ResolveCookieEquality(plan,
			item.Has(cookieplan.LinkUnknown), item.Has(cookieplan.LinkEqual), item.Has(cookieplan.LinkDifferent))
		proof := item.FragmentPhrase
		if plan == fielddecision.CheckWrapper {
			proof = item.SpanPhrase
		}
		return fielddecision.ResolvePhrase(plan, proof.Status == 0 && (proof.Entered&fieldplan.PhraseOperand != 0 || proof.Output&fieldplan.PhraseResolved != 0), proof.Output&fieldplan.PhraseComplete != 0)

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

// cookieFormFacts is the only mapping from the grammar output word to
// the named properties consumed by the admission and shape decisions.
func cookieFormFacts(bits uint16) fielddecision.CookieForms {
	return fielddecision.CookieForms{
		Analytics:        bits&cookieplan.FormAnalytics != 0,
		FBDot:            bits&cookieplan.FormFBDot != 0,
		QuotedHex:        bits&cookieplan.FormQuotedHex != 0,
		HexParts:         bits&cookieplan.FormHexParts != 0,
		KeyHex:           bits&cookieplan.FormKeyHex != 0,
		Padded:           bits&cookieplan.FormPadded != 0,
		Sensor:           bits&cookieplan.FormSensor != 0,
		NumericMap:       bits&cookieplan.FormNumericMap != 0,
		ContainsKey:      bits&cookieplan.FormContainsKey != 0,
		TransferPrefix:   bits&cookieplan.FormTransferPrefix != 0,
		ExcludedHead:     bits&cookieplan.FormExcludedHead != 0,
		ObjectHead:       bits&cookieplan.FormObjectHead != 0,
		ExcludedPosition: bits&cookieplan.FormExcludedPosition != 0,
		Complete:         bits&cookieplan.FormComplete != 0,
	}
}
