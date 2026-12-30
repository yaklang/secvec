//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans/cookie"
	"github.com/yaklang/secvec/projector"
)

// Each occurrence contributes its own role. The proof below has no
// workspace, field text, request handle or way to run another matcher.
type admissionRole struct {
	location                                                    ParamLocation
	identifier, forced, fault, accept, allowEnvelope, allowJSON bool
	argument                                                    ragel.SyntaxLanguage
	key                                                         cookieplan.NameFacts
}

func fieldRole(m *httpFieldMeta, loc ParamLocation, name string, force bool) admissionRole {
	header := loc == LocHeader
	return admissionRole{
		location: loc, identifier: m.identifier, key: m.cookieName, argument: m.argument,
		forced:        force && (loc == LocQuery || loc == LocBody) || header && isProxyTrustHeaderName(name),
		fault:         m.broken || m.conflict || m.truncated || m.overflow || m.noTrack || m.dotQuote || m.invalidEscapes != 0 || m.terminalCommand || m.literal,
		accept:        header && name == "accept",
		allowEnvelope: loc == LocCookie || header && name != "authorization" && name != "proxy-authorization",
		allowJSON:     loc == LocCookie || loc == LocQuery || loc == LocBody && (m.container == httpJSON || m.container == httpForm),
	}
}

func (r admissionRole) supports(n int, env ragel.TrackTrimStats) bool {
	if r.argument == 0 {
		return true
	}
	if r.identifier {
		return false
	}
	if r.argument == ragel.SyntaxJSON {
		return r.allowJSON
	}
	return r.location == LocCookie && n >= 6 && (r.argument == ragel.SyntaxJavaScript ||
		r.argument == ragel.SyntaxSQL && env.LeadWS == 0 && env.FirstByte >= '0' && env.FirstByte <= '9')
}

func ambiguousOctets(mask [4]uint64) bool {
	return maskHas(&mask, 0xc2) || maskHas(&mask, 0xe2) || maskHas(&mask, 0xef) || maskHas(&mask, 0xf3)
}

func (r admissionRole) admit(out ragel.RegionOutput, effects fielddecision.Effects, step fielddecision.FieldStep) fielddecision.FieldStep {
	full := fielddecision.FieldStep{Stage: fielddecision.FieldProject}
	if step.Stage == fielddecision.FieldProject || r.forced || r.fault {
		return full
	}
	n := out.Width()
	facts := out.Facts()
	v, valid := facts.Profile(ragel.TrackRaw)
	if !valid {
		return full
	}
	t, _ := facts.Transforms()
	var d ragel.ViewProfile
	if t.Decoded && out.Meta().DecodedLen > 0 {
		d, valid = facts.Profile(ragel.TrackDecoded)
		if !valid {
			return full
		}
	}
	if step.Stage != fielddecision.FieldInspect {
		env, known := facts.Envelope(ragel.TrackRaw)
		if !known || !r.supports(n, env) {
			return full
		}
		invalidHigh := (v.High != 0 || d.High != 0) && (t.Decoded && !d.UTF8 || t.Folds != 0 || ambiguousOctets(v.Mask) || ambiguousOctets(d.Mask))
		if t.Null != 0 || t.Control != 0 || !v.UTF8 || invalidHigh || t.Fences || t.Comments != 0 && !r.accept ||
			t.UnicodeEscapes != 0 || t.Entities != 0 || t.UnicodeEvents != 0 || v.Mask[0]&0xffffffff != 0 || v.Mask[1]>>63 != 0 || env.LastByte == '#' {
			return full
		}
		if n >= 4 {
			flags, known := out.Literals(ragel.TrackRaw).Anchors(fieldplan.Leads())
			if !known || flags&(fieldplan.LeadSerial|fieldplan.LeadTransfer) != 0 && !(r.allowEnvelope && n >= 12 && flags&fieldplan.LeadEnvelope != 0) {
				return full
			}
		}
		if t.URLBytes > 0 && !(t.Decoded && !maskHas(&d.Mask, '%') && n-d.Width == 2*(t.URLBytes/3)) && !projector.SimpleEscapeSpelling(out.Literals(ragel.TrackRaw)) {
			return full
		}
		step = (fielddecision.FieldLane{Width: n, Effects: effects}).Next()
		if step.Stage != fielddecision.FieldInspect {
			return step
		}
	}
	if !r.identifier {
		return step
	}
	if t.Backslashes != 0 || r.location == LocPath || r.key&cookieplan.NameKey != 0 ||
		r.key&cookieplan.NameBound == 0 && !cookieTrackKeyFree(out, ragel.TrackRaw, &v) {
		return full
	}
	if !t.Decoded && t.URLBytes == 0 || r.location == LocCookie && t.SingleURL && d.Width > 0 && d.UTF8 &&
		plainCookieIdentifier(&d.Mask) && cookieTrackKeyFree(out, ragel.TrackDecoded, &d) {
		step.Stage = fielddecision.FieldSettled
		return step
	}
	return full
}

// Shared lanes have one set of spelling facts. A single refusing role
// requires ranking the complete run, before any field is committed.
func (w *HTTPRegionWorkspace) admitRegion(out ragel.RegionOutput) fielddecision.FieldStep {
	first := out.Index()
	m := &w.views.fields[first]
	post := &w.postCache
	if !post.effects.Known {
		post.effects = fieldEffects(out.Effects(w.effectPlan))
	}
	end := first + 1 + int(m.copies) + int(m.extraCopies)
	var selected fielddecision.FieldStep
	for i := first; i < end; i++ {
		f := &w.frame.batch.slots[i]
		r := fieldRole(&w.views.fields[i], f.loc, f.name, w.forceAllLamps)
		step := r.admit(out, post.effects, post.cookie)
		if i == first {
			selected = step
		}
		if step.Stage != fielddecision.FieldInspect || step != selected {
			if i == first && end == first+1 {
				return step
			}
			return fielddecision.FieldStep{Stage: fielddecision.FieldProject}
		}
	}
	return selected
}
