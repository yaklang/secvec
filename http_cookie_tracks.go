//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// These proofs concern the whole field, not a trimmed suffix, and do not
// grant access to the track. Returning false retains the subscriber.
func cookieDocumentPending(out ragel.RegionOutput, tr ragel.TrackKind, v *ragel.ViewProfile, trim *ragel.TrackTrimStats) bool {
	m := &v.Mask
	var need documentDemand
	if v.Width >= 4 && documentChars(m, &maskRegexRuleCand) {
		need = regexDemand(v.Width, trim, m, m)
	}
	if v.Width >= 24 && documentChars(m, &maskCfgLogCand) {
		need |= logDemand(v.Width, v.Spaces, trim, m, true)
	}
	if need&^docAnchored != 0 {
		return true
	}
	if need == 0 {
		return false
	}
	ok, known := need.anchored(out.Literals(tr))
	return !known || ok
}

func plainCookiePair(m *[4]uint64) bool {
	return !maskHas(m, '<') && !maskHas(m, '>') && !maskHas(m, '?') && !maskHas(m, '`') &&
		!(maskHas(m, '[') && maskHas(m, '('))
}

func cookieTrackKeyFree(out ragel.RegionOutput, track ragel.TrackKind, v *ragel.ViewProfile) bool {
	if v.Width < 5 {
		return true
	}
	if maskHas(&v.Mask, '[') || maskHas(&v.Mask, ']') {
		return false
	}
	bits, ok := out.Literals(track).Bits()
	return ok && bits&(1<<fieldplan.FactPrototype) == 0
}

// The common lane already checked transforms, the raw alphabet and
// morphology. The remaining consumers require independent raw and decoded
// evidence. A complete layer never certifies the contents of that layer.
func cookiePairOutput(out ragel.RegionOutput, step *fielddecision.FieldStep, fx fielddecision.Effects,
	t *ragel.TransformProfile, raw, decoded *ragel.ViewProfile, env *ragel.TrackTrimStats) float32 {
	view, active, tr := raw, env, ragel.TrackRaw
	var dEnv ragel.TrackTrimStats
	if !maskHas(&raw.Mask, '=') || !plainCookiePair(&raw.Mask) ||
		fx.Classical(false, step.RawShape) != 0 || cookieDocumentPending(out, ragel.TrackRaw, raw, env) {
		return 0
	}
	if t.Decoded {
		if !step.SingleLayer || !decoded.UTF8 || !printableFieldTrack(&decoded.Mask) ||
			!plainCookiePair(&decoded.Mask) || fx.Classical(true, step.DecodedShape) != 0 {
			return 0
		}
		var ok bool
		dEnv, ok = out.Facts().Envelope(ragel.TrackDecoded)
		if !ok || dEnv.LastByte == '#' || cookieDocumentPending(out, ragel.TrackDecoded, decoded, &dEnv) {
			return 0
		}
		view, active, tr = decoded, &dEnv, ragel.TrackDecoded
	}
	if view.Width < 5 || view.Width > 512 || !cookieTrackKeyFree(out, tr, view) {
		return 0
	}
	if mayHaveGhostBits(raw.Mask) && (!t.Decoded || t.Depth != 1 ||
		raw.Mask[0]&(1<<'&'|1<<'#') == 1<<'&'|1<<'#') {
		return 0
	}
	return cookieFinalShape(step, raw, view, active, t.Decoded)
}

// Preserve the shape and fit used by group comparison, rank and the
// global vector. A trimmed delimiter is not an exact envelope.
func cookieFinalShape(step *fielddecision.FieldStep, raw, view *ragel.ViewProfile, env *ragel.TrackTrimStats, decoded bool) float32 {
	step.Stage = fielddecision.FieldSettled
	if (step.RawShape || step.DecodedShape) && view.Width >= 2 && env.TrimLen == view.Width &&
		(env.FirstByte == '{' && env.LastByte == '}' || env.FirstByte == '[' && env.LastByte == ']') {
		step.Layout = fielddecision.FieldStructured
		return .80
	}
	if raw.Spaces > 0 || decoded && view.Spaces > 0 {
		step.Layout = fielddecision.FieldNatural
		return .80
	}
	if !decoded && raw.Digits == 0 && raw.Symbols == 0 {
		return 1
	}
	return .22
}

func cookieVectorShape(layout fielddecision.FieldLayout) uint8 {
	switch layout {
	case fielddecision.FieldNatural:
		return uint8(DimNaturalTextLike + 1)
	case fielddecision.FieldStructured:
		return uint8(DimStructuredLike + 1)
	default:
		return uint8(DimAlphaIdentPurity + 1)
	}
}
