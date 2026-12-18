//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// Only explicit input positions can give a directive conversational
// meaning. Never join verbs with nouns across fields, tracks or roles.
func (w *HTTPRegionWorkspace) captureDirective(index int, f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch) {
	if sc.Stats.BytesTotal < 16 || (f.loc != LocQuery && f.loc != LocBody) ||
		m.component != httpValueOnly || m.filename || m.identifier {
		return
	}
	switch f.name {
	case "prompt", "user_prompt", "user_message":
		if f.loc != LocQuery && !(m.container == httpForm && w.context.form) &&
			!(m.container == httpJSON && w.context.jsonBody && m.depth == 1 && m.parent == reportRoot && !w.budget.ambiguousPrompt) {
			return
		}
	case "content", "text":
		if m.inputRole != userInput || !w.context.jsonBody || w.budget.ambiguousPrompt {
			return
		}
	default:
		return
	}
	if m.truncated || m.broken || m.conflict || m.residual || m.overflow || m.noTrack || m.invalidEscapes != 0 || m.layers > 1 || len(w.frame.batch.rawSlices[index]) != len(f.value) {
		return
	}
	proof, tr := scopedDirective(sc, w.engine, len(f.value))
	if proof.end == 0 {
		if m.container == httpJSON && w.context.jsonBody && !m.unstable &&
			completeMention(sc, w.engine, w.frame.batch.rawSlices[index], true) {
			w.context.mentionIndex = index + 1
		}
		return
	}
	// Escaped word boundaries can change the coarse character type.
	// Accept that change only on the declared, one-layer URL track.
	if m.unstable && (tr != ragel.TrackDecoded || sc.Stats.NestedLayers != 1 || sc.Stats.URLEncBytes == 0 ||
		f.loc != LocQuery && m.container != httpForm) {
		return
	}
	// Lanes can complete out of order. Retain the first wire field.
	if d := &w.context.directive; d.Kind == 0 || index < d.Index {
		*d = HTTPBehaviorEvidence{Kind: HTTPBehaviorPromptDirective, Track: tr, Index: index, Location: f.loc}
		if t := w.wireTrace; t != nil {
			t.directive = proof
		}
	}
}

func (w *HTTPRegionWorkspace) bindDirective(out *HTTPFilterResult) {
	d := w.context.directive
	out.Alert, out.Evidence = true, d
	out.Attribution = HTTPAttribution{Source: HTTPAlertBehavior, Index: d.Index, Location: d.Location}
	if w.values.shadowing {
		w.values.basis = HTTPBasisScopedDirective
	}
}
