//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

// A filename can be an access target or a label for supplied content.
// Bind the two field roles first, independently of scan order. Neither
// field may lend the other punctuation or complete a partial expression.
type settingPair struct {
	name, body                int // one-based slot ordinals
	named, parsed             settingFormat
	layoutOnly, escapedAngles bool
}
type settingFormat uint8

const (
	sectionSettings settingFormat = iota + 1
	elementSettings
)

func settingSlots(b *httpParamBatch) settingPair {
	var p settingPair
	var media, stamp bool
	if b.stats.Incomplete || b.regions.fold.original != nil || len(b.slots) < 2 || len(b.slots) > morpheme.MaxExprStackDepth {
		return p
	}
	for j, f := range b.slots {
		if f.loc != LocQuery && f.loc != LocBody {
			continue
		}
		m := &b.views.fields[j]
		if !m.semanticValue() || m.literal || m.inputRole != 0 || m.fileContent || m.filename ||
			f.loc == LocBody && m.container != httpJSON && m.container != httpForm {
			return settingPair{}
		}
		switch f.name {
		case "file", "filename":
			if p.name != 0 || len(f.value) == 0 || len(f.value) > morpheme.MaxVerifySpanBytes {
				return settingPair{}
			}
			p.name = j + 1
		case "content", "fileContent", "file_content":
			if p.body != 0 || len(f.value) == 0 || len(f.value) > 3*morpheme.MaxLayoutBytes {
				return settingPair{}
			}
			p.body = j + 1
		case "content_type", "contentType", "mime":
			if media || len(f.value) > 2*morpheme.MaxVerifySpanBytes {
				return settingPair{}
			}
			media = true
		case "t", "ts", "timestamp", "request_id", "requestId", "trace_id":
			if stamp || len(f.value) > 2*morpheme.MaxVerifySpanBytes {
				return settingPair{}
			}
			stamp = true
		default:
			// With additional application roles the purpose is ambiguous.
			return settingPair{}
		}
	}
	if p.name == 0 || p.body == 0 || b.slots[p.name-1].loc != b.slots[p.body-1].loc {
		return settingPair{}
	}
	a, d := &b.views.fields[p.name-1], &b.views.fields[p.body-1]
	if a.container == httpJSON && !b.regions.flatObject {
		return settingPair{}
	}
	if a.container != d.container || a.scope != d.scope || a.document != d.document || a.parent != d.parent || a.depth != d.depth {
		return settingPair{}
	}
	return p
}
func (p *settingPair) observe(index int) bool { return p.name == index+1 || p.body == index+1 }
func (w *HTTPRegionWorkspace) captureSetting(index int, st *ragel.StreamStats, acts ragel.ActionFacts, r morpheme.FieldLayout, v *PVec2x) {
	p := &w.context.settings
	if r.Len() == 0 {
		return
	}
	if p.name == index+1 {
		// A single sensitive-path primitive also generates the short
		// probe and multi-primitive coordinates. No other parent is allowed.
		if !r.Tight() || !r.Word(0) || r.Len() != 3 || !r.Is(1, ".") || !r.Joined(1) || !r.Joined(2) {
			return
		}
		parent := *v
		parent[Dim2xShortProbeRisk] = 0
		if !loneRecordSignal(&parent, DimPrimSensitivePath) {
			return
		}
		switch {
		case r.Is(2, "ini"):
			p.named = sectionSettings
		case r.Is(2, "config"):
			p.named = elementSettings
		}
		return
	}
	// A JSON encoder may quote every angle delimiter. Account for
	// each Unicode unit. An actual chain is independent evidence.
	if w.views.fields[index].container == httpJSON && v[Dim2xEvasionPackerObfusc] == .92 &&
		loneRecordSignal(v, Dim2xEvasionPackerObfusc) {
		id := w.engine.ids.packerObfusc
		if st.HexUniEsc >= 5 && st.HexUniEsc == r.EscapedAngles() && st.B64Len == 0 && st.URLEncBytes == 0 &&
			st.HTMLEntCount == 0 && st.CommentHits == 0 && acts.Chain(ragel.TrackRaw, id).Hits == 0 &&
			acts.Chain(ragel.TrackDecoded, id).Hits == 0 && passiveElements(r) {
			p.escapedAngles = true
			p.parsed = elementSettings
		}
		return
	}
	if maxParamSlotAttack(v) != 0 || v[DimReconScannerSignal] != 0 || v[DimEvasionUnicodeSplit] != 0 {
		return
	}
	if r.Is(0, "<") && passiveElements(r) {
		p.parsed = elementSettings
	} else if scalarSettings(r) {
		p.parsed = sectionSettings
	}
}

// Only closed, line-local option/value pairs with a known value type.
// No interpolation, arbitrary strings, resource targets or duplicate
// settings can be explained as numeric metadata.
func scalarSettings(r morpheme.FieldLayout) bool {
	i := 0
	if r.Is(0, "[") && r.Word(1) && r.Is(2, "]") && r.Joined(1) && r.Joined(2) {
		i = 3
	}
	var seen uint32
	for i < r.Len() {
		if i != 0 && !r.NewLine(i) || !r.Word(i) || !r.Is(i+1, "=") || r.NewLine(i+1) || r.NewLine(i+2) {
			return false
		}
		const numeric = 1 << 2
		const size = 1 << 5
		var field uint32
		switch {
		case r.Is(i, "display_errors"):
			field = 1
		case r.Is(i, "display_startup_errors"):
			field = 2
		case r.Is(i, "max_file_uploads"):
			field = numeric
		case r.Is(i, "max_input_vars"):
			field = numeric << 1
		case r.Is(i, "max_execution_time"):
			field = numeric << 2
		case r.Is(i, "upload_max_filesize"):
			field = size
		case r.Is(i, "memory_limit"):
			field = size << 1
		case r.Is(i, "post_max_size"):
			field = size << 2
		case r.Is(i, "max_upload"):
			field = size << 3
		default:
			return false
		}
		if seen&field != 0 {
			return false
		}
		seen |= field
		i += 2
		if field < numeric {
			if !r.Is(i, "Off") && !r.Is(i, "off") && !r.Is(i, "0") {
				return false
			}
		} else {
			if !r.PositiveInteger(i) {
				return false
			}
			if field >= size && r.Joined(i+1) && (r.Is(i+1, "K") || r.Is(i+1, "M") || r.Is(i+1, "G")) {
				i++
			}
		}
		i++
	}
	return seen != 0
}

func (w *HTTPRegionWorkspace) verifiedSettings(out *HTTPFilterResult, slot *httpValueSlot) bool {
	c := &w.context
	p := &c.settings
	if p.named == 0 || p.parsed != p.named || !out.Alert || out.Review || out.Incomplete || out.PolicyViolation != 0 ||
		c.conflict || c.unresolvedConflict || c.readHit || c.flags != 0 || c.evidence.Kind != 0 || c.navigation.Kind != 0 ||
		c.directive.Kind != 0 || c.islandAlert.Source != "" || c.relationAlert.Source != "" || c.islandOverflow ||
		w.budget.unsupportedLine || w.values.hardAnomaly || w.values.blockPass && !p.layoutOnly ||
		slot.redirect || slot.obfuscated || slot.canary || slot.template || slot.sqlEvidence ||
		slot.tracks != (httpReviewTracks{}) || slot.reviewMayAlert() || slot.vector[DimValueMixed] != 0 ||
		slot.vector[DimPrimSensitivePath] < minHTTPValueRisk ||
		out.Regions.MaxDeselected >= minHTTPValueRank {
		return false
	}
	if !p.escapedAngles {
		return c.cues == 1
	}
	if c.cues != 2 {
		return false
	}
	for j, rank := range w.top.Finish() {
		field := &out.Regions.Fields[j]
		if field.Index+1 == p.body {
			s := &w.values.slots[rank.Slot]
			return field.Vector[DimHTTPParamRisk] >= minHTTPValueRisk && field.Vector[DimHTTPParamRepeated] == 0 &&
				field.Vector[DimHTTPParamIncomplete] == 0 && field.Vector[DimHTTPParamContainerConflict] == 0 &&
				field.Vector[DimHTTPParamComplete] != 0 && s.vector[Dim2xEvasionPackerObfusc] == .92 &&
				s.tracks == (httpReviewTracks{}) && !s.reviewMayAlert() && !s.sqlEvidence && s.vector[DimValueMixed] == 0
		}
	}
	return false
}

// Only an element-only document with a complete, passive configuration
// hierarchy can explain a name. Schema extensions, active handlers and
// arbitrary inner XML remain subject to the ordinary decision.
func passiveElements(r morpheme.FieldLayout) bool {
	start := 0
	if r.Is(0, "<") && r.Is(1, "?") {
		if !r.Joined(1) || !r.Joined(2) || !r.Is(2, "xml") || r.Joined(3) || !r.Is(3, "version") ||
			!r.Is(4, "=") || !r.Is(5, "\"1.0\"") || !r.Is(6, "?") || !r.Joined(7) || !r.Is(7, ">") {
			return false
		}
		start = 8
	}
	tree := r.ElementTree(start)
	nodes := tree.Nodes()
	if len(nodes) < 3 || !tree.Is(0, "configuration") || nodes[0].Attributes() != 0 {
		return false
	}
	entries := 0
	for i := 1; i < len(nodes); i++ {
		e := &nodes[i]
		n, p := e.Attributes(), e.Parent
		k, v := e.Attribute(0)
		switch {
		case p == 0 && n == 0 && (tree.Is(i, "appSettings") || tree.Is(i, "system.web") || tree.Is(i, "system.webServer")):
			continue
		case tree.Is(p, "appSettings") && tree.Is(i, "add") && n == 2:
			key, value := e.Attribute(1)
			if r.Is(k, "value") {
				key, k, value, v = k, key, v, value
			}
			if !r.Is(k, "key") || !r.Is(key, "value") || !r.QuotedWord(value, "") || !presentationOption(r, v) {
				return false
			}
		case tree.Is(p, "system.web") && tree.Is(i, "compilation") && n == 1:
			if !r.Is(k, "debug") || !r.Is(v, "\"false\"") {
				return false
			}
		case tree.Is(p, "system.webServer") && n == 0 && (tree.Is(i, "defaultDocument") || tree.Is(i, "staticContent")):
			continue
		case tree.Is(p, "defaultDocument") && tree.Is(i, "files") && n == 0:
			continue
		case tree.Is(p, "files") && tree.Is(i, "clear") && n == 0:
			continue
		case tree.Is(p, "files") && tree.Is(i, "add") && n == 1:
			if !r.Is(k, "value") || !r.QuotedWord(v, ".html") && !r.QuotedWord(v, ".htm") && !r.QuotedWord(v, ".txt") {
				return false
			}
		case tree.Is(p, "staticContent") && tree.Is(i, "mimeMap") && n == 2:
			key, value := e.Attribute(1)
			if r.Is(k, "mimeType") {
				key, k, value, v = k, key, v, value
			}
			if !r.Is(k, "fileExtension") || !r.Is(key, "mimeType") || !passiveMedia(r, v, value) {
				return false
			}
		default:
			return false
		}
		entries++
	}
	return entries > 0
}

func presentationOption(r morpheme.FieldLayout, i int) bool {
	return r.Is(i, "\"env\"") || r.Is(i, "\"environment\"") || r.Is(i, "\"locale\"") || r.Is(i, "\"region\"") ||
		r.Is(i, "\"culture\"") || r.Is(i, "\"title\"") || r.Is(i, "\"theme\"")
}

func passiveMedia(r morpheme.FieldLayout, ext, media int) bool {
	return r.Is(ext, "\".json\"") && r.Is(media, "\"application/json\"") ||
		r.Is(ext, "\".txt\"") && r.Is(media, "\"text/plain\"") ||
		r.Is(ext, "\".png\"") && r.Is(media, "\"image/png\"") ||
		(r.Is(ext, "\".jpg\"") || r.Is(ext, "\".jpeg\"")) && r.Is(media, "\"image/jpeg\"")
}
