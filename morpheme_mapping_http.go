//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/morpheme"
)

// A single outer decoding can restore slashes and whitespace and thus
// change charType. The final field proof must still verify its origin.
func declaredRecord(f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats) bool {
	return !m.conflict && m.layers <= 1 &&
		(!m.unstable || st.URLEncBytes > 0 && (f.loc == LocQuery || m.container == httpForm))
}

func mappingInput(f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats) bool {
	return contentSlot(f.name) && !m.markdown && !m.plainText && declaredRecord(f, m, st) &&
		(f.loc == LocQuery || m.container == httpForm || m.container == httpJSON)
}

func contentSlot(name string) bool {
	switch name {
	case "content", "fileContent", "file_content", "data", "body":
		return true
	}
	return false
}

// The content field owns every symbol of a mapping. A unique sibling
// with a file role supplies only the purpose of the value. A body,
// another array element or an adjacent part cannot lend that role.
// Called only after a complete mapping proof. No value is read here.
func (w *HTTPRegionWorkspace) uploadPair(index int, f httpParamRef, m *httpFieldMeta) bool {
	b := &w.frame.batch
	if b.stats.Incomplete || m.inputRole != 0 || m.literal {
		return false
	}
	found := false
	for j, other := range b.slots {
		if j == index || other.loc != f.loc {
			continue
		}
		a := &w.views.fields[j]
		if a.component != httpValueOnly || a.identifier || a.container != m.container ||
			a.document != m.document || a.scope != m.scope || a.parent != m.parent || a.depth != m.depth {
			continue
		}
		if contentSlot(other.name) {
			return false
		}
		if role, _ := httpFieldRole(other.name, other.loc, 0, 0); role == HTTPRoleFile {
			if found || len(other.value) == 0 || !a.semanticValue() || a.literal {
				return false
			}
			found = true
		}
	}
	return found
}

// Attachments never enter general parameter recovery. The multipart
// parser has already paired the disposition and body of this part.
func (w *HTTPRegionWorkspace) observeFileMapping(index int, f httpParamRef, m *httpFieldMeta, raw []byte, st *ragel.StreamStats) {
	c := &w.context
	if f.loc != LocBody || m.container != httpMultipart || !m.semanticValue() || m.filename ||
		m.residual || m.invalidEscapes != 0 || m.layers != 0 || m.markdown || m.plainText ||
		c.evidence.Kind != 0 || w.budget.fold.original != nil || w.frame.batch.stats.Incomplete ||
		!isFullFieldScan(raw, f, m, st) || st.HasFences || !mappingShape(st) {
		return
	}
	x := w.embed.islands.readView(raw, morpheme.ModeHTTPField, islandView{columns: true})
	if x.Status.HasOverflow() {
		c.islandOverflow = true
		return
	}
	if d := mappedExtension(x); d.recover {
		w.keepRelation(index, f.loc, d)
	}
}

// These observations are secondary to existing alerts, reviews, policy
// and frame findings. Preserve the priority of a nested message.
func (w *HTTPRegionWorkspace) keepRelation(index int, loc ParamLocation, d islandDecision) {
	c := &w.context
	if c.relationAlert.Source == "" || c.relationDecision.family == ClassFileUpload && d.family == ClassHTTPSmuggling {
		c.relationAlert = HTTPAttribution{Source: HTTPAlertMorpheme, Index: index, Location: loc}
		c.relationDecision = d
	}
}
