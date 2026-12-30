//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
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
		if a.keyFacts.role == HTTPRoleFile {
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
func (w *HTTPRegionWorkspace) observeFileMapping(index int, f httpParamRef, m *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats) {
	c := &w.context
	if f.loc != LocBody || m.container != httpMultipart || !m.semanticValue() || m.filename ||
		m.layers != 0 || m.markdown || m.plainText ||
		c.evidence.Kind != 0 || w.budget.fold.original != nil || w.frame.batch.stats.Incomplete ||
		!isFullFieldScanMeta(out.Width(), f, m, st) || st.HasFences || !mappingShape(st) {
		return
	}
	x := w.embed.islands.captureIslands(ragel.ProductsOf(out), morpheme.ModeHTTPField, morpheme.FieldSelection{Columns: true, Layout: true})
	if x.Status.HasOverflow() {
		c.islandOverflow = true
		return
	}
	// In multipart content no percent decoder is declared. A format
	// sigil must be explained in place by a complete literal binding.
	if d := mappedExtension(x); d.recover && (d.percentLiteral || !m.residual && m.invalidEscapes == 0) {
		w.keepRelation(index, f.loc, d)
	}
}

// A format sigil in a configuration file can look like another
// transport escape. Only the typed record, in a complete named upload,
// can own it. Never relax decoding for another consumer of the field.
func (w *HTTPRegionWorkspace) observeMappingLiteral(index int, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, out ragel.RegionOutput, x *morpheme.Workspace) bool {
	c := &w.context
	if c.evidence.Kind != 0 || c.settings.body != index+1 || w.budget.fold.original != nil || st.HasFences ||
		!mappingInput(f, m, st) || !wholeScalarFieldMeta(out.Width(), f, m, st) {
		return false
	}
	json := m.container == httpJSON
	if json && st.URLEncBytes != 0 || !json && (m.invalidEscapes != 0 || !m.residual) {
		return false
	}
	if !conditionalTrack(st.RawTrim, st.RawByteMask, json && m.layoutEscapes > 0) &&
		!(st.HasDecoded && conditionalTrack(st.NormTrim, st.NormByteMask, false)) {
		return false
	}
	if x == nil {
		x = w.embed.islands.captureIslands(ragel.ProductsOf(out), fieldMode(f.loc, m.container), morpheme.FieldSelection{Columns: true})
	}
	if x.Status.HasOverflow() {
		c.islandOverflow = true
		return true
	}
	if d := conditionalMapping(x.CompleteColumns()); d.recover && w.uploadPair(index, f, m) {
		w.keepRelation(index, f.loc, d)
	}
	return true
}
