package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/morpheme"
)

// Admit only a possible extension mapping. All punctuation must come
// from the same track. These aggregate facts never identify a directive.
func mappingShape(st *ragel.StreamStats) bool {
	return mappingTrack(st.RawTrim, st.RawByteMask, false) || st.HasDecoded && mappingTrack(st.NormTrim, st.NormByteMask, false)
}

func mappingTrack(t ragel.TrackTrimStats, mask [4]uint64, layout bool) bool {
	const link = 1<<'/' | 1<<'-'
	if mask[0]&(1<<'.') == 0 || mask[0]&link == 0 || !layout && mask[0]&(1<<' '|1<<'\t') == 0 {
		return false
	}
	// Both extension-binding verbs require all three letters.
	const required = 1<<('A'-64) | 1<<('D'-64) | 1<<('E'-64)
	if (mask[1]|mask[1]>>32)&required != required ||
		!layout && t.TrimSpaces < 2 && mask[0]&(1<<'\t') == 0 {
		return false
	}
	switch t.FirstByte {
	case 'A', 'a', 'F', 'f', 'O', 'o', 'S', 's', '#':
		return true
	case '\\':
		return layout
	}
	return false
}

func executableHandler(t *morpheme.Column, mime bool) bool {
	return t.IsFold("application/x-httpd-php") || t.VersionOf("application/x-httpd-php") ||
		t.IsFold("application/x-httpd-cgi") || t.IsFold("application/x-php") ||
		t.IsFold("application/x-httpd-lsphp") || t.VersionOf("application/x-httpd-lsphp") ||
		!mime && (t.IsFold("cgi-script") || t.IsFold("server-parsed"))
}

// A complete association between a handler and one or more extensions
// is an observation about configuration text. It cannot establish a
// destination, interpreter availability or file execution.
func mappedExtension(w *morpheme.Workspace) islandDecision {
	r := w.CompleteColumns()
	if r == nil {
		return islandDecision{}
	}
	var out islandDecision
	var action, handler *morpheme.Column
	var typing, binding bool
	for i := 0; i < r.Len(); i++ {
		row := r.Row(i)
		h := &row[0]
		if h.Initial() == '#' {
			continue
		}
		if !h.IsName() || len(row) < 2 {
			return islandDecision{}
		}
		switch {
		case h.IsFold("addhandler"), h.IsFold("addtype"):
			mime := h.IsFold("addtype")
			if len(row) < 3 || mime && typing || !mime && binding {
				return islandDecision{}
			}
			typing, binding = typing || mime, binding || !mime
			// A handler identifier is not itself a media type.
			active := executableHandler(&row[1], mime)
			// A passive media declaration can accompany a handler.
			// It cannot be the witness for a mapping on its own.
			if !active && !(mime && row[1].NamePair('/')) {
				return islandDecision{}
			}
			for j := 2; j < len(row); j++ {
				if !row[j].MarkedSequence('.') {
					return islandDecision{}
				}
			}
			if active && !out.recover {
				handler = &row[1]
				out = islandDecision{start: h.RawStart, end: row[len(row)-1].RawEnd, decoded: r.View != morpheme.ViewRaw,
					recover: true, contextual: true, family: ClassFileUpload}
			}
		case h.IsFold("action"):
			if action != nil || len(row) != 3 || !row[2].MarkedSequence('/') {
				return islandDecision{}
			}
			action = &row[1]
		case h.IsFold("sethandler"), h.IsFold("forcetype"):
			if len(row) != 2 || !executableHandler(&row[1], h.IsFold("forcetype")) {
				return islandDecision{}
			}
		case h.IsFold("options"):
			for j := 1; j < len(row); j++ {
				if !row[j].MarkedName('+') && !row[j].MarkedName('-') {
					return islandDecision{}
				}
			}
		default:
			return islandDecision{}
		}
	}
	// A dispatch declaration on its own does not associate a suffix.
	if action != nil && (handler == nil || !action.SameFold(handler)) {
		return islandDecision{}
	}
	return out
}
