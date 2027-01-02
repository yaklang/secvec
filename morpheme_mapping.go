package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

// Admit only a possible extension mapping. All punctuation must come
// from the same track. These aggregate facts never identify a directive.
func mappingShape(st *ragel.StreamStats) bool {
	return mappingTrack(st.RawTrim, st.RawByteMask, false) || st.HasDecoded && mappingTrack(st.NormTrim, st.NormByteMask, false)
}

func mappingTrack(t ragel.TrackTrimStats, mask [4]uint64, layout bool) bool {
	// A selector, handler and closing element share this spelling.
	const scope = 1<<'<' | 1<<'>' | 1<<'/' | 1<<'"'
	if (t.FirstByte == '<' || t.FirstByte == '#') && mask[0]&scope == scope && (layout || mask[0]&(1<<'\n') != 0) {
		return true
	}
	const file = 1<<'/' | 1<<'.'
	if (t.FirstByte == 'p' || t.FirstByte == 'a') && mask[0]&file == file && mask[1]&(1<<('_'-64)) != 0 &&
		mask[0]&(1<<'='|1<<' '|1<<'\t') != 0 {
		return true
	}
	if conditionalTrack(t, mask, layout) {
		return true
	}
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
		!mime && (t.IsFold("cgi-script") || t.IsFold("server-parsed") || t.IsFold("x-httpd-php") || t.VersionOf("x-httpd-php"))
}

// A complete association between a handler and one or more extensions
// is an observation about configuration text. It cannot establish a
// destination, interpreter availability or file execution.
func mappedExtension(w *morpheme.Workspace) islandDecision {
	if d := startupMapping(w.CompleteLayout()); d.recover {
		return d
	}
	r := w.CompleteColumns()
	if r == nil {
		return islandDecision{}
	}
	if d := fileSelection(r); d.recover {
		return d
	}
	if d := conditionalMapping(r); d.recover {
		return d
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

// The percent marker, braces, anchors and flag list have to occur
// together on one track. This only selects a candidate record. A
// document mentioning a directive cannot establish a binding.
func conditionalTrack(t ragel.TrackTrimStats, mask [4]uint64, layout bool) bool {
	const low = 1<<'%' | 1<<'.' | 1<<'$'
	const high = 1<<('{'-64) | 1<<('}'-64) | 1<<('['-64) | 1<<(']'-64) | 1<<('^'-64)
	return (t.FirstByte == 'R' || t.FirstByte == 'r' || t.FirstByte == '#') && mask[0]&low == low && mask[1]&high == high &&
		(layout || mask[0]&(1<<'\n') != 0)
}

// Require a request-dependent, selective predicate and a terminal
// local handler. A conventional filesystem test, static destination,
// generic front controller or external redirect is insufficient.
// Every numbered reference must be supplied by its own predicate.
func conditionalMapping(r *morpheme.ColumnRecord) islandDecision {
	if r == nil || r.Len() < 2 {
		return islandDecision{}
	}
	var condition []morpheme.Column
	var enabled bool
	for i := 0; i < r.Len(); i++ {
		row := r.Row(i)
		switch {
		case row[0].Initial() == '#':
			if condition != nil {
				return islandDecision{}
			}
			for j := range row {
				if row[j].MarkCount('%') != 0 {
					return islandDecision{}
				}
			}
		case row[0].IsFold("rewriteengine"):
			if enabled || condition != nil || len(row) != 2 || !row[1].IsFold("on") {
				return islandDecision{}
			}
			enabled = true
		case row[0].IsFold("rewritecond"):
			if condition != nil || len(row) != 3 || i+2 != r.Len() {
				return islandDecision{}
			}
			condition = row
		case row[0].IsFold("rewriterule"):
			if i+1 != r.Len() || condition == nil || len(row) != 4 || !row[3].IsFold("[l]") && !row[3].IsFold("[end]") {
				return islandDecision{}
			}
			key := &condition[1]
			test, ok := condition[2].Pattern()
			match, valid := row[1].Pattern()
			dst, local := row[2].PathTerm()
			if !ok || !valid || !test.Named || !match.Anchored || !local || condition[2].MarkCount('%')+row[1].MarkCount('%') != 0 ||
				dst.Sigil == '%' && dst.Group > test.Groups || dst.Sigil == '$' && dst.Group > match.Groups {
				return islandDecision{}
			}
			script := dst.ExtensionIs("cgi") || dst.ExtensionIs("php") || dst.ExtensionIs("pl") || dst.ExtensionIs("aspx") || dst.ExtensionIs("jsp")
			input := key.BracedNamespace('%', "http_") || key.IsFold("%{query_string}")
			// A URI condition must bind a path prefix. Testing for an
			// existing file or directory is a different operation.
			dispatch := key.IsFold("%{request_uri}") && condition[2].Initial() == '^' && condition[2].MarkCount('/') >= 2
			if !script || !input && !dispatch {
				return islandDecision{}
			}
			return islandDecision{start: condition[0].RawStart, end: row[3].RawEnd, decoded: r.View != morpheme.ViewRaw,
				recover: true, contextual: true, percentLiteral: true, family: ClassFileUpload}
		default:
			return islandDecision{}
		}
	}
	return islandDecision{}
}

// A bounded file selector can own a handler only inside the matching
// block. Selecting names alone says nothing about interpretation.
func fileSelection(r *morpheme.ColumnRecord) islandDecision {
	n := r.Len()
	if n < 3 {
		return islandDecision{}
	}
	for i := 0; i < n-3; i++ {
		if r.Row(i)[0].Initial() != '#' {
			return islandDecision{}
		}
	}
	open, cmd, close := r.Row(n-3), r.Row(n-2), r.Row(n-1)
	if len(open) != 2 || len(close) != 1 || len(cmd) < 2 || !((open[0].IsFold("<files") && close[0].IsFold("</files>")) ||
		(open[0].IsFold("<filesmatch") && close[0].IsFold("</filesmatch>"))) {
		return islandDecision{}
	}
	p, ok := open[1].QuotedPattern('>')
	if !ok || open[1].MarkCount('%') != 0 {
		return islandDecision{}
	}
	switch {
	case cmd[0].IsFold("sethandler"), cmd[0].IsFold("forcetype"):
		if !p.Named || len(cmd) != 2 || !executableHandler(&cmd[1], cmd[0].IsFold("forcetype")) {
			return islandDecision{}
		}
	case cmd[0].IsFold("addhandler"), cmd[0].IsFold("addtype"):
		if len(cmd) < 3 || !executableHandler(&cmd[1], cmd[0].IsFold("addtype")) {
			return islandDecision{}
		}
		for i := 2; i < len(cmd); i++ {
			if !cmd[i].MarkedSequence('.') {
				return islandDecision{}
			}
		}
	default:
		return islandDecision{}
	}
	return islandDecision{start: open[0].RawStart, end: close[0].RawEnd, decoded: r.View != morpheme.ViewRaw, recover: true, contextual: true, family: ClassFileUpload}
}

// Bind a startup-file setting to its local file. A path or a flag
// alone cannot establish a load. No path is ever opened.
func startupMapping(r morpheme.FieldLayout) islandDecision {
	i := 0
	if r.Is(0, "php_flag") && r.Is(1, "engine") && (r.Is(2, "on") || r.Is(2, "On")) && !r.NewLine(1) && !r.NewLine(2) && r.NewLine(3) {
		i = 3
	}
	key := i
	directive := r.Is(i, "php_value")
	if directive {
		key++
	}
	if !r.Is(key, "auto_prepend_file") && !r.Is(key, "auto_append_file") {
		return islandDecision{}
	}
	if directive {
		if r.NewLine(key) || r.Joined(key+1) {
			return islandDecision{}
		}
	} else if i != 0 || !r.Is(i+1, "=") || r.NewLine(i+1) {
		return islandDecision{}
	}
	if r.NewLine(i+2) || !r.AbsoluteFile(i+2) {
		return islandDecision{}
	}
	start, end, view := r.TermSpan(i, r.Len())
	return islandDecision{start: start, end: end, decoded: view != morpheme.ViewRaw, recover: true, contextual: true, family: ClassFileUpload}
}
