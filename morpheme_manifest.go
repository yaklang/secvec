package secvec

import "github.com/yaklang/minirehs/morpheme"

// Only a text description can explain a model's CRLF vote. This proof
// cannot authorize file contents, filenames on the wire, or a second
// header. It is never used on request fields or on a behavior witness.
func (r *PayloadDetection) manifestCandidate(b []byte) bool {
	if !r.Alert || r.Review || r.Source != PayloadFromModel || r.Family != ClassCRLF || r.Segments != 1 ||
		!r.Evidence.Localized || r.Evidence.Decoded || len(b) > 2048 || !sliceHasPrefixASCII(b, "filename=") {
		return false
	}
	from, to := r.Evidence.ByteStart, r.Evidence.ByteEnd
	if from < 9 || from >= to || to > len(b) {
		return false
	}
	return eqFoldASCII(b[from:to], "\nContent-Type:") || eqFoldASCII(b[from:to], "\r\nContent-Type:")
}

func passiveManifest(w *morpheme.Workspace, raw []byte) bool {
	if w.Status.IsIncomplete() || w.Status&morpheme.StatusInvalidEncoding != 0 {
		return false
	}
	ext, media, body := fileRecordFrame(raw)
	switch string(ext) {
	case "json":
		return eqFoldASCII(media, "application/json") && dataJSONRecord(body, w.PrimaryAtoms(), len(raw)-len(body))
	case "zip":
		if !eqFoldASCII(media, "application/zip") || !operandStarts(body, "PK\x03\x04 ") {
			return false
		}
		body = body[5:]
	case "gz", "tar.gz":
		const magic = "\x1f\u008b\x08 "
		if !eqFoldASCII(media, "application/gzip") || !operandStarts(body, magic) {
			return false
		}
		body = body[len(magic):]
	default:
		return false
	}
	// Consume the *complete* retained sequence in raw coordinates. Every
	// gap must be exactly one ASCII space. A compacted prefix cannot prove
	// a list. No decompression or interpretation of opaque bytes.
	if len(body) == 0 || len(body) > 512 {
		return false
	}
	atoms := w.PrimaryAtoms()
	start := uint32(len(raw) - len(body))
	for len(atoms) > 0 && atoms[0].RawEnd <= start {
		atoms = atoms[1:]
	}
	if len(atoms) == 0 || atoms[0].RawStart != start || int(atoms[len(atoms)-1].RawEnd) != len(raw) {
		return false
	}
	// A slash separates directory labels, never two unrelated terms.
	// Keep raw component bounds. A final dot can belong to a numeric
	// atom (e.g. a date immediately before a file extension).
	var files, words int
	directory := false
	for i, a := range atoms {
		if a.Op == morpheme.OpDiv {
			if a.RawStart <= start || !dataFilename(raw[start:a.RawStart]) || i+1 == len(atoms) || atoms[i+1].RawStart != a.RawEnd {
				return false
			}
			start, directory = a.RawEnd, true
			continue
		}
		end := a.RawEnd
		punct := a.Kind == morpheme.AtomComma || a.Kind == morpheme.AtomColon
		if punct {
			end = a.RawStart
		}
		if i+1 < len(atoms) {
			next := atoms[i+1].RawStart
			if !punct && next == a.RawEnd {
				continue
			}
			if next != a.RawEnd+1 || raw[a.RawEnd] != ' ' {
				return false
			}
		} else if punct {
			return false
		}
		if end <= start || raw[start] == '-' {
			return false
		}
		word := raw[start:end]
		switch {
		case passiveAsset(word):
			files++
		case directory || !dataFilename(word):
			return false
		case a.IsIdentifierLike() || punct && i > 0 && atoms[i-1].IsIdentifierLike():
			words++
		}
		start, directory = a.RawEnd+1, false
	}
	return files > 0 && words > 0
}

func passiveAsset(word []byte) bool {
	stem, ext, ok := takeOperand(word, '.')
	if !ok || len(stem) == 0 || len(word) > 144 || !dataFilename(stem) {
		return false
	}
	switch string(ext) {
	case "txt", "log", "md", "csv", "json", "pdf", "png", "jpg", "jpeg", "docx", "xlsx", "pptx":
		return true
	}
	return false
}
