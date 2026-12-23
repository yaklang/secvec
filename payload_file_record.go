package secvec

// A textual file summary can contain a single MIME declaration. It is
// neither an actual multipart attachment nor a way to validate binary
// uploads. A disposition, additional header, active suffix or opaque body
// disqualifies it. Only the CRLF interpretation can be resolved here.
func plainFileRecord(b []byte) bool {
	if len(b) < 30 || len(b) > 2048 || !sliceHasPrefixASCII(b, "filename=") {
		return false
	}
	name, rest, ok := takeOperand(b[9:], '\n')
	if !ok || len(name) == 0 || len(name) > 144 {
		return false
	}
	cr := name[len(name)-1] == '\r'
	if cr {
		name = name[:len(name)-1]
	}
	stem, ext, ok := takeOperand(name, '.')
	if !ok || len(stem) == 0 || !dataFilename(stem) {
		return false
	}
	media, body, ok := takeOperand(rest, '\n')
	if !ok || !sliceHasPrefixASCII(media, "content-type:") {
		return false
	}
	if cr {
		if media[len(media)-1] != '\r' || !operandStarts(body, "\r\n") {
			return false
		}
		media, body = media[:len(media)-1], body[2:]
	} else {
		if len(body) == 0 || body[0] != '\n' || media[len(media)-1] == '\r' {
			return false
		}
		body = body[1:]
	}
	media = trimASCIISpaceBytes(media[13:])
	if len(body) < 4 {
		return false
	}
	switch string(ext) {
	case "txt":
		return eqFoldASCII(media, "text/plain") && dataDescription(body)
	case "csv":
		return eqFoldASCII(media, "text/csv") && plainCSV(body)
	case "json":
		return eqFoldASCII(media, "application/json") && dataJSONRecord(body)
	case "pdf":
		if !eqFoldASCII(media, "application/pdf") || len(body) < 11 || !operandStarts(body, "%PDF-") ||
			!jsonDigit(body[5]) || body[6] != '.' || !jsonDigit(body[7]) {
			return false
		}
		body = body[8:]
		if operandStarts(body, "\r\n") {
			body = body[2:]
		} else if len(body) > 0 && body[0] == '\n' {
			body = body[1:]
		}
	case "png":
		if !eqFoldASCII(media, "image/png") || !operandStarts(body, "\u0089PNG\r\n\x1a\n") {
			return false
		}
		body = body[len("\u0089PNG\r\n\x1a\n"):]
	case "jpg", "jpeg":
		const start = "\u00ff\u00d8\u00ff\u00e0 JFIF"
		const end = "\u00ff\u00d9"
		if !eqFoldASCII(media, "image/jpeg") || !operandStarts(body, start) {
			return false
		}
		body = body[len(start):]
		if len(body) >= len(end) && string(body[len(body)-len(end):]) == end {
			body = body[:len(body)-len(end)]
		}
	case "mp4":
		if !eqFoldASCII(media, "video/mp4") || !operandStarts(body, "ftypmp4") || len(body) < 8 || !jsonDigit(body[7]) {
			return false
		}
		body = body[8:]
	case "docx", "xlsx", "pptx":
		const office = "application/vnd.openxmlformats-officedocument."
		kind := "wordprocessingml.document"
		if string(ext) == "xlsx" {
			kind = "spreadsheetml.sheet"
		} else if string(ext) == "pptx" {
			kind = "presentationml.presentation"
		}
		if !sliceHasPrefixASCII(media, office) || !eqFoldASCII(media[len(office):], kind) || !operandStarts(body, "PK\x03\x04") {
			return false
		}
		body = body[4:]
	default:
		return false
	}
	return dataDescription(body)
}

func dataFilename(b []byte) bool {
	for len(b) > 0 {
		if b[0] == '-' || b[0] == '_' {
			b = b[1:]
			continue
		}
		n := cellGlyph(b, true)
		if n == 0 {
			return false
		}
		b = b[n:]
	}
	return true
}

// Require a short prose description. The whitelist excludes markup,
// formulas, encoded separators, paths, additional fields and controls.
func dataDescription(b []byte) bool {
	if len(b) > 512 {
		return false
	}
	words := 0
	letter := false
	for len(b) > 0 {
		if b[0] == ' ' || b[0] == ',' || b[0] == '.' || b[0] == '-' || b[0] == '_' {
			letter = false
			b = b[1:]
			continue
		}
		n := cellGlyph(b, true)
		if n == 0 {
			return false
		}
		if !letter && !jsonDigit(b[0]) {
			words++
		}
		letter = true
		b = b[n:]
	}
	return words >= 2
}

// Literal quotes use the same key, label and object stack as entity
// records. Only the delimiter and primitive reader differ. A partial
// field, second record or duplicate key cannot certify a file summary.
func dataJSONRecord(b []byte) bool {
	if len(b) < 6 || len(b) > maxEntityRecord || b[0] != '{' || b[1] != '"' || b[len(b)-1] != '}' {
		return false
	}
	var s entityRecordState
	s.Reset()
	for i := 2; i < len(b); {
		c := b[i]
		if s.depth == 0 || c == '&' {
			return false
		}
		switch {
		case c == '"':
			if s.width != 0 || s.quoted && s.key && !fileProperty(b[i-s.size:i]) || !s.quote() {
				return false
			}
		case !s.quoted && c == ' ':
		case !s.quoted && (jsonDigit(c) || c == '-' || c == 't' || c == 'f' || c == 'n'):
			i = s.g.readScalar(b, i)
			if s.g.bad {
				return false
			}
			continue
		default:
			if !s.consume(c) {
				return false
			}
		}
		i++
	}
	return s.depth == 0 && !s.g.bad && s.g.state.AfterValue()
}

func fileProperty(b []byte) bool {
	switch argumentMember(b) {
	case userMember, userNameMember:
		return true
	case identityMember:
		return eqFoldASCII(b, "id")
	case otherMember:
		return dataProperty(b) && !eqFoldASCII(b, "script") && !eqFoldASCII(b, "eval")
	}
	return false
}
