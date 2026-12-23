package secvec

import "github.com/yaklang/minirehs/ragel"

// A complete scalar proof is independent of the pooled vector. Both
// transports consult the same lexical grammar while the scan is live.
// Never pool tokens, operands or source ranges from different tracks.
type scalarProof struct {
	family, chain string
}

func destinationTrack(raw []byte, sc *ragel.Scratch, use destinationUse, origin []byte) (scalarProof, ragel.TrackKind) {
	st := &sc.Stats
	if len(raw) < 6 || len(raw) > maxProofBytes*3 || st.NullBytes != 0 || st.HasFences {
		return scalarProof{}, ragel.TrackRaw
	}
	const syntax = 1<<':' | 1<<'/'
	if st.RawByteMask[0]&syntax != 0 || st.Backslashes != 0 || st.HighBytes != 0 {
		if p := destinationProof(raw, use, origin); p.family != "" {
			return p, ragel.TrackRaw
		}
	}
	if st.HasDecoded && st.NormLen > 0 && (st.NormByteMask[0]&syntax != 0 || st.Backslashes != 0 || st.NormHighBytes != 0) &&
		(st.URLEncBytes > 0 || st.HexUniEsc > 0 || st.HighBytes > 0) && st.NestedLayers <= 2 {
		if p := destinationProof(sc.NormBytes(), use, origin); p.family != "" {
			return p, ragel.TrackDecoded
		}
	}
	if st.HighBytes != 0 || raw[0] == '\\' {
		if p := concealedEndpoint(raw); p.family != "" {
			return p, ragel.TrackDecoded
		}
	}
	if st.HasDecoded && st.NormLen >= 6 && st.NestedLayers <= 1 && (sc.NormBytes()[0] == '\\' || st.NormHighBytes != 0) {
		return concealedEndpoint(sc.NormBytes()), ragel.TrackDecoded
	}
	return scalarProof{}, ragel.TrackRaw
}

const maxProofBytes = 2048

// No scalar production starts with a product/version token or a URL
// authority. A slash introducing a script comment remains eligible.
// Native paths and registered launches are handled independently.
func scalarProduct(b []byte) bool {
	if len(b) < 3 || !isASCIIAlphaByte(b[0]) {
		return false
	}
	for i := 1; i+1 < len(b) && i <= 16; i++ {
		if b[i] == '/' {
			return b[i+1] != '*' && b[i+1] != '/'
		}
		if b[i] == ':' {
			return i > 1 && b[i+1] == '/'
		}
		if !sqlNameByte(b[i]) && b[i] != '$' {
			break
		}
	}
	return false
}

func scalarCue(b []byte, m *[4]uint64) bool {
	if len(b) >= 10 && len(b) <= 160 && m[0]&(1<<'.') != 0 &&
		(m[0]&(1<<8|1<<'\f'|1<<'\v'|1<<'%') != 0 || m[2]&(1<<(0x85&63)) != 0 || m[3]&(1<<(0xe2&63)) != 0) {
		return true
	}
	if directoryCue(m[0]) {
		return true
	}
	if len(b) >= 10 && len(b) <= 512 && b[0] == '\\' && b[len(b)-1] == '}' {
		return true
	}
	if len(b) >= 6 && len(b) <= 512 && m[0]&(1<<' '|1<<'\t') != 0 &&
		(m[0]&(1<<'>'|1<<';'|1<<'\''|1<<'"') != 0 || m[1]&(1<<('^'&63)|1<<('|'&63)) != 0 ||
			(b[2] == ' ' || b[2] == '\t') && (string(b[:2]) == "mv" || string(b[:2]) == "cp" || string(b[:2]) == "dd")) {
		return true
	}
	if len(b) >= 8 && len(b) <= maxProofBytes && (b[0] == '{' || b[0] == '[') && m[0]&(1<<':'|1<<'"') == 1<<':'|1<<'"' {
		return true
	}
	if len(b) >= 12 && len(b) <= maxProofBytes && (m[0]&(1<<'\n') != 0 || m[1]&(1<<(0x60&63)) != 0 && m[0]&(1<<'=') != 0) {
		return true
	}
	if len(b) >= 8 && len(b) <= 512 && b[0] == '-' && m[0]&(1<<' '|1<<'\t'|1<<'=') != 0 {
		return true
	}
	if len(b) >= 12 && len(b) <= 8192 && m[1]&(1<<('|'&63)) != 0 {
		return true
	}
	if len(b) >= 4 && len(b) <= maxNumericView && m[0]&(1<<'\''|1<<'"') != 0 &&
		(len(b) <= 64 || m[0]&(1<<'>'|1<<'?'|1<<'(') != 0) {
		return true
	}
	if m[0]&((1<<'/')|(1<<':')) != 0 && scalarProduct(b) {
		return false
	}
	if len(b) >= 3 && len(b) <= 192 && tailCue(m) {
		return true
	}
	if len(b) < 8 || len(b) > maxProofBytes {
		return false
	}
	if m[0]&(1<<':') != 0 && nativeProgramPath(b) {
		return true
	}
	const syntax = (1 << '<') | (1 << '(') | (1 << '=')
	if m[0]&syntax == 0 {
		return false
	}
	if m[0]&((1<<'<')|(1<<'.')|(1<<'?')) != 0 {
		return true
	}
	if m[0]&(1<<'(') == 0 {
		return false
	}
	b = browserSpace(b)
	if m[1]&(1<<('['&63)) != 0 {
		return true
	}
	return sliceHasPrefixASCII(b, "new") && len(b) > 3 && trimWSLUT[b[3]] || sliceHasPrefixASCII(b, "javascript:") || sliceHasPrefixASCII(b, "vbscript:")
}

// nonEncodedScalarMask0 / nonEncodedScalarMask1 mark ASCII bytes (< 128) outside
// the union of Base64 ([A-Za-z0-9+/=-_]) and percent ('%'). Any raw input
// containing a byte outside that union (or >= 128) cannot pass encodedScalar.
var nonEncodedScalarMask0, nonEncodedScalarMask1 = func() (uint64, uint64) {
	var m0, m1 uint64 = ^uint64(0), ^uint64(0)
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=-_%"
	for i := 0; i < len(alpha); i++ {
		c := alpha[i]
		if c < 64 {
			m0 &^= uint64(1) << c
		} else {
			m1 &^= uint64(1) << (c - 64)
		}
	}
	return m0, m1
}()

func mayBeEncodedScalarMask(raw []byte, m *[4]uint64) bool {
	return len(raw) >= 8 && len(raw) <= 384 &&
		(m[2]|m[3]) == 0 && (m[0]&nonEncodedScalarMask0) == 0 && (m[1]&nonEncodedScalarMask1) == 0
}

// Case alone never creates a new candidate. On a form track with a
// member expression, retain the spelling of identifiers after transport
// decoding. The search view can conflate distinct callback parameters.
func scalarTrackProof(raw []byte, sc *ragel.Scratch, form bool) (scalarProof, ragel.TrackKind) {
	st := &sc.Stats
	if (len(raw) >= 38 && (raw[0]|0x20) == 'd' && encodedBrowserDocument(raw, false)) ||
		(len(raw) >= 14 && (form && raw[0] == '%' || !form && raw[0] == '+' && raw[len(raw)-1] == '-') && shiftedBrowserDocument(raw, form)) {
		return scalarProof{ClassXSS, "encoded_document"}, ragel.TrackDecoded
	}
	if mayBeEncodedScalarMask(raw, &st.RawByteMask) {
		if p := encodedScalar(raw); p.family != "" {
			return p, ragel.TrackDecoded
		}
	}
	if scalarCue(raw, &st.RawByteMask) {
		if p := proveScalarMasked(raw, &st.RawByteMask); p.family != "" {
			return p, ragel.TrackRaw
		}
	}
	if st.HighBytes != 0 || st.RawByteMask[0]&(1<<'\r') != 0 {
		if p := foldedScalarProof(raw); p.family != "" {
			return p, ragel.TrackDecoded
		}
	}
	if st.HasDecoded && st.NormLen > 0 && (len(raw) != st.NormLen || st.QueryPlusDecoded || st.CommentHits != 0 || st.HighBytes != 0) {
		b := sc.NormBytes()
		if scalarCue(b, &st.NormByteMask) {
			const maxExpression = 768
			if form && (st.URLEncBytes != 0 || st.QueryPlusDecoded) && len(raw) <= 3*maxExpression && len(b) <= maxExpression &&
				maskHas(&st.NormByteMask, '.') && (maskHas(&st.NormByteMask, '(') || maskHas(&st.NormByteMask, '=')) {
				var original [3 * maxExpression]byte
				if v, ok := singlePercentDecodeUTF8(raw, true, original[:0]); ok && eqFoldASCII(v, string(b)) {
					b = v
				}
			}
			if p := proveScalarMasked(b, &st.NormByteMask); p.family != "" {
				return p, ragel.TrackDecoded
			}
		}
		if st.NormHighBytes != 0 || st.NormByteMask[0]&(1<<'\r') != 0 {
			return foldedScalarProof(b), ragel.TrackDecoded
		}
	}
	return scalarProof{}, ragel.TrackRaw
}

func foldedScalarProof(raw []byte) scalarProof {
	if len(raw) > maxNumericView || len(raw) < 3 {
		return scalarProof{}
	}
	var view [maxNumericView]byte
	n := foldScalarSyntax(raw, &view, false)
	if n == 0 {
		return scalarProof{}
	}
	b := view[:n]
	if completeLaunchBytes(b) {
		return scalarProof{ClassCMDi, "folded_launch"}
	}
	// A compatibility glyph can change a tag, an attribute, or the
	// action inside it. Verify the complete element in one view.
	if inlineBrowserAction(b) {
		return scalarProof{ClassXSS, "folded_browser_action"}
	}
	if raw[0] >= 0x80 && b[0] == '<' && foldedEntityCall(b) {
		return scalarProof{ClassXSS, "folded_entity_call"}
	}
	// An ordinary external script include is common in source listings.
	// Require the alternate view to change the tag name itself. A
	// non-ASCII character in a path or label is not enough.
	if sliceHasPrefixASCII(b, "<script") && !sliceHasPrefixASCII(trimScalar(raw), "<script") {
		t, tail, ok := readBrowserTag(b)
		if ok && eqFoldASCII(t.name, "script") && !t.selfClosing && eqFoldASCII(trimScalar(tail), "</script>") &&
			browserAuthority(t.dest) && (len(t.kind) == 0 || eqFoldASCII(t.kind, "module") ||
			eqFoldASCII(t.kind, "text/javascript") || eqFoldASCII(t.kind, "application/javascript")) {
			return scalarProof{ClassXSS, "external_script"}
		}
	}
	return proveScalar(b)
}

func trimScalar(b []byte) []byte {
	for len(b) > 0 && trimWSLUT[b[0]] {
		b = b[1:]
	}
	for len(b) > 0 && trimWSLUT[b[len(b)-1]] {
		b = b[:len(b)-1]
	}
	return b
}

func nativeProgramPath(b []byte) bool {
	return len(b) >= 8 && b[1] == ':' && (b[2] == '\\' || b[2] == '/') && isASCIIAlphaByte(b[0])
}

func proveScalar(b []byte) scalarProof {
	var m [4]uint64
	for _, c := range b {
		m[c>>6] |= uint64(1) << (c & 63)
	}
	return proveScalarMasked(b, &m)
}

func canMatchLinkedCommand(b []byte, m *[4]uint64) bool {
	if len(b) < 6 || len(b) > 512 {
		return false
	}
	if m[0]&(1<<'>') != 0 || m[1]&(1<<('|'&63)|1<<('^'&63)) != 0 {
		return m[0]&(1<<' '|1<<'\t') != 0 || m[1]&(1<<('|'&63)) != 0
	}
	if m[0]&(1<<' '|1<<'\t') == 0 {
		return false
	}
	switch b[0] {
	case '/', 's', 'e', 'm', 'c', 'd', 'w':
		op, _ := programWord(b)
		switch string(programBase(op)) {
		case "ssh", "set", "eval", "mv", "cp", "dd", "cat", "wget", "while":
			return true
		}
	}
	return false
}

func canMatchEmbeddedOperation(b []byte, m *[4]uint64) bool {
	if len(b) < 6 || len(b) > 512 {
		return false
	}
	switch asciiLowerLUT[b[0]] {
	case '\\':
		return true
	case 's':
		return m[0]&(1<<'(') != 0
	case 'h':
		return b[len(b)-1] == '#' && m[0]&(1<<'?'|1<<'=') == (1<<'?'|1<<'=')
	}
	return false
}

func canMatchInterruptedOperation(b []byte, m *[4]uint64) bool {
	if len(b) < 3 || len(b) > 192 {
		return false
	}
	return tailCue(m) ||
		(m[0]&(1<<'$'|1<<'\'') == (1<<'$'|1<<'\'') && m[1]&(1<<('\\'&63)) != 0) ||
		(m[0]&(1<<'.') != 0 && (m[0]&(1<<8|1<<'\f'|1<<'\v'|1<<'%') != 0 || (m[2]|m[3]) != 0))
}

func proveScalarMasked(b []byte, m *[4]uint64) scalarProof {
	tb := trimScalar(b)
	if (canMatchLinkedCommand(b, m) && linkedCommand(b)) ||
		(canMatchEmbeddedOperation(b, m) && embeddedOperation(b)) ||
		(m[0]&(1<<'#'|1<<';') == (1<<'#'|1<<';') && quotedOperation(b)) ||
		(m[0]&(1<<'(') != 0 && nativeExpression(tb)) {
		return scalarProof{ClassCMDi, "linked_command"}
	}
	if len(b) >= 8 && len(b) <= 512 && b[0] == '-' && executionOption(b) {
		return scalarProof{ClassCMDi, "execution_option"}
	}
	if len(b) > 9 && (b[0]|0x20) == 'v' && sliceHasPrefixASCII(b, "vbscript:") && browserActionCall(b[9:]) {
		return scalarProof{ClassXSS, "script_destination"}
	}
	if m[1]&(1<<('|'&63)) != 0 && transferReceiver(b) {
		return scalarProof{ClassCMDi, "transfer_pipeline"}
	}
	if len(b) >= 4 && ((len(b) <= 64 && m[0]&(1<<'\''|1<<'"') != 0 && splitProgram(b)) ||
		(len(b) <= 192 && m[0]&(1<<';'|1<<'='|1<<'$') == (1<<';'|1<<'='|1<<'$') && boundProgram(b))) {
		return scalarProof{ClassCMDi, "constructed_program"}
	}
	if canMatchInterruptedOperation(b, m) && interruptedOperation(b) {
		return scalarProof{ClassCMDi, "shell_command"}
	}
	if (m[0]&(1<<'\n') != 0 || (m[0]&(1<<'=') != 0 && (m[0]&(1<<'$') != 0 || m[1]&(1<<(0x60&63)) != 0))) && commandRecord(b) {
		return scalarProof{ClassCMDi, "embedded_command"}
	}
	b = tb
	if len(b) < 8 || len(b) > maxProofBytes {
		return scalarProof{}
	}
	if directoryCue(m[0]) && directoryTransition(b) {
		return scalarProof{ClassNoSQLiLDAPi, "directory_boundary"}
	}
	if m[0]&(1<<':') != 0 && nativeProgramPath(b) && completeLaunchBytes(b) {
		return scalarProof{ClassCMDi, "shell_command"}
	}
	if (b[0] == '{' || b[0] == '[') && len(b) <= maxProofBytes {
		if p := structuredArgument(b); p.family != "" {
			return p
		}
	}
	if (isASCIIAlphaByte(b[0]) || b[0] == '_') &&
		(m[0]&(1<<'*'|1<<'('|1<<':'|1<<'>'|1<<'-') != 0 || m[1]&(1<<('['&63)|1<<('@'&63)) != 0) &&
		sqlDocumentPredicate(b) {
		return scalarProof{ClassSQLi, "document_predicate"}
	}
	if b[0] == '<' || (len(b) >= 9 && len(b) <= 768 &&
		(isASCIIAlphaByte(b[0]) || b[0] == '$' || b[0] == '_' || b[0] == '(' || b[0] == '?' || b[0] == '{') &&
		(m[0]&(1<<'('|1<<'='|1<<':') != 0 || m[1]&(1<<(0x60&63)) != 0)) {
		if chain := browserScalar(b); chain != "" {
			if chain == "process_invocation" {
				return scalarProof{ClassCMDi, chain}
			}
			return scalarProof{ClassXSS, chain}
		}
	}
	return scalarProof{}
}

func (s *payloadStream) scalarWitness(r *PayloadDetection) bool {
	st := &s.ws.sc.Stats
	lexical := s.lexicalBytes()
	if r.Alert || r.Prediction.AllowlistVetoed || s.sum.inCodeFence || st.HasFences ||
		len(s.bytes) != len(s.raw) || st.BytesTotal != len(lexical) || st.NullBytes != 0 {
		return false
	}
	// A pre-scan alphabet conversion shortens the lexical track. Validate
	// its end marker, and keep the original spelling for all subranges.
	folded := s.ws.mathFoldCount != 0
	if folded && (len(s.ws.mathFoldOff) != len(lexical)+1 || int(s.ws.mathFoldOff[len(lexical)]) != len(s.raw)) {
		return false
	}
	if st.RawByteMask[0]&(1<<'\n') != 0 {
		if p := requestRecordProof(s.raw); p.family != "" {
			r.Alert, r.Review, r.Family = true, false, p.family
			r.Source, r.Risk = PayloadFromBehavior, 1
			r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteStart: p.start, ByteEnd: p.end, DominantChain: p.chain, Decoded: p.decoded}
			return true
		}
	}
	if len(s.raw) >= 256 && interruptedFieldMask(&st.RawByteMask) && s.fieldWitness(r) {
		return true
	}
	p, tr := scalarTrackProof(lexical, s.ws.sc, false)
	if p.family == "" {
		p, tr = destinationTrack(lexical, s.ws.sc, incidentalDestination, nil)
	}
	if p.family == "" && st.URLEncBytes > 0 && encodedBrowserDocument(lexical, true) {
		p, tr = scalarProof{ClassXSS, "encoded_document"}, ragel.TrackDecoded
	}
	if p.family == "" {
		return false
	}
	r.Alert, r.Review, r.Family = true, false, p.family
	r.Source, r.Risk = PayloadFromBehavior, 1
	r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteEnd: len(s.bytes), DominantChain: p.chain, Decoded: folded || tr == ragel.TrackDecoded}
	return true
}
