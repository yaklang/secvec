package secvec

import "github.com/yaklang/minirehs/ragel"

// A complete scalar proof is independent of the pooled vector. Both
// transports consult the same lexical grammar while the scan is live.
// Never pool tokens, operands or source ranges from different tracks.
type scalarProof struct {
	family, chain string
}

func destinationTrack(raw []byte, sc *ragel.Scratch, use destinationUse, origin []byte, urlCarrier bool) (scalarProof, ragel.TrackKind) {
	st := &sc.Stats
	if len(raw) < 6 || len(raw) > maxProofBytes*3 || st.HasFences {
		return scalarProof{}, ragel.TrackRaw
	}
	if st.NullBytes != 0 {
		if st.Freq[0] == 0 && len(raw) <= 256 && nulEncodedNavigation(raw) {
			return scalarProof{ClassOpenRedirect, "scheme_boundary"}, ragel.TrackDecoded
		}
		return scalarProof{}, ragel.TrackRaw
	}
	const syntax = 1<<':' | 1<<'/'
	if st.RawByteMask[0]&syntax != 0 || st.Backslashes != 0 || st.HighBytes != 0 {
		if p := destinationProof(raw, use, origin); p.family != "" {
			return p, ragel.TrackRaw
		}
	}
	if st.HasDecoded && st.NormLen > 0 &&
		(st.NormByteMask[0]&syntax != 0 || st.NormByteMask[1]&(1<<('\\'-64)) != 0 || st.Backslashes != 0 || st.NormHighBytes != 0) &&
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
	if st.HasDecoded && st.NormLen >= 6 && st.NestedLayers <= 2 && (sc.NormBytes()[0] == '\\' || st.NormHighBytes != 0) {
		if p := concealedEndpoint(sc.NormBytes()); p.family != "" {
			return p, ragel.TrackDecoded
		}
	}
	if st.URLEncBytes != 0 || maskHas(&st.RawByteMask, '%') {
		// A carrier would have to expose another percent layer. A
		// non-carrier can instead expose an actual navigation delimiter.
		if !plainURLLayer(raw, st) || !urlCarrier &&
			(st.NormByteMask[0]&syntax != 0 || maskHas(&st.NormByteMask, '\\')) {
			if p := obscuredPercentNavigation(raw, urlCarrier, use, origin); p.family != "" {
				return p, ragel.TrackDecoded
			}
		}
	}
	if st.URLEncBytes != 0 && st.HighBytes == 0 && len(raw) <= 3*maxNumericView &&
		(st.NormHighBytes != 0 || st.EvasionUnicodeHits != 0 || st.LatinFoldHits != 0 || st.NestedLayers == 2) {
		var buf [3 * maxNumericView]byte
		if view, ok := singlePercentDecodeUTF8(raw, false, buf[:0]); ok && len(view) >= 8 {
			if p := destinationProof(view, use, origin); p.family != "" {
				return p, ragel.TrackDecoded
			}
			if p := concealedEndpoint(view); p.family != "" {
				return p, ragel.TrackDecoded
			}
		}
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
	if directoryCue(m[0]) || m[0]&((1<<')')|(1<<'*')|(1<<'=')) == (1<<')')|(1<<'*')|(1<<'=') ||
		(len(b) >= 4 && len(b) <= 512 && m[1]&(1<<('\\'&63)) != 0 && (m[0]&(1<<'*'|1<<'=') != 0 || b[0] == '\\')) {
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
	if len(b) >= 8 && len(b) <= 16384 && (b[0] == '{' || b[0] == '[' || operandStarts(b, "\xef\xbb\xbf{")) &&
		(m[0]&(1<<':'|1<<'"') == 1<<':'|1<<'"' || b[0] == '[' && m[1]&(1<<('['&63)) != 0 || b[0] == '{' && m[0]&(1<<':'|1<<'\'') == 1<<':'|1<<'\'') {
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
		(len(b) <= 64 || m[0]&(1<<'>'|1<<'?'|1<<'('|1<<'=') != 0 || b[0] == 'e' || b[0] == 'E' || b[0] == 's' || b[0] == 'S') {
		return true
	}
	if len(b) >= 10 && len(b) <= 256 && ((b[0] == '_' && m[0]&(1<<'?') != 0) || (b[0] == '*' && m[0]&(1<<'$') != 0) || ((b[0]|32) == 'e' && m[0]&(1<<' ') != 0)) {
		return true
	}
	if len(b) >= 4 && len(b) <= 512 && m[0]&(1<<'\n'|1<<'\r') == 0 &&
		(m[0]&(1<<'.'|1<<':') != 0 || m[3] != 0) &&
		(m[0]&(1<<' '|1<<'\t') == 0 || b[len(b)-1] == ' ' || b[len(b)-1] == '\t' || b[len(b)-1] == '.') {
		return true
	}
	if len(b) >= 12 && len(b) <= maxProofBytes && m[0]&(1<<' '|1<<'\t') != 0 && m[0]&(1<<'/'|1<<'+'|1<<':'|1<<'=') != 0 {
		switch asciiLowerLUT[b[0]] {
		case 'a', 's', 'f', 'o', 'p', 'r', 'c', '.':
			return true
		}
	}
	if len(b) >= 6 && len(b) <= maxProofBytes && m[1]&(1<<(0x60&63)) != 0 && m[0]&(1<<'$'|1<<'#') != 0 {
		return true
	}
	if len(b) >= 5 && len(b) <= maxProofBytes &&
		(m[0]&(1<<'&'|1<<';'|1<<',') != 0 && m[0]&(1<<'=') != 0 ||
			m[0]&(1<<':'|1<<'%') != 0 && (m[0]&(1<<' '|1<<'=') != 0 || b[0] == ':' || b[0] == '/' || sliceHasPrefixASCII(b, "eyj"))) {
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

// plainURLLayer accounts for every escape and the size of one entire
// transport layer. The normalized spelling may differ in letter case, so
// this permits only case-insensitive alphabet or delimiter exclusions.
func plainURLLayer(raw []byte, st *ragel.StreamStats) bool {
	if !st.HasDecoded || st.URLEncBytes == 0 || st.BytesTotal != len(raw) || st.NormLen <= 0 ||
		st.NestedLayers > 1 || st.QueryPlusDecoded || st.NullBytes != 0 ||
		st.HexUniEsc != 0 || st.CommentHits != 0 || st.EvasionUnicodeHits != 0 || st.HTMLEntCount != 0 ||
		st.HighBytes != 0 || st.NormHighBytes != 0 || maskHas(&st.RawByteMask, '+') ||
		maskHas(&st.NormByteMask, '%') {
		return false
	}
	escapes := int(st.Freq['%'])
	return 3*escapes == st.URLEncBytes && len(raw)-st.NormLen == 2*escapes
}

func nonTokenURLLayer(raw []byte, st *ragel.StreamStats) bool {
	return st.URLEncBytes != 0 &&
		(st.NormByteMask[0]&nonEncodedScalarMask0 != 0 || st.NormByteMask[1]&nonEncodedScalarMask1 != 0) &&
		plainURLLayer(raw, st)
}

// Case alone never creates a new candidate. On a form track with a
// member expression, retain the spelling of identifiers after transport
// decoding. The search view can conflate distinct callback parameters.
func scalarTrackProof(raw []byte, sc *ragel.Scratch, form bool) (scalarProof, ragel.TrackKind) {
	st := &sc.Stats
	if encodedBrowserDocument(raw, false) || shiftedBrowserDocument(raw, form) {
		return scalarProof{ClassXSS, "encoded_document"}, ragel.TrackDecoded
	}
	if mayBeEncodedScalarMask(raw, &st.RawByteMask) && !nonTokenURLLayer(raw, st) {
		if p := encodedScalarMasked(raw, &st.RawByteMask); p.family != "" {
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
	var proved []byte
	checkedPercent := false
	if st.HasDecoded && st.NormLen > 0 && (len(raw) != st.NormLen || st.QueryPlusDecoded || st.CommentHits != 0 || st.HighBytes != 0) {
		b := sc.NormBytes()
		if scalarCue(b, &st.NormByteMask) {
			const maxExpression = 768
			if form && (st.URLEncBytes != 0 || st.QueryPlusDecoded) && len(raw) <= 3*maxExpression && len(b) <= maxExpression &&
				maskHas(&st.NormByteMask, '.') && (maskHas(&st.NormByteMask, '(') || maskHas(&st.NormByteMask, '=')) {
				var original [3 * maxExpression]byte
				if v, ok := singlePercentDecodeUTF8(raw, true, original[:0]); ok && eqFoldASCII(v, b) {
					b = v
					// Strict decoding succeeded, so the spelling cannot
					// contain a NUL that the private decoder would retain.
					checkedPercent = true
				}
			}
			if p := proveScalarMasked(b, &st.NormByteMask); p.family != "" {
				return p, ragel.TrackDecoded
			}
			proved = b
		}
		if st.NormHighBytes != 0 || st.NormByteMask[0]&(1<<'\r') != 0 {
			if fp := foldedScalarProof(b); fp.family != "" {
				return fp, ragel.TrackDecoded
			}
		}
		if cp := encodedCRLFTracks(raw, b, false, &st.RawByteMask, &st.NormByteMask); cp.family != "" {
			return cp, ragel.TrackDecoded
		}
	} else if st.RawByteMask[0]&(1<<'%'|1<<'$') != 0 || st.HighBytes != 0 {
		if cp := encodedCRLFTracks(raw, nil, false, &st.RawByteMask, nil); cp.family != "" {
			return cp, ragel.TrackDecoded
		}
	}
	if !checkedPercent && st.URLEncBytes != 0 && len(raw) <= 3*maxProofBytes {
		var ubuf [3 * maxProofBytes]byte
		var mask [4]uint64
		if dec, ok := singlePercentDecodeKeepNulMask(raw, form, ubuf[:0], &mask); ok && len(dec) <= maxProofBytes && string(dec) != string(proved) {
			if p := proveScalarMasked(dec, &mask); p.family != "" {
				return p, ragel.TrackDecoded
			}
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
	if p := proveScalar(b); p.family != "" {
		return p
	}
	tb := trimScalar(b)
	if directoryFoldedWildcard(tb) {
		return scalarProof{ClassNoSQLiLDAPi, "folded_directory_filter"}
	}
	if foldedSystemTraversal(tb) {
		return scalarProof{ClassPathTraversal, "folded_system_path"}
	}
	if findByte(tb, '%') >= 0 && findByte(raw, '%') < 0 {
		var decBuf [maxNumericView]byte
		if dec, ok := singlePercentDecodeUTF8(tb, false, decBuf[:0]); ok && len(dec) < len(tb) {
			if p := proveScalar(dec); p.family != "" {
				return p
			}
			if inlineBrowserAction(dec) {
				return scalarProof{ClassXSS, "folded_browser_action"}
			}
			if foldedSystemTraversal(dec) {
				return scalarProof{ClassPathTraversal, "folded_system_path"}
			}
		}
	}
	if transportedSQL(tb, false) {
		return scalarProof{ClassSQLi, "folded_sql_predicate"}
	}
	return scalarProof{}
}

func foldedSystemTraversal(b []byte) bool {
	if len(b) < 12 || len(b) > 512 {
		return false
	}
	dots := false
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '.' && b[i+1] == '.' && (b[i+2] == '/' || b[i+2] == '\\') {
			dots = true
			break
		}
	}
	if !dots {
		return false
	}
	for _, target := range [...]string{"/etc/passwd", "/etc/password", "/etc/shadow", "/etc/hosts", "/proc/self/", "windows/win.ini", "windows\\win.ini"} {
		if sliceHasSuffixASCII(b, target) {
			return true
		}
	}
	return false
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
	m := computeBytePresenceMask(b)
	return proveScalarMasked(b, &m)
}

// Reuse the track's presence mask. Decoded private views accumulate a
// separate mask as they are written. None of these gates supplies evidence.
func proveScalarMasked(b []byte, m *[4]uint64) scalarProof {
	// A path alphabet has no assignment, quote, grouping, command
	// separator or control. Percent-encoded records and a literal filename
	// still belong to this view. Keep option and native grammars separate.
	if len(b) >= 8 && len(b) <= maxProofBytes && b[0] != '-' && uploadPathAlphabet(m) {
		facts := classifyScalarLiterals(b, m)
		if p := uploadFilenameTokens(b, false, m, facts); p.family != "" {
			return p
		}
		if maskHas(m, '_') {
			if p := uploadConfigTokens(b, m, facts); p.family != "" {
				return p
			}
		}
		return hppScalarTokens(nil, b, m, facts)
	}
	if (m[0]&(1<<' '|1<<'\t'|1<<'>') != 0 || maskHas(m, '|') || maskHas(m, '^')) && linkedCommandMasked(b, m) || embeddedOperation(b) ||
		m[0]&(1<<'#'|1<<';') == 1<<'#'|1<<';' && quotedOperation(b) ||
		maskHas(m, '(') && nativeExpression(trimScalar(b)) {
		return scalarProof{ClassCMDi, "linked_command"}
	}
	if len(b) >= 8 && len(b) <= 512 && b[0] == '-' && executionOption(b) {
		return scalarProof{ClassCMDi, "execution_option"}
	}
	if len(b) > 9 && sliceHasPrefixASCII(b, "vbscript:") && browserActionCall(b[9:]) {
		return scalarProof{ClassXSS, "script_destination"}
	}
	if maskHas(m, '|') && transferReceiver(b) {
		return scalarProof{ClassCMDi, "transfer_pipeline"}
	}
	const binding = 1<<'=' | 1<<';' | 1<<'$'
	if len(b) >= 4 && len(b) <= 192 && (m[0]&(1<<'\''|1<<'"') != 0 && splitProgram(b) || m[0]&binding == binding && boundProgram(b)) {
		return scalarProof{ClassCMDi, "constructed_program"}
	}
	// Whole substitutions, command boundaries, quoted byte sequences
	// and interrupted addresses each require their own punctuation.
	if (tailCue(m) || m[0]&(1<<'$'|1<<'\'') == 1<<'$'|1<<'\'' ||
		maskHas(m, '.') && (m[0]&(1<<8|1<<'\f'|1<<'\v'|1<<'%') != 0 || maskHas(m, 0x85) || maskHas(m, 0xe2))) && interruptedOperationMasked(b, m) {
		return scalarProof{ClassCMDi, "shell_command"}
	}
	if (maskHas(m, '\n') || maskHas(m, '=') && (maskHas(m, 0x60) || maskHas(m, '$'))) && commandRecord(b) {
		return scalarProof{ClassCMDi, "embedded_command"}
	}
	orig := b
	b = trimScalar(b)
	var parsed scalarProof
	var jsonFacts argumentFacts
	read := len(b) >= 8 && len(b) <= 1024 && (b[0] == '{' || b[0] == '[') && m[2]|m[3] == 0 &&
		m[0]&((1<<32-1)|1<<'\''|1<<'$') == 0 && !maskHas(m, '\\')
	if read {
		parsed, _ = readArgumentView(b, nil, &jsonFacts)
	}
	if !jsonFacts.ordinary {
		if p := jsonLargeStructuralProof(b); p.family != "" {
			return p
		}
	}
	facts := classifyScalarLiterals(b, m)
	if len(orig) >= 4 && len(orig) <= 512 {
		fileFacts := facts
		if len(b) != len(orig) {
			fileFacts = unknownScalarFacts
		}
		if p := uploadFilenameTokens(orig, false, m, fileFacts); p.family != "" {
			return p
		}
	}
	if len(b) >= 4 && len(b) <= 512 {
		if len(b) != len(orig) {
			pm := computeBytePresenceMask(b)
			if p := uploadFilenameTokens(b, false, &pm, facts); p.family != "" {
				return p
			}
		}
		if (maskHas(m, '\\') || maskHas(m, '*') && m[0]&(1<<'('|1<<')') != 0) && directoryTransition(b) {
			return scalarProof{ClassNoSQLiLDAPi, "directory_boundary"}
		}
	}
	if len(b) >= 6 && len(b) < 8 {
		return serverScriptProofMasked(b, m)
	}
	if len(b) < 8 || len(b) > maxProofBytes {
		return scalarProof{}
	}
	// Config directives have a tag, a whitespace separator, an
	// underscored option, a key/value attribute or an archive signature.
	if m[0]&(1<<'<'|1<<' '|1<<'\t'|1<<'='|1<<3) != 0 || maskHas(m, '_') || maskHas(m, '\\') {
		if p := uploadConfigTokens(b, m, facts); p.family != "" {
			return p
		}
	}
	if m[0]&(1<<'='|1<<':') != 0 && facts.has(sfType) && uploadContentType.possible(m) &&
		(uploadName.possible(m) || uploadDisposition.possible(m)) {
		if p := uploadPartExcerptProof(b); p.family != "" {
			return p
		}
	}
	if p := hppScalarTokens(nil, b, m, facts); p.family != "" {
		return p
	}
	if nativeProgramPath(b) && completeLaunchBytes(b) {
		return scalarProof{ClassCMDi, "shell_command"}
	}
	if !read {
		parsed = structuredArgument(b)
	}
	if parsed.family != "" {
		return parsed
	}
	if !jsonFacts.ordinary {
		if p := jsonParserDifferential(b, true); p.family != "" {
			return p
		}
	}
	if b[0] == '*' || b[0] == '_' || m[0]&(1<<' '|1<<'\t'|1<<'('|1<<'\''|1<<'"'|1<<'$') != 0 {
		if p := nosqlScalarMasked(b, m); p.family != "" {
			return p
		}
	}
	if m[0]&(1<<'*'|1<<'('|1<<'>'|1<<'<'|1<<'?') != 0 && sqlDocumentPredicate(b) {
		return scalarProof{ClassSQLi, "document_predicate"}
	}
	if b[0] == '<' || m[0]&(1<<'('|1<<'=') != 0 {
		if chain := browserScalar(b); chain != "" {
			if chain == "process_invocation" {
				return scalarProof{ClassCMDi, chain}
			}
			return scalarProof{ClassXSS, chain}
		}
	}
	return serverScriptProofMasked(b, m)
}

func (s *payloadStream) scalarWitness(r *PayloadDetection) bool {
	st := &s.ws.sc.Stats
	lexical := s.lexicalBytes()
	if r.Alert || r.Prediction.AllowlistVetoed || s.sum.inCodeFence || st.HasFences ||
		len(s.bytes) != len(s.raw) || st.BytesTotal != len(lexical) {
		return false
	}
	if st.NullBytes != 0 {
		if st.Freq[0] == 0 && len(lexical) >= 9 && len(lexical) <= 256 && nulEncodedNavigation(lexical) {
			r.Alert, r.Review, r.Family = true, false, ClassOpenRedirect
			r.Source, r.Risk = PayloadFromBehavior, 1
			r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteEnd: len(s.bytes), DominantChain: "scheme_boundary", Decoded: true}
			return true
		}
		if p := uploadFilenameProof(s.raw, false); p.family != "" {
			r.Alert, r.Review, r.Family = true, false, p.family
			r.Source, r.Risk = PayloadFromBehavior, 1
			r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteEnd: len(s.bytes), DominantChain: p.chain, Decoded: st.RawByteMask[0]&1 == 0}
			return true
		}
		if st.RawByteMask[0]&1 == 0 {
			if st.RawByteMask[0]&(1<<'\n') != 0 {
				if p := requestRecordProof(s.raw); p.family != "" {
					r.Alert, r.Review, r.Family = true, false, p.family
					r.Source, r.Risk = PayloadFromBehavior, 1
					r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteStart: p.start, ByteEnd: p.end, DominantChain: p.chain, Decoded: p.decoded}
					return true
				}
			}
			if p := uploadPartExcerptProof(s.raw); p.family != "" {
				r.Alert, r.Review, r.Family = true, false, p.family
				r.Source, r.Risk = PayloadFromBehavior, 1
				r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteEnd: len(s.bytes), DominantChain: p.chain, Decoded: true}
				return true
			}
		}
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
		p, tr = destinationTrack(lexical, s.ws.sc, incidentalDestination, nil, false)
	}
	if p.family == "" && st.URLEncBytes > 0 && encodedBrowserDocument(lexical, true) {
		p, tr = scalarProof{ClassXSS, "encoded_document"}, ragel.TrackDecoded
	}
	if p.family == "" && folded && foldedSQLRole(s.raw) != noSQLRole {
		p, tr = scalarProof{ClassSQLi, "obscured_query"}, ragel.TrackDecoded
	}
	if p.family == "" {
		return false
	}
	r.Alert, r.Review, r.Family = true, false, p.family
	r.Source, r.Risk = PayloadFromBehavior, 1
	r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteEnd: len(s.bytes), DominantChain: p.chain, Decoded: folded || tr == ragel.TrackDecoded}
	return true
}
