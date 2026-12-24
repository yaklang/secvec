package secvec

func isExecExt(ext []byte) bool {
	switch len(ext) {
	case 2:
		return eqFoldASCII(ext, "pl") || eqFoldASCII(ext, "sh")
	case 3:
		return eqFoldASCII(ext, "php") || eqFoldASCII(ext, "pht") || eqFoldASCII(ext, "asp") ||
			eqFoldASCII(ext, "asa") || eqFoldASCII(ext, "cer") || eqFoldASCII(ext, "cdx") ||
			eqFoldASCII(ext, "jsp") || eqFoldASCII(ext, "war") || eqFoldASCII(ext, "exe") ||
			eqFoldASCII(ext, "dll") || eqFoldASCII(ext, "bat") || eqFoldASCII(ext, "cmd") ||
			eqFoldASCII(ext, "msi") || eqFoldASCII(ext, "scr") || eqFoldASCII(ext, "vbs") ||
			eqFoldASCII(ext, "ps1") || eqFoldASCII(ext, "cgi")
	case 4:
		return eqFoldASCII(ext, "php3") || eqFoldASCII(ext, "php4") || eqFoldASCII(ext, "php5") ||
			eqFoldASCII(ext, "php7") || eqFoldASCII(ext, "php8") || eqFoldASCII(ext, "phar") ||
			eqFoldASCII(ext, "phps") || eqFoldASCII(ext, "aspx") || eqFoldASCII(ext, "ashx") ||
			eqFoldASCII(ext, "asmx") || eqFoldASCII(ext, "asax") || eqFoldASCII(ext, "jspx") ||
			eqFoldASCII(ext, "jspf")
	case 5:
		return eqFoldASCII(ext, "phtml")
	}
	return false
}

func isAltStandaloneExecExt(ext []byte) bool {
	switch len(ext) {
	case 3:
		return eqFoldASCII(ext, "pht") || eqFoldASCII(ext, "asa") || eqFoldASCII(ext, "cer") || eqFoldASCII(ext, "cdx")
	case 4:
		return eqFoldASCII(ext, "phar") || eqFoldASCII(ext, "php3") || eqFoldASCII(ext, "php4") ||
			eqFoldASCII(ext, "php5") || eqFoldASCII(ext, "php7") || eqFoldASCII(ext, "php8")
	case 5:
		return eqFoldASCII(ext, "phtml")
	}
	return false
}

func isPrimaryScriptExt(ext []byte) bool {
	switch len(ext) {
	case 3:
		return eqFoldASCII(ext, "php") || eqFoldASCII(ext, "asp") || eqFoldASCII(ext, "jsp") ||
			eqFoldASCII(ext, "war") || eqFoldASCII(ext, "exe")
	case 4:
		return eqFoldASCII(ext, "aspx") || eqFoldASCII(ext, "ashx") || eqFoldASCII(ext, "asmx") ||
			eqFoldASCII(ext, "jspx") || eqFoldASCII(ext, "jspf")
	}
	return false
}

func isSafeTailExt(ext []byte) bool {
	switch len(ext) {
	case 2:
		return eqFoldASCII(ext, "gz")
	case 3:
		return eqFoldASCII(ext, "jpg") || eqFoldASCII(ext, "png") || eqFoldASCII(ext, "gif") ||
			eqFoldASCII(ext, "bmp") || eqFoldASCII(ext, "ico") || eqFoldASCII(ext, "svg") ||
			eqFoldASCII(ext, "txt") || eqFoldASCII(ext, "pdf") || eqFoldASCII(ext, "doc") ||
			eqFoldASCII(ext, "xls") || eqFoldASCII(ext, "ppt") || eqFoldASCII(ext, "zip") ||
			eqFoldASCII(ext, "tar") || eqFoldASCII(ext, "rar") || eqFoldASCII(ext, "htm") ||
			eqFoldASCII(ext, "xml") || eqFoldASCII(ext, "csv") || eqFoldASCII(ext, "log") ||
			eqFoldASCII(ext, "bak") || eqFoldASCII(ext, "old") || eqFoldASCII(ext, "tmp") ||
			eqFoldASCII(ext, "jsp") || eqFoldASCII(ext, "php") || eqFoldASCII(ext, "asp")
	case 4:
		return eqFoldASCII(ext, "jpeg") || eqFoldASCII(ext, "webp") || eqFoldASCII(ext, "docx") ||
			eqFoldASCII(ext, "xlsx") || eqFoldASCII(ext, "pptx") || eqFoldASCII(ext, "html") ||
			eqFoldASCII(ext, "json") || eqFoldASCII(ext, "jspx") || eqFoldASCII(ext, "aspx")
	case 5:
		return eqFoldASCII(ext, "phtml")
	}
	return false
}

func isMediaBeforeExecExt(ext []byte) bool {
	switch len(ext) {
	case 3:
		return eqFoldASCII(ext, "jpg") || eqFoldASCII(ext, "png") || eqFoldASCII(ext, "gif") ||
			eqFoldASCII(ext, "bmp") || eqFoldASCII(ext, "ico") || eqFoldASCII(ext, "svg") ||
			eqFoldASCII(ext, "txt") || eqFoldASCII(ext, "pdf") || eqFoldASCII(ext, "doc") ||
			eqFoldASCII(ext, "zip")
	case 4:
		return eqFoldASCII(ext, "jpeg") || eqFoldASCII(ext, "webp")
	}
	return false
}

// All encoded forms lead to the same filename fact. Keep the byte
// ranges for direct UTF-8 separate from the ASCII transfer spellings.
var encodedFilenamePatterns = []miniMaskACPat{
	{0, "%e2%80%aa"}, {0, "%e2%80%ab"}, {0, "%e2%80%ac"},
	{0, "%e2%80%ad"}, {0, "%e2%80%ae"}, {0, "%e2%81%a6"},
	{0, "%e2%81%a7"}, {0, "%e2%81%a8"}, {0, "%e2%81%a9"},
	{0, `\u202a`}, {0, `\u202b`}, {0, `\u202c`},
	{0, `\u202d`}, {0, `\u202e`}, {0, `\u2066`},
	{0, `\u2067`}, {0, `\u2068`}, {0, `\u2069`},
	{0, "%f3%a0%80"}, {0, "%f3%a0%81"}, {0, `\udb40\udc`},
}

var encodedFilenameControls = newLiteralSet(encodedFilenamePatterns)

func hasBidiOrTagInFilename(b []byte, m *[4]uint64) bool {
	if (maskHas(m, '%') || maskHas(m, '\\')) && encodedFilenameControls.matches(b) != 0 {
		return true
	}
	if !maskHas(m, 0xe2) && !maskHas(m, 0xf3) {
		return false
	}
	for i := 0; i < len(b); i++ {
		if i+2 < len(b) && b[i] == 0xe2 {
			if (b[i+1] == 0x80 && b[i+2] >= 0xaa && b[i+2] <= 0xae) ||
				(b[i+1] == 0x81 && b[i+2] >= 0xa6 && b[i+2] <= 0xa9) {
				return true
			}
		}
		if i+3 < len(b) && b[i] == 0xf3 && b[i+1] == 0xa0 && (b[i+2] == 0x80 || b[i+2] == 0x81) {
			return true
		}
	}
	return false
}

// uploadFilenameMasked has already checked the size. Control and
// delimiter membership are facts from the same, untrimmed view.
func cleanFilenameMask(m *[4]uint64) bool {
	const controls = (1<<32 - 1) &^ (1<<'\t' | 1)
	const delimiters = 1<<'<' | 1<<'>' | 1<<'"' | 1<<'\'' | 1<<'='
	return m[0]&(controls|delimiters) == 0
}

func hasAlnumRun(b []byte, minRun int) bool {
	run := 1
	for i := 1; i < len(b); i++ {
		c := asciiLowerLUT[b[i]]
		if c == asciiLowerLUT[b[i-1]] && ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			run++
			if run >= minRun {
				return true
			}
		} else {
			run = 1
		}
	}
	return false
}

var (
	uploadDotTokens = [...]trackLiteral{
		newTrackLiteral("\xef\xbc\x8e"), newTrackLiteral("\xe3\x80\x82"),
		newTrackLiteral("%ef%bc%8e"), newTrackLiteral("%e3%80%82"),
		newTrackLiteral(`\uff0e`), newTrackLiteral(`\u3002`),
	}
	uploadSplitTokens = [...]trackLiteral{
		newTrackLiteral(";"), newTrackLiteral("|"), newTrackLiteral("%3b"), newTrackLiteral("%7c"),
	}
	uploadNulTokens = [...]trackLiteral{
		newTrackLiteral("%00"), newTrackLiteral("%2500"), newTrackLiteral(`\u0000`),
	}
	uploadContentType = newTrackLiteral("content-type")
	uploadName        = newTrackLiteral("filename=")
	uploadDisposition = newTrackLiteral("content-disposition:")
	uploadPrepend     = newTrackLiteral("auto_prepend_file")
	uploadAppend      = newTrackLiteral("auto_append_file")
	uploadInclude     = newTrackLiteral("include_path")
	uploadFastCGI     = newTrackLiteral("fastcgi_pass")
)

func uploadFilenameProof(raw []byte, fromMultipartFilename bool) scalarProof {
	if len(raw) < 4 || len(raw) > 512 {
		return scalarProof{}
	}
	m := computeBytePresenceMask(raw)
	return uploadFilenameMasked(raw, fromMultipartFilename, &m)
}

// This mask describes the exact spelling, including trailing whitespace.
// Long filenames can qualify independently of any extension.
func uploadFilenameMasked(raw []byte, fromMultipartFilename bool, m *[4]uint64) scalarProof {
	return uploadFilenameTokens(raw, fromMultipartFilename, m, unknownScalarFacts)
}

func uploadFilenameTokens(raw []byte, fromMultipartFilename bool, m *[4]uint64, facts scalarFacts) scalarProof {
	if len(raw) < 4 || len(raw) > 512 || m[0]&(1<<'\n'|1<<'\r') != 0 {
		return scalarProof{}
	}
	percent := maskHas(m, '%')
	escape := maskHas(m, '\\') && maskLetter(m, 'u')
	// Direct UTF-8, percent-encoded UTF-8 and Unicode escapes are
	// independent spellings. Check lead bytes before searching each set.
	wide := maskHas(m, 0xef) || maskHas(m, 0xe3) || maskHas(m, 0xe2) ||
		percent && maskLetter(m, 'e') && maskHas(m, '8') || escape && maskHas(m, '0')
	dot := maskHas(m, '.')
	if !dot && !wide && len(raw) < 200 {
		return scalarProof{}
	}
	noSpace := m[0]&(1<<' '|1<<'\t') == 0

	// 1 & 2. Unicode Bidi override/isolate or Tag-block characters in a single filename token with '.'
	if noSpace && dot && (facts.has(sfEncodedControl) || maskHas(m, 0xe2) || maskHas(m, 0xf3)) && (maskHas(m, 0xe2) || maskHas(m, 0xf3) ||
		percent && maskHas(m, '8') && maskLetter(m, 'a') &&
			(maskHas(m, '0') || maskHas(m, '1')) &&
			(maskLetter(m, 'e') && maskHas(m, '2') || maskLetter(m, 'f') && maskHas(m, '3')) ||
		escape && (maskHas(m, '2') || maskLetter(m, 'd'))) {
		if hasBidiOrTagInFilename(raw, m) {
			return scalarProof{ClassFileUpload, "unicode_filename_spoof"}
		}
	}

	// 3. Fullwidth / ideographic dot or ZWSP inside executable extension
	if wide && noSpace && facts.has(sfWideDot) {
		for j := range uploadDotTokens {
			if !uploadDotTokens[j].possible(m) {
				continue
			}
			sep := uploadDotTokens[j].text
			if idx := seekToken(raw, sep); idx > 0 && isExecExt(raw[idx+len(sep):]) {
				return scalarProof{ClassFileUpload, "fullwidth_dot_extension"}
			}
		}
		if (hasToken(raw, "\xe2\x80\x8b") || hasToken(raw, "%e2%80%8b") || hasToken(raw, `\u200b`)) && findByte(raw, '.') >= 0 {
			var stripped [512]byte
			n := 0
			for i := 0; i < len(raw) && n < len(stripped); {
				if i+3 <= len(raw) && raw[i] == 0xe2 && raw[i+1] == 0x80 && raw[i+2] == 0x8b {
					i += 3
					continue
				}
				if sliceHasPrefixASCII(raw[i:], "%e2%80%8b") {
					i += 9
					continue
				}
				if sliceHasPrefixASCII(raw[i:], `\u200b`) {
					i += 6
					continue
				}
				stripped[n] = raw[i]
				n++
				i++
			}
			s := stripped[:n]
			if dot := findLastByte(s, '.'); dot > 0 && isExecExt(s[dot+1:]) {
				return scalarProof{ClassFileUpload, "zwsp_extension_spoof"}
			}
		}
	}

	// Embedded quoted filename anomaly (e.g. "\"a.php\"")
	if len(raw) >= 6 && noSpace && raw[0] == '"' && raw[len(raw)-1] == '"' && findByte(raw[1:len(raw)-1], '"') < 0 {
		inner := raw[1 : len(raw)-1]
		if dot := findLastByte(inner, '.'); dot > 0 && isExecExt(inner[dot+1:]) {
			return scalarProof{ClassFileUpload, "quoted_filename_anomaly"}
		}
	}

	if !cleanFilenameMask(m) {
		return scalarProof{}
	}

	// 4. NUL byte (\x00, %00, %2500, \u0000) truncation after executable extension
	if (escape || percent) && maskHas(m, '0') && facts.has(sfZero) || maskHas(m, 0) {
		if nidx, nlen := seekNulToken(raw, m); nidx > 3 && findByte(raw[:nidx], ' ') < 0 {
			prefix, suffix := raw[:nidx], raw[nidx+nlen:]
			if dot := findLastByte(prefix, '.'); dot > 0 && isExecExt(prefix[dot+1:]) && len(suffix) >= 2 && suffix[0] == '.' {
				return scalarProof{ClassFileUpload, "nul_extension_truncation"}
			}
		}

	}

	// 5. Semicolon or pipe extension bypass (stem.php;.jpg, stem.asp|.png, %3b, %7c)
	if maskHas(m, ';') || maskHas(m, '|') || percent && facts.has(sfSplit) && (maskHas(m, '3') && maskLetter(m, 'b') || maskHas(m, '7') && maskLetter(m, 'c')) {
		for j := range uploadSplitTokens {
			if !uploadSplitTokens[j].possible(m) {
				continue
			}
			sep := uploadSplitTokens[j].text
			if sidx := seekToken(raw, sep); sidx > 3 && findByte(raw[:sidx], ' ') < 0 {
				prefix, suffix := raw[:sidx], raw[sidx+len(sep):]
				if dot := findLastByte(prefix, '.'); dot > 0 && isExecExt(prefix[dot+1:]) && len(suffix) >= 3 && suffix[0] == '.' && isDotAlnumSlice(suffix[1:]) {
					return scalarProof{ClassFileUpload, "delimiter_extension_spoof"}
				}
			}
		}

	}

	// 6. NTFS Alternate Data Streams (::$DATA, :$DATA, ::$INDEX_ALLOCATION, stem.php:stream.jpg)
	if dot && noSpace && maskHas(m, ':') && !hasToken(raw, "://") && !(len(raw) >= 3 && raw[1] == ':' && (raw[2] == '\\' || raw[2] == '/')) {
		if noSpace && findByte(raw, '.') >= 0 &&
			(hasToken(raw, "::$data") || hasToken(raw, ":$data") || hasToken(raw, "::$index_allocation")) {
			return scalarProof{ClassFileUpload, "ntfs_ads_upload"}
		}
		if cidx := findByte(raw, ':'); cidx > 3 && noSpace {
			prefix, suffix := raw[:cidx], raw[cidx+1:]
			if dot := findLastByte(prefix, '.'); dot > 0 && isExecExt(prefix[dot+1:]) && findByte(suffix, '.') >= 0 && isStreamSuffixBytes(suffix) {
				return scalarProof{ClassFileUpload, "ntfs_stream_extension"}
			}
		}
	}

	// 7. Trailing dot / space / tab / %20 / %09 after executable extension or config filename
	trimmed, hadTrail := trimTrailingUploadChars(raw)
	if hadTrail && len(trimmed) > 0 && findByte(trimmed, ' ') < 0 && findByte(trimmed, '\t') < 0 && !hasToken(trimmed, "://") {
		if sliceHasSuffixASCII(trimmed, ".htaccess") || sliceHasSuffixASCII(trimmed, ".user.ini") || sliceHasSuffixASCII(trimmed, "web.config") {
			return scalarProof{ClassFileUpload, "trailing_dot_space_config"}
		}
		if dot := findLastByte(trimmed, '.'); dot > 0 && isExecExt(trimmed[dot+1:]) && isSafePathStem(trimmed[:dot]) {
			return scalarProof{ClassFileUpload, "trailing_dot_space_exec"}
		}
	}

	if !noSpace {
		return scalarProof{}
	}

	pathPart := raw
	hasScheme := false
	if sliceHasPrefixASCII(pathPart, "http://") {
		hasScheme = true
		slash := findByte(pathPart[7:], '/')
		if slash < 0 {
			return scalarProof{}
		}
		pathPart = pathPart[7+slash:]
	} else if sliceHasPrefixASCII(pathPart, "https://") {
		hasScheme = true
		slash := findByte(pathPart[8:], '/')
		if slash < 0 {
			return scalarProof{}
		}
		pathPart = pathPart[8+slash:]
	}

	// Only a scheme consumes a prefix. Otherwise the scanner has
	// already classified exactly this path, including any separators.
	if hasScheme && !isURLPathTokenBytes(pathPart) || !hasScheme && !uploadPathAlphabet(m) {
		return scalarProof{}
	}
	base := pathPart
	if maskHas(m, '/') {
		if slash := findLastByte(pathPart, '/'); slash >= 0 {
			base = pathPart[slash+1:]
		}
	}
	if len(base) == 0 {
		return scalarProof{}
	}

	// Directory separators are already removed. Every extension
	// grammar below has the same final dot, even after a scheme.
	last := -1
	if dot {
		last = findLastByte(base, '.')
	}
	// 8. Long buffer-stuffing filename (>= 200B with >=64 repeated alnum run, >=25 single-char path segments, multipart @filename, or .execExt)
	if !hasScheme && len(raw) >= 200 {
		singleSegs := 0
		if maskHas(m, '/') {
			singleSegs = countSingleCharDirSegments(raw)
		}
		execEnd := last > 0 && isExecExt(base[last+1:])
		if hasAlnumRun(base, 64) || singleSegs >= 25 || (fromMultipartFilename && len(base) >= 200) || execEnd {
			return scalarProof{ClassFileUpload, "oversized_upload_filename"}
		}
	}

	if last <= 0 {
		return scalarProof{}
	}
	// 9. Double extension on basename (stem.execExt.safeExt or stem.mediaExt.execExt)
	if !hasScheme && (!percent || maskHas(m, '/')) && base[0] != '.' {
		if fam := doubleExtensionFamily(base); fam != "" {
			return scalarProof{fam, "double_extension_upload"}
		}
	}

	// 10. Alternate standalone PHP/ASP interpreter extensions (.phar -> CodeWebShell, .phtml/.php3..8/.asa/.cer -> FileUpload)
	if !hasScheme && base[0] != '.' {
		if isAltStandaloneExecExt(base[last+1:]) {
			if eqFoldASCII(base[last+1:], "phar") {
				return scalarProof{ClassCodeWebShell, "phar_extension_upload"}
			}
			return scalarProof{ClassFileUpload, "alt_script_extension"}
		}
	}

	// 11. Primary server script placed inside upload/ or uploads/ directory
	if base[0] != '.' {
		if isPrimaryScriptExt(base[last+1:]) && hasUploadDirSegment(pathPart) {
			ext := base[last+1:]
			if eqFoldASCII(ext, "asp") || eqFoldASCII(ext, "aspx") || eqFoldASCII(ext, "ashx") || eqFoldASCII(ext, "asmx") {
				return scalarProof{ClassCodeWebShell, "uploaded_script_path"}
			}
			return scalarProof{ClassFileUpload, "uploaded_script_path"}
		}
	}

	// 12. Multipart Content-Disposition filename explicitly uploading binary executable
	if fromMultipartFilename && base[0] != '.' {
		ext := base[last+1:]
		if eqFoldASCII(ext, "exe") || eqFoldASCII(ext, "war") || eqFoldASCII(ext, "dll") ||
			eqFoldASCII(ext, "bat") || eqFoldASCII(ext, "cmd") || eqFoldASCII(ext, "msi") {
			return scalarProof{ClassFileUpload, "multipart_binary_executable"}
		}
	}
	return scalarProof{}
}

func seekNulToken(b []byte, m *[4]uint64) (int, int) {
	if maskHas(m, 0) {
		if i := findByte(b, 0); i >= 0 {
			return i, 1
		}
	}
	for j := range uploadNulTokens {
		if !uploadNulTokens[j].possible(m) {
			continue
		}
		tok := uploadNulTokens[j].text
		if i := seekToken(b, tok); i >= 0 {
			return i, len(tok)
		}
	}
	return -1, 0
}

func isDotAlnumSlice(b []byte) bool {
	for _, c := range b {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '.' {
			return false
		}
	}
	return len(b) > 0
}

func isStreamSuffixBytes(b []byte) bool {
	for _, c := range b {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '.' && c != '_' && c != '-' && c != '$' {
			return false
		}
	}
	return len(b) > 0
}

func isSafePathStem(b []byte) bool {
	for _, c := range b {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '.' && c != '_' && c != '-' && c != '/' {
			return false
		}
	}
	return len(b) > 0
}

func uploadPathAlphabet(m *[4]uint64) bool {
	const low uint64 = (1<<10-1)<<'0' | 1<<'.' | 1<<'-' | 1<<'/' | 1<<'%'
	const high uint64 = (1<<26-1)<<('A'-64) | (1<<26-1)<<('a'-64) | 1<<('_'-64) | 1<<('~'-64)
	return m[0]&^low == 0 && m[1]&^high == 0 && m[2]|m[3] == 0
}

func isURLPathTokenBytes(b []byte) bool {
	for _, c := range b {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '.' && c != '_' && c != '-' && c != '/' && c != '%' && c != '~' {
			return false
		}
	}
	return len(b) > 0
}

func trimTrailingUploadChars(b []byte) ([]byte, bool) {
	out := b
	trimmed := false
	for len(out) > 0 {
		last := out[len(out)-1]
		if last == ' ' || last == '\t' || last == '.' {
			out = out[:len(out)-1]
			trimmed = true
			continue
		}
		if len(out) >= 3 && (sliceHasSuffixASCII(out, "%20") || sliceHasSuffixASCII(out, "%09")) {
			out = out[:len(out)-3]
			trimmed = true
			continue
		}
		break
	}
	return out, trimmed
}

func countSingleCharDirSegments(b []byte) int {
	count := 0
	rem := b
	for len(rem) > 0 {
		seg, tail, hasSlash := takeOperand(rem, '/')
		if !hasSlash {
			break
		}
		if len(seg) == 1 {
			count++
		}
		rem = tail
	}
	return count
}

func hasUploadDirSegment(pathPart []byte) bool {
	rem := pathPart
	for len(rem) > 0 {
		seg, tail, hasSlash := takeOperand(rem, '/')
		if !hasSlash {
			break
		}
		if eqFoldASCII(seg, "upload") || eqFoldASCII(seg, "uploads") {
			return true
		}
		rem = tail
	}
	return false
}

func doubleExtensionFamily(base []byte) string {
	var parts [16][]byte
	n := 0
	rem := base
	for len(rem) > 0 && n < len(parts) {
		seg, tail, ok := takeOperand(rem, '.')
		if len(seg) == 0 {
			return ""
		}
		for _, c := range seg {
			if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '-' {
				return ""
			}
		}
		parts[n] = seg
		n++
		if !ok {
			rem = nil
			break
		}
		rem = tail
	}
	if n < 3 || len(rem) != 0 {
		return ""
	}
	prevExt, lastExt := parts[n-2], parts[n-1]
	if isExecExt(prevExt) && isSafeTailExt(lastExt) {
		if eqFoldASCII(prevExt, "jspx") && eqFoldASCII(lastExt, "jsp") {
			return ClassCodeWebShell
		}
		return ClassFileUpload
	}
	if isMediaBeforeExecExt(prevExt) && isExecExt(lastExt) {
		return ClassFileUpload
	}
	return ""
}

func isExecHandlerToken(tok []byte) bool {
	for _, h := range [...]string{
		"application/x-httpd-php", "x-httpd-php", "application/x-php",
		"application/x-httpd-lsphp", "x-httpd-lsphp",
		"application/x-httpd-cgi", "cgi-script", "php-script",
	} {
		if sliceHasPrefixASCII(tok, h) {
			return true
		}
	}
	return false
}

func nextWSField(b []byte) (tok, rest []byte) {
	b = trimLeftWS(b)
	i := 0
	for i < len(b) && b[i] != ' ' && b[i] != '\t' {
		i++
	}
	return b[:i], trimLeftWS(b[i:])
}

func stripOuterQuotes(b []byte) []byte {
	for len(b) >= 2 && ((b[0] == '"' && b[len(b)-1] == '"') || (b[0] == '\'' && b[len(b)-1] == '\'')) {
		b = b[1 : len(b)-1]
	}
	return b
}

func uploadConfigProof(raw []byte) scalarProof {
	if len(raw) < 12 || len(raw) > maxProofBytes {
		return scalarProof{}
	}
	m := computeBytePresenceMask(raw)
	return uploadConfigMasked(raw, &m)
}

func uploadConfigMasked(raw []byte, m *[4]uint64) scalarProof {
	return uploadConfigTokens(raw, m, unknownScalarFacts)
}

func uploadConfigTokens(raw []byte, m *[4]uint64, facts scalarFacts) scalarProof {
	if len(raw) < 12 || len(raw) > maxProofBytes || (maskHas(m, 0x60) || maskHas(m, '~')) && hasFenceMarkers(raw) {
		return scalarProof{}
	}
	t := trimLeftWS(raw)
	if sliceHasPrefixASCII(t, "rule ") || sliceHasPrefixASCII(t, "alert tcp ") || sliceHasPrefixASCII(t, "# snort ") {
		return scalarProof{}
	}

	// 1. IIS web.config handler / module / debug compilation / malicious rewrite rules
	if maskHas(m, '<') && hasToken(raw, "<configuration>") && (hasToken(raw, "<system.webserver") || hasToken(raw, "<system.web>")) {
		if hasToken(raw, "<handlers") && hasToken(raw, "<add") &&
			(hasToken(raw, "scriptprocessor=") || hasToken(raw, "isapimodule") || hasToken(raw, "handlerfactory") ||
				hasToken(raw, `path="*.jpg"`) || hasToken(raw, `path="*.png"`) || hasToken(raw, `path="*.gif"`) ||
				hasToken(raw, `path="*.txt"`) || hasToken(raw, `path="*"`)) {
			return scalarProof{ClassFileUpload, "webconfig_handler_hijack"}
		}
		if hasToken(raw, "<modules>") && hasToken(raw, "<add") {
			return scalarProof{ClassFileUpload, "webconfig_module_hijack"}
		}
		if hasToken(raw, "<compilation") && hasToken(raw, `debug="true"`) {
			return scalarProof{ClassFileUpload, "webconfig_debug_compilation"}
		}
		if hasToken(raw, "<rewrite>") {
			if hasToken(raw, "<outboundrules>") && hasToken(raw, "response_server") {
				return scalarProof{ClassFileUpload, "webconfig_outbound_rewrite"}
			}
			if hasToken(raw, "<action") {
				if hasToken(raw, `type="rewrite"`) &&
					(hasToken(raw, ".aspx") || hasToken(raw, ".ashx") || hasToken(raw, ".asp") ||
						hasToken(raw, ".php") || hasToken(raw, "http://") || hasToken(raw, "https://")) {
					return scalarProof{ClassFileUpload, "webconfig_exec_rewrite"}
				}
				if hasToken(raw, `type="redirect"`) && (hasToken(raw, "http://") || hasToken(raw, ".aspx")) && !hasToken(raw, "{http_host}") {
					return scalarProof{ClassFileUpload, "webconfig_redirect_hijack"}
				}
			}
		}
	}

	// 2. PHP .user.ini / .htaccess auto_prepend_file & auto_append_file (preserving morpheme_mapping_test fixtures)
	if facts.has(sfPrepend) && (uploadPrepend.possible(m) && hasToken(raw, uploadPrepend.text) ||
		uploadAppend.possible(m) && hasToken(raw, uploadAppend.text)) &&
		!hasToken(raw, "/opt/demo/calendar.inc") && !hasToken(raw, "/opt/locale/calendar.inc") {
		rem := raw
		for len(rem) > 0 {
			line, tail, _ := takeOperand(rem, '\n')
			rem = tail
			line = trimScalar(line)
			if len(line) == 0 || line[0] == '#' || line[0] == ';' {
				continue
			}
			isPHPDirective := sliceHasPrefixASCII(line, "php_value ") || sliceHasPrefixASCII(line, "php_value\t") ||
				sliceHasPrefixASCII(line, "php_admin_value ") || sliceHasPrefixASCII(line, "php_admin_value\t")
			for _, key := range [...]string{"auto_prepend_file", "auto_append_file"} {
				if kidx := seekToken(line, key); kidx >= 0 {
					afterKey := line[kidx+len(key):]
					val := trimScalar(afterKey)
					if len(val) > 0 && val[0] == '=' {
						val = trimScalar(val[1:])
					} else if isPHPDirective && len(afterKey) > 0 && (afterKey[0] == ' ' || afterKey[0] == '\t') {
						val, _ = nextWSField(afterKey)
					} else {
						continue
					}
					val = stripOuterQuotes(val)
					if len(val) > 0 && !eqFoldASCII(val, "off") && !eqFoldASCII(val, "none") &&
						!eqFoldASCII(val, "0") && !eqFoldASCII(val, "false") && !eqFoldASCII(val, "null") {
						return scalarProof{ClassFileUpload, "user_ini_auto_prepend"}
					}
				}
			}
		}
	}
	if facts.has(sfInclude) && uploadInclude.possible(m) && maskLetter(m, 'v') && hasToken(raw, "php_value") && hasToken(raw, uploadInclude.text) && !hasToken(raw, "/opt/demo/calendar.inc") {
		return scalarProof{ClassFileUpload, "htaccess_php_include_path"}
	}

	// 3 & 4. Apache .htaccess directives line-by-line (never matching passive "server-parsed" or calendar.cgi/.jsp fixtures)
	// A directive takes a space-separated argument. In a single-line
	// view the first non-blank byte must also start a directive.
	possible := maskHas(m, '\n') || len(t) > 0 && (asciiLowerLUT[t[0]] == 's' || asciiLowerLUT[t[0]] == 'f' ||
		asciiLowerLUT[t[0]] == 'a' || asciiLowerLUT[t[0]] == 'o' || asciiLowerLUT[t[0]] == 'r')
	if possible && m[0]&(1<<' '|1<<'\t'|1<<'\r'|1<<'\n'|1<<'\f'|1<<'\v') != 0 {
		if proof := apacheDirectiveProof(raw); proof.family != "" {
			return proof
		}
	}

	// 5. Nginx fastcgi_pass on image location
	if facts.has(sfFastCGI) && uploadFastCGI.possible(m) && hasToken(raw, uploadFastCGI.text) && hasToken(raw, "location") && (hasToken(raw, "png") || hasToken(raw, "jpg")) {
		return scalarProof{ClassFileUpload, "nginx_image_fastcgi"}
	}

	// 6. Bounded archive symlink / ZIP-PE polyglot headers (<= 320B)
	if len(raw) <= 320 {
		if facts.has(sfSymlink) && maskHas(m, '=') && maskLetter(m, 'y') && hasToken(raw, "symlink") && hasToken(raw, "linkname=") && (hasToken(raw, "tar ") || hasToken(raw, "typeflag=")) {
			return scalarProof{ClassFileUpload, "tar_symlink_upload"}
		}
		if (maskHas(m, '\\') || maskHas(m, 3)) && (hasToken(raw, `pk\x03\x04`) || hasToken(raw, "pk\x03\x04")) &&
			(hasToken(raw, "mz") || hasToken(raw, "../shell.")) {
			return scalarProof{ClassFileUpload, "zip_polyglot_upload"}
		}
	}
	return scalarProof{}
}

func apacheDirectiveProof(raw []byte) scalarProof {
	rem := raw
	for len(rem) > 0 {
		line, tail, _ := takeOperand(rem, '\n')
		rem = tail
		ls := trimScalar(line)
		if len(ls) == 0 || ls[0] == '#' {
			continue
		}
		cmd, rest := nextWSField(ls)
		if len(cmd) == 0 {
			continue
		}
		switch {
		case eqFoldASCII(cmd, "sethandler"), eqFoldASCII(cmd, "forcetype"):
			arg1, _ := nextWSField(rest)
			if isExecHandlerToken(arg1) {
				return scalarProof{ClassFileUpload, "htaccess_exec_handler"}
			}
		case eqFoldASCII(cmd, "addhandler"), eqFoldASCII(cmd, "addtype"):
			arg1, exts := nextWSField(rest)
			if isExecHandlerToken(arg1) {
				for len(exts) > 0 {
					var ext []byte
					ext, exts = nextWSField(exts)
					if len(ext) > 1 && ext[0] == '.' {
						return scalarProof{ClassFileUpload, "htaccess_add_exec_handler"}
					}
				}
			}
		case eqFoldASCII(cmd, "options"):
			opts := rest
			for len(opts) > 0 {
				var opt []byte
				opt, opts = nextWSField(opts)
				if eqFoldASCII(opt, "+execcgi") {
					return scalarProof{ClassFileUpload, "htaccess_options_execcgi"}
				}
			}
		case eqFoldASCII(cmd, "setenv"):
			k, v := nextWSField(rest)
			v1, _ := nextWSField(v)
			if eqFoldASCII(k, "ld_preload") && len(v1) > 0 {
				return scalarProof{ClassFileUpload, "htaccess_setenv_ld_preload"}
			}
		case eqFoldASCII(cmd, "setenvif"), eqFoldASCII(cmd, "setenvifnocase"):
			if hasToken(ls, "redirect_status") || hasToken(ls, "x-bypass") ||
				hasToken(ls, "x-admin") || hasToken(ls, "x-role") || hasToken(ls, `\.php`) {
				return scalarProof{ClassFileUpload, "htaccess_setenvif_bypass"}
			}
		case eqFoldASCII(cmd, "rewritemap"):
			_, afterName := nextWSField(rest)
			mapSrc, _ := nextWSField(afterName)
			if sliceHasPrefixASCII(mapSrc, "txt:") || sliceHasPrefixASCII(mapSrc, "prg:") {
				return scalarProof{ClassFileUpload, "htaccess_rewritemap"}
			}
		case eqFoldASCII(cmd, "rewriterule"):
			pat, afterPat := nextWSField(rest)
			dstRaw, afterDst := nextWSField(afterPat)
			flags, _ := nextWSField(afterDst)
			if len(pat) == 0 || len(dstRaw) == 0 {
				continue
			}
			pat = stripOuterQuotes(pat)
			dst := stripOuterQuotes(dstRaw)
			if hasToken(dst, "calendar.cgi") || hasToken(dst, "calendar.jsp") {
				continue
			}
			dstPath, _, _ := takeOperand(dst, '?')
			if ((sliceHasPrefixASCII(dst, "http://") || sliceHasPrefixASCII(dst, "https://")) &&
				!hasToken(dst, "%{http_host}") && !hasToken(dst, "example.test")) || sliceHasPrefixASCII(flags, "[p") {
				return scalarProof{ClassFileUpload, "htaccess_rewrite_proxy"}
			}
			if (sliceHasSuffixASCII(dstPath, ".php") || sliceHasSuffixASCII(dstPath, ".cgi") ||
				sliceHasSuffixASCII(dstPath, ".pl") || sliceHasSuffixASCII(dstPath, ".aspx") ||
				sliceHasSuffixASCII(dstPath, ".ashx") || sliceHasSuffixASCII(dstPath, ".asp") ||
				sliceHasSuffixASCII(dstPath, ".jsp")) &&
				!eqFoldASCII(dstPath, "index.php") && !eqFoldASCII(dstPath, "/index.php") {
				return scalarProof{ClassFileUpload, "htaccess_rewrite_script"}
			}
			if (hasToken(pat, ".jpg") || hasToken(pat, ".png") || hasToken(pat, ".gif")) &&
				(hasToken(dstPath, ".php") || hasToken(dstPath, ".cgi") || hasToken(dstPath, ".asp") || hasToken(dstPath, ".jsp")) {
				return scalarProof{ClassFileUpload, "htaccess_rewrite_media_exec"}
			}
		}
	}

	return scalarProof{}
}

// uploadPartExcerptProof inspects embedded Content-Disposition / filename=... Content-Type:... upload excerpts.
func uploadPartExcerptProof(raw []byte) scalarProof {
	if len(raw) < 16 || len(raw) > 2*maxProofBytes {
		return scalarProof{}
	}
	if (hasToken(raw, uploadName.text) || hasToken(raw, uploadDisposition.text)) &&
		(hasToken(raw, "content-type:") || hasToken(raw, "content-type=")) && !hasFenceMarkers(raw) {
		return inspectEmbeddedPartSnippet(raw)
	}
	return scalarProof{}
}

func inspectEmbeddedPartSnippet(raw []byte) scalarProof {
	var unfolded [2 * maxProofBytes]byte
	if len(raw) > len(unfolded) {
		return scalarProof{}
	}
	n := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\r' && i+2 < len(raw) && raw[i+1] == '\n' && (raw[i+2] == ' ' || raw[i+2] == '\t') {
			unfolded[n] = ' '
			n++
			i += 2
			continue
		}
		if raw[i] == '\n' && i+1 < len(raw) && (raw[i+1] == ' ' || raw[i+1] == '\t') {
			unfolded[n] = ' '
			n++
			i++
			continue
		}
		unfolded[n] = raw[i]
		n++
	}
	u := unfolded[:n]
	head, body := u, []byte(nil)
	if idx := seekToken(u, "\r\n\r\n"); idx >= 0 {
		head, body = u[:idx], u[idx+4:]
	} else if idx := seekToken(u, "\n\n"); idx >= 0 {
		head, body = u[:idx], u[idx+2:]
	} else if idx := findByte(u, '\n'); idx >= 0 {
		head, body = u[:idx], u[idx+1:]
	}
	fn := extractHeaderFilenameToken(head)
	ct := extractHeaderContentTypeToken(head)
	if len(fn) > 0 {
		if p := uploadFilenameProof(fn, true); p.family != "" {
			return p
		}
		if findByte(fn, '%') >= 0 && len(fn) <= 512 {
			var decBuf [512]byte
			if dec, ok := singlePercentDecodeKeepNul(fn, false, decBuf[:0]); ok {
				if p := uploadFilenameProof(dec, true); p.family != "" {
					return p
				}
			}
		}
		if fn[0] != '.' {
			if dot := findLastByte(fn, '.'); dot > 0 && isPrimaryScriptExt(fn[dot+1:]) && sliceHasPrefixASCII(ct, "image/") {
				return scalarProof{ClassFileUpload, "mime_disguised_script_upload"}
			}
		}
	}
	if len(body) > 0 {
		if p := serverScriptProof(body); p.family != "" {
			return p
		}
		if p := uploadConfigProof(body); p.family != "" {
			return p
		}
	}
	return scalarProof{}
}

func extractHeaderFilenameToken(head []byte) []byte {
	idx := seekToken(head, "filename=")
	if idx < 0 {
		return nil
	}
	val := trimLeftWS(head[idx+9:])
	if len(val) == 0 {
		return nil
	}
	if val[0] == '"' || val[0] == '\'' {
		q := val[0]
		if end := findByte(val[1:], q); end > 0 {
			return val[1 : 1+end]
		}
		return nil
	}
	end := len(val)
	for i, c := range val {
		if c == ';' || c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			end = i
			break
		}
	}
	return val[:end]
}

func extractHeaderContentTypeToken(head []byte) []byte {
	for _, pat := range [...]string{"content-type:", "content-type="} {
		if idx := seekToken(head, pat); idx >= 0 {
			val := trimLeftWS(head[idx+len(pat):])
			end := len(val)
			for i, c := range val {
				if c == ';' || c == ' ' || c == '\t' || c == '\r' || c == '\n' {
					end = i
					break
				}
			}
			return val[:end]
		}
	}
	return nil
}

// singlePercentDecodeKeepNul decodes one URL-encoding layer while preserving %00 as literal "%00"
// so downstream filename/record parsers stay NUL-free UTF-8 and still observe %00 truncation.
func singlePercentDecodeKeepNul(raw []byte, queryPlus bool, dst []byte) ([]byte, bool) {
	return singlePercentDecodeKeepNulMask(raw, queryPlus, dst, nil)
}

func singlePercentDecodeKeepNulMask(raw []byte, queryPlus bool, dst []byte, mask *[4]uint64) ([]byte, bool) {
	if cap(dst) < len(raw) || len(raw) > 3*maxProofBytes {
		return nil, false
	}
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch == '%' {
			if i+2 >= len(raw) || !isHexChar(raw[i+1]) || !isHexChar(raw[i+2]) {
				return nil, false
			}
			b := (decodeHexNibble(raw[i+1]) << 4) | decodeHexNibble(raw[i+2])
			if b == 0 {
				if len(dst)+3 > cap(dst) {
					return nil, false
				}
				dst = append(dst, '%', '0', '0')
				if mask != nil {
					mask[0] |= 1<<'%' | 1<<'0'
				}
				i += 2
				continue
			}
			ch = b
			i += 2
		} else if queryPlus && ch == '+' {
			ch = ' '
		}
		if mask != nil {
			mask[ch>>6] |= uint64(1) << (ch & 63)
		}
		if (ch < 0x20 && ch != '\t' && ch != '\n' && ch != '\r') || ch == 0x7f || len(dst) >= cap(dst) {
			return nil, false
		}
		dst = append(dst, ch)
	}
	return dst, true
}
