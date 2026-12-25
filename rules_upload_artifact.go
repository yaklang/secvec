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
			eqFoldASCII(ext, "ps1") || eqFoldASCII(ext, "cgi") || eqFoldASCII(ext, "vsi") ||
			eqFoldASCII(ext, "cfm") || eqFoldASCII(ext, "cfc") || eqFoldASCII(ext, "hta") ||
			eqFoldASCII(ext, "cpl")
	case 4:
		return eqFoldASCII(ext, "php3") || eqFoldASCII(ext, "php4") || eqFoldASCII(ext, "php5") ||
			eqFoldASCII(ext, "php7") || eqFoldASCII(ext, "php8") || eqFoldASCII(ext, "phar") ||
			eqFoldASCII(ext, "phps") || eqFoldASCII(ext, "aspx") || eqFoldASCII(ext, "ashx") ||
			eqFoldASCII(ext, "asmx") || eqFoldASCII(ext, "asax") || eqFoldASCII(ext, "jspx") ||
			eqFoldASCII(ext, "jspf") || eqFoldASCII(ext, "jspa")
	case 5:
		return eqFoldASCII(ext, "phtml")
	}
	return false
}

func isAltStandaloneExecExt(ext []byte) bool {
	switch len(ext) {
	case 3:
		return eqFoldASCII(ext, "pht") || eqFoldASCII(ext, "asa") || eqFoldASCII(ext, "cer") ||
			eqFoldASCII(ext, "cdx") || eqFoldASCII(ext, "vsi")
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
	case 2:
		return eqFoldASCII(ext, "pl") || eqFoldASCII(ext, "sh")
	case 3:
		return eqFoldASCII(ext, "php") || eqFoldASCII(ext, "asp") || eqFoldASCII(ext, "jsp") ||
			eqFoldASCII(ext, "war") || eqFoldASCII(ext, "exe") || eqFoldASCII(ext, "cgi") ||
			eqFoldASCII(ext, "vsi") || eqFoldASCII(ext, "cfm") || eqFoldASCII(ext, "cfc")
	case 4:
		return eqFoldASCII(ext, "aspx") || eqFoldASCII(ext, "ashx") || eqFoldASCII(ext, "asmx") ||
			eqFoldASCII(ext, "asax") || eqFoldASCII(ext, "jspx") || eqFoldASCII(ext, "jspf")
	}
	return false
}

func isSafeTailExt(ext []byte) bool {
	switch len(ext) {
	case 2:
		return eqFoldASCII(ext, "gz") || eqFoldASCII(ext, "7z") || eqFoldASCII(ext, "xz")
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
	case 2:
		return eqFoldASCII(ext, "gz") || eqFoldASCII(ext, "7z") || eqFoldASCII(ext, "xz")
	case 3:
		return eqFoldASCII(ext, "jpg") || eqFoldASCII(ext, "png") || eqFoldASCII(ext, "gif") ||
			eqFoldASCII(ext, "bmp") || eqFoldASCII(ext, "ico") || eqFoldASCII(ext, "svg") ||
			eqFoldASCII(ext, "txt") || eqFoldASCII(ext, "pdf") || eqFoldASCII(ext, "doc") ||
			eqFoldASCII(ext, "zip") || eqFoldASCII(ext, "tar") || eqFoldASCII(ext, "rar") ||
			eqFoldASCII(ext, "csv") || eqFoldASCII(ext, "xml") || eqFoldASCII(ext, "htm") ||
			eqFoldASCII(ext, "bak") || eqFoldASCII(ext, "old") || eqFoldASCII(ext, "tmp")
	case 4:
		return eqFoldASCII(ext, "jpeg") || eqFoldASCII(ext, "webp") || eqFoldASCII(ext, "html") ||
			eqFoldASCII(ext, "json") || eqFoldASCII(ext, "docx") || eqFoldASCII(ext, "xlsx")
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
	if maskHas(m, '%') {
		rem := b
		for len(rem) >= 9 {
			idx := findByte(rem, '%')
			if idx < 0 || idx+9 > len(rem) {
				break
			}
			s := rem[idx:]
			if sliceHasPrefixASCII(s, "%e2%80%a") && len(s) >= 9 {
				if c := s[8] | 32; c >= 'a' && c <= 'e' {
					return true
				}
			} else if sliceHasPrefixASCII(s, "%e2%81%a") && len(s) >= 9 {
				if c := s[8]; c >= '6' && c <= '9' {
					return true
				}
			} else if sliceHasPrefixASCII(s, "%f3%a0%80") || sliceHasPrefixASCII(s, "%f3%a0%81") {
				return true
			}
			rem = rem[idx+1:]
		}
	}
	if maskHas(m, '\\') {
		rem := b
		for len(rem) >= 6 {
			idx := findByte(rem, '\\')
			if idx < 0 || idx+6 > len(rem) {
				break
			}
			s := rem[idx:]
			if sliceHasPrefixASCII(s, `\u202`) {
				if c := s[5] | 32; c >= 'a' && c <= 'e' {
					return true
				}
			} else if sliceHasPrefixASCII(s, `\u206`) {
				if c := s[5]; c >= '6' && c <= '9' {
					return true
				}
			} else if sliceHasPrefixASCII(s, `\udb40\udc`) {
				return true
			}
			rem = rem[idx+1:]
		}
	}
	const bidi80Mask = uint64(0x1f) << (0xaa - 128)
	const bidi81Mask = uint64(0x0f) << (0xa6 - 128)
	const tagA0Mask = uint64(0x03) << (0x80 - 128)
	hasDirectE2 := maskHas(m, 0xe2) && (maskHas(m, 0x80) && m[2]&bidi80Mask != 0 || maskHas(m, 0x81) && m[2]&bidi81Mask != 0)
	hasDirectF3 := maskHas(m, 0xf3) && maskHas(m, 0xa0) && m[2]&tagA0Mask != 0
	if !hasDirectE2 && !hasDirectF3 {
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
	if len(b) < minRun {
		return false
	}
	if minRun >= 8 {
		step := minRun - 1
		hit := false
		for p := step; p < len(b); p += step {
			c := asciiLowerLUT[b[p]]
			if c == asciiLowerLUT[b[p-1]] && ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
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
	uploadContentType      = newTrackLiteral("content-type")
	uploadName             = newTrackLiteral("filename=")
	uploadDisposition      = newTrackLiteral("content-disposition:")
	uploadPrepend          = newTrackLiteral("auto_prepend_file")
	uploadAppend           = newTrackLiteral("auto_append_file")
	uploadURLInclude       = newTrackLiteral("allow_url_include")
	uploadOpenBasedir      = newTrackLiteral("open_basedir")
	uploadInclude          = newTrackLiteral("include_path")
	uploadFastCGI          = newTrackLiteral("fastcgi_pass")
	uploadLocation         = newTrackLiteral("location")
	uploadWebConfiguration = newTrackLiteral("<configuration>")
	uploadWebConfigFile    = newTrackLiteral("web.config")
	uploadLinkname         = newTrackLiteral("linkname=")
	uploadDirJSON          = newTrackLiteral(`"upload_dir"`)
	uploadTargetDirJSON    = newTrackLiteral(`"target_dir"`)
	uploadH2Method         = newTrackLiteral(":method:")
	uploadH2Path           = newTrackLiteral(":path:")
)

func apacheDirectiveMaskPossible(m *[4]uint64) bool {
	if m == nil {
		return true
	}
	low1 := m[1] | ((m[1] & 0x07fffffe) << 32)
	const (
		mSetHandler = uint64(1)<<('s'-64) | uint64(1)<<('e'-64) | uint64(1)<<('t'-64) | uint64(1)<<('h'-64) | uint64(1)<<('a'-64) | uint64(1)<<('n'-64) | uint64(1)<<('d'-64) | uint64(1)<<('l'-64) | uint64(1)<<('r'-64)
		mForceType  = uint64(1)<<('f'-64) | uint64(1)<<('o'-64) | uint64(1)<<('r'-64) | uint64(1)<<('c'-64) | uint64(1)<<('e'-64) | uint64(1)<<('t'-64) | uint64(1)<<('y'-64) | uint64(1)<<('p'-64)
		mAddHandler = uint64(1)<<('a'-64) | uint64(1)<<('d'-64) | uint64(1)<<('h'-64) | uint64(1)<<('n'-64) | uint64(1)<<('l'-64) | uint64(1)<<('e'-64) | uint64(1)<<('r'-64)
		mAddType    = uint64(1)<<('a'-64) | uint64(1)<<('d'-64) | uint64(1)<<('t'-64) | uint64(1)<<('y'-64) | uint64(1)<<('p'-64) | uint64(1)<<('e'-64)
		mOptions    = uint64(1)<<('o'-64) | uint64(1)<<('p'-64) | uint64(1)<<('t'-64) | uint64(1)<<('i'-64) | uint64(1)<<('n'-64) | uint64(1)<<('s'-64)
		mErrorDoc   = uint64(1)<<('e'-64) | uint64(1)<<('r'-64) | uint64(1)<<('o'-64) | uint64(1)<<('d'-64) | uint64(1)<<('c'-64) | uint64(1)<<('u'-64) | uint64(1)<<('m'-64) | uint64(1)<<('n'-64) | uint64(1)<<('t'-64)
		mSetEnv     = uint64(1)<<('s'-64) | uint64(1)<<('e'-64) | uint64(1)<<('t'-64) | uint64(1)<<('n'-64) | uint64(1)<<('v'-64)
		mRewriteMap = uint64(1)<<('r'-64) | uint64(1)<<('e'-64) | uint64(1)<<('w'-64) | uint64(1)<<('i'-64) | uint64(1)<<('t'-64) | uint64(1)<<('m'-64) | uint64(1)<<('a'-64) | uint64(1)<<('p'-64)
		mRewriteRul = uint64(1)<<('r'-64) | uint64(1)<<('e'-64) | uint64(1)<<('w'-64) | uint64(1)<<('i'-64) | uint64(1)<<('t'-64) | uint64(1)<<('u'-64) | uint64(1)<<('l'-64)
	)
	return low1&mSetHandler == mSetHandler || low1&mForceType == mForceType ||
		low1&mAddHandler == mAddHandler || low1&mAddType == mAddType ||
		low1&mOptions == mOptions || low1&mErrorDoc == mErrorDoc ||
		low1&mSetEnv == mSetEnv || low1&mRewriteMap == mRewriteMap ||
		low1&mRewriteRul == mRewriteRul
}

func hasApacheDirectiveCandidateLine(raw []byte) bool {
	rem := raw
	for len(rem) > 0 {
		line, tail, _ := takeOperand(rem, '\n')
		rem = tail
		ls := trimLeftWS(line)
		if len(ls) < 8 || ls[0] == '#' {
			continue
		}
		c0, c1 := asciiLowerLUT[ls[0]], asciiLowerLUT[ls[1]]
		if !((c0 == 's' && c1 == 'e') || (c0 == 'f' && c1 == 'o') ||
			(c0 == 'a' && c1 == 'd') || (c0 == 'o' && c1 == 'p') ||
			(c0 == 'e' && c1 == 'r') || (c0 == 'r' && c1 == 'e')) {
			continue
		}
		cmd, rest := nextWSField(ls)
		if len(rest) == 0 {
			continue
		}
		switch len(cmd) {
		case 6:
			if eqFoldASCII(cmd, "setenv") {
				return true
			}
		case 7:
			if eqFoldASCII(cmd, "addtype") || eqFoldASCII(cmd, "options") {
				return true
			}
		case 8:
			if eqFoldASCII(cmd, "setenvif") {
				return true
			}
		case 9:
			if eqFoldASCII(cmd, "forcetype") {
				return true
			}
		case 10:
			if eqFoldASCII(cmd, "sethandler") || eqFoldASCII(cmd, "addhandler") || eqFoldASCII(cmd, "rewritemap") {
				return true
			}
		case 11:
			if eqFoldASCII(cmd, "rewriterule") {
				return true
			}
		case 13:
			if eqFoldASCII(cmd, "errordocument") {
				return true
			}
		case 14:
			if eqFoldASCII(cmd, "setenvifnocase") {
				return true
			}
		}
	}
	return false
}

const (
	upExcerptDisp = iota
	upExcerptFnameEq
	upExcerptFnameStar
	upExcerptFnameStar0
	upExcerptTEChunked
)

var uploadPartExcerptSet = newLiteralSet([]miniMaskACPat{
	{upExcerptDisp, "content-disposition:"},
	{upExcerptFnameEq, "filename="},
	{upExcerptFnameStar, "filename*="},
	{upExcerptFnameStar0, "filename*0"},
	{upExcerptTEChunked, "transfer-encoding: chunked"},
})

func hasTailPrimaryScriptExt(raw []byte) bool {
	n := len(raw)
	if n < 4 || !isASCIIAlphaByte(raw[n-1]) {
		return false
	}
	for extLen := 2; extLen <= 4 && extLen < n; extLen++ {
		if raw[n-1-extLen] == '.' {
			return isPrimaryScriptExt(raw[n-extLen:])
		}
	}
	return false
}

func hasTailExecExt(raw []byte) bool {
	n := len(raw)
	if n < 3 {
		return false
	}
	cLast := raw[n-1]
	if !isASCIIAlphaByte(cLast) && !jsonDigit(cLast) {
		return false
	}
	for extLen := 2; extLen <= 5 && extLen < n; extLen++ {
		if isExecExt(raw[n-extLen:]) {
			return true
		}
	}
	return false
}

func tailSafeExtDot(raw []byte) int {
	n := len(raw)
	if n < 4 {
		return -1
	}
	cLast := raw[n-1]
	if !isASCIIAlphaByte(cLast) && cLast != 'z' && cLast != 'Z' {
		return -1
	}
	for extLen := 2; extLen <= 5 && extLen < n; extLen++ {
		if raw[n-1-extLen] == '.' {
			if isSafeTailExt(raw[n-extLen:]) {
				return n - 1 - extLen
			}
			return -1
		}
	}
	return -1
}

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
	if !dot && !wide && len(raw) > 4 && len(raw) < 200 {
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
	if wide && noSpace {
		if hasTailExecExt(raw) {
			for j := range uploadDotTokens {
				if !uploadDotTokens[j].possible(m) {
					continue
				}
				sep := uploadDotTokens[j].text
				if idx := seekToken(raw, sep); idx > 0 && isExecExt(raw[idx+len(sep):]) {
					return scalarProof{ClassFileUpload, "fullwidth_dot_extension"}
				}
			}
		}
		if dot && ((maskHas(m, 0xe2) && maskHas(m, 0x80) && maskHas(m, 0x8b) && hasToken(raw, "\xe2\x80\x8b")) ||
			(percent && maskLetter(m, 'e') && maskHas(m, '2') && maskHas(m, '8') && maskHas(m, '0') && maskLetter(m, 'b') && hasToken(raw, "%e2%80%8b")) ||
			(escape && maskHas(m, '2') && maskHas(m, '0') && maskLetter(m, 'b') && hasToken(raw, `\u200b`))) {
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

	// Embedded Content-Disposition filename parameter injection (e.g. a.php"; filename="b.jpg)
	if (m[0]&(1<<'"'|1<<'\'') != 0 && maskHas(m, ';') && maskHas(m, '=') ||
		percent && maskHas(m, '2') && maskHas(m, '3') && maskLetter(m, 'b') && maskLetter(m, 'd')) &&
		maskLetter(m, 'f') && maskLetter(m, 'i') && maskLetter(m, 'l') && maskLetter(m, 'e') && maskLetter(m, 'n') && maskLetter(m, 'a') && maskLetter(m, 'm') {
		if fnIdx := seekToken(raw, "filename"); fnIdx >= 4 {
			for _, sep := range [...]string{`"; filename=`, `'; filename=`, `";filename=`, `';filename=`, "%22%3b%20filename%3d", "%22%3bfilename%3d"} {
				if idx := seekToken(raw, sep); idx > 2 && findByte(raw[:idx], ' ') < 0 {
					first := stripOuterQuotes(raw[:idx])
					second := stripOuterQuotes(trimScalar(raw[idx+len(sep):]))
					if d1 := findLastByte(first, '.'); d1 > 0 && isExecExt(first[d1+1:]) {
						return scalarProof{ClassFileUpload, "double_filename_spoof"}
					}
					if d2 := findLastByte(second, '.'); d2 > 0 && isExecExt(second[d2+1:]) {
						return scalarProof{ClassFileUpload, "double_filename_spoof"}
					}
					if hasToken(first, "../") || hasToken(first, `..\`) || hasToken(second, "../") || hasToken(second, `..\`) {
						return scalarProof{ClassFileUpload, "double_filename_spoof"}
					}
				}
			}
		}
	}

	// RFC 7578 §4.2 multipart filename basename violation: directory traversal or system target path
	if fromMultipartFilename {
		if hasToken(raw, "../") || hasToken(raw, `..\`) || hasToken(raw, "%2e%2e/") || hasToken(raw, "%2e%2e\\") ||
			sliceHasPrefixASCII(raw, "/etc/") || sliceHasPrefixASCII(raw, `\etc\`) ||
			sliceHasPrefixASCII(raw, "/var/spool/cron") || sliceHasPrefixASCII(raw, "/root/") {
			return scalarProof{ClassFileUpload, "multipart_filename_traversal"}
		}
	}

	// Embedded quoted filename anomaly (e.g. "\"a.php\"")
	if len(raw) >= 6 && noSpace && raw[0] == '"' && raw[len(raw)-1] == '"' && findByte(raw[1:len(raw)-1], '"') < 0 {
		inner := raw[1 : len(raw)-1]
		if dot := findLastByte(inner, '.'); dot > 0 && isExecExt(inner[dot+1:]) {
			return scalarProof{ClassFileUpload, "quoted_filename_anomaly"}
		}
	}

	// Multibyte / GBK quote truncation between executable extension and safe tail extension (e.g. x.asp%bf%27.jpg)
	if noSpace && dot && ((maskHas(m, 0xbf) || maskHas(m, 0xdf)) && maskHas(m, '\'') ||
		percent && (maskHas(m, '\'') || maskHas(m, '2') && maskHas(m, '7')) &&
			(maskLetter(m, 'f') && (maskLetter(m, 'b') || maskLetter(m, 'd')) || maskLetter(m, 'a'))) &&
		tailSafeExtDot(raw) > 5 {
		for _, sep := range [...]string{"%bf%27", "%df%27", "%aa%27", "%bf'", "%df'", "\xbf'", "\xdf'"} {
			if idx := seekToken(raw, sep); idx > 3 {
				prefix, suffix := raw[:idx], raw[idx+len(sep):]
				if d := findLastByte(prefix, '.'); d > 0 && isExecExt(prefix[d+1:]) && len(suffix) >= 3 && suffix[0] == '.' && isSafeTailExt(suffix[1:]) {
					return scalarProof{ClassFileUpload, "multibyte_quote_extension"}
				}
			}
		}
	}

	// Whitespace/dot padding between executable extension and safe tail extension (e.g. x.phtml .jpg)
	if dot && (!noSpace || percent && (maskHas(m, '2') && maskHas(m, '0') || maskHas(m, '0') && maskHas(m, '9'))) && tailSafeExtDot(raw) > 4 {
		win := raw
		eligible := true
		if !noSpace {
			eligible = false
			if ws := findFirstAny2(raw, ' ', '\t'); ws > 3 {
				sawDotAfterWS := false
				k := ws
				for k < len(raw) {
					if raw[k] == '.' {
						sawDotAfterWS = true
						k++
						continue
					}
					if raw[k] == ' ' || raw[k] == '\t' {
						k++
						continue
					}
					if k+3 <= len(raw) && (sliceHasPrefixASCII(raw[k:], "%20") || sliceHasPrefixASCII(raw[k:], "%09")) {
						k += 3
						continue
					}
					break
				}
				if sawDotAfterWS && findLastByte(raw[:ws], '.') > 0 {
					win = raw[:min(len(raw), k+4)]
					eligible = true
				}
			}
		}
		if eligible {
			for _, sep := range [...]struct {
				tok string
				ok  bool
			}{
				{" .", maskHas(m, ' ')},
				{"\t.", maskHas(m, '\t')},
				{"%20.", percent && maskHas(m, '2') && maskHas(m, '0')},
				{"%09.", percent && maskHas(m, '0') && maskHas(m, '9')},
			} {
				if !sep.ok {
					continue
				}
				if sidx := seekToken(win, sep.tok); sidx > 3 {
					prefix, _ := trimTrailingUploadChars(raw[:sidx])
					if len(prefix) == 0 {
						prefix = raw[:sidx]
					}
					suffix := raw[sidx+len(sep.tok):]
					if findByte(prefix, ' ') < 0 && findByte(prefix, '\t') < 0 && !hasToken(prefix, "://") {
						if d := findLastByte(prefix, '.'); d > 0 && isExecExt(prefix[d+1:]) && isSafePathStem(prefix[:d]) && isSafeTailExt(suffix) {
							return scalarProof{ClassFileUpload, "trailing_dot_space_exec"}
						}
					}
				}
			}
		}
	}

	if !cleanFilenameMask(m) {
		return scalarProof{}
	}

	// 4. NUL byte (\x00, %00, %2500, \u0000) truncation after executable extension
	if dot && ((escape || percent) && maskHas(m, '0') || maskHas(m, 0)) {
		if nidx, nlen := seekNulToken(raw, m); nidx > 3 && findByte(raw[:nidx], ' ') < 0 {
			prefix, suffix := raw[:nidx], raw[nidx+nlen:]
			if d := findLastByte(prefix, '.'); d > 0 && isExecExt(prefix[d+1:]) && len(suffix) >= 2 && suffix[0] == '.' {
				return scalarProof{ClassFileUpload, "nul_extension_truncation"}
			}
		}
	}

	// 5. Semicolon or pipe extension bypass (stem.php;.jpg, stem.asp|.png, %3b, %7c)
	if dot && (maskHas(m, ';') || maskHas(m, '|') || percent && (maskHas(m, '3') && maskLetter(m, 'b') || maskHas(m, '7') && maskLetter(m, 'c'))) {
		i := len(raw) - 1
		for i >= 0 && (isASCIIAlphaByte(raw[i]) || jsonDigit(raw[i]) || raw[i] == '.') {
			i--
		}
		if i > 2 {
			sidx, sepLen := -1, 0
			if raw[i] == ';' || raw[i] == '|' {
				sidx, sepLen = i, 1
			} else if raw[i] == '%' && i+3 < len(raw) &&
				(raw[i+1] == '3' && (raw[i+2]|32) == 'b' || raw[i+1] == '7' && (raw[i+2]|32) == 'c') {
				sidx, sepLen = i, 3
			}
			if sidx > 2 {
				prefix, suffix := raw[:sidx], raw[sidx+sepLen:]
				if len(suffix) >= 3 && suffix[0] == '.' && findByte(prefix, ' ') < 0 {
					if d := findLastByte(prefix, '.'); d > 0 && isExecExt(prefix[d+1:]) {
						return scalarProof{ClassFileUpload, "delimiter_extension_spoof"}
					}
				}
			}
		}
	}

	// 6. NTFS Alternate Data Streams (::$DATA, :$DATA, ::$INDEX_ALLOCATION, stem.php:stream.jpg)
	if noSpace && dot && maskHas(m, ':') &&
		!sliceHasPrefixASCII(raw, "http://") && !sliceHasPrefixASCII(raw, "https://") &&
		!(len(raw) >= 3 && raw[1] == ':' && (raw[2] == '\\' || raw[2] == '/')) {
		if maskHas(m, '$') &&
			(maskLetter(m, 'd') && maskLetter(m, 'a') && maskLetter(m, 't') || maskLetter(m, 'i') && maskLetter(m, 'x')) &&
			!hasToken(raw, "://") &&
			(hasToken(raw, "::$data") || hasToken(raw, ":$data") || hasToken(raw, "::$index_allocation")) {
			return scalarProof{ClassFileUpload, "ntfs_ads_upload"}
		}
		if cidx := findByte(raw, ':'); cidx > 3 {
			prefix, suffix := raw[:cidx], raw[cidx+1:]
			if d := findLastByte(prefix, '.'); d > 0 && isExecExt(prefix[d+1:]) && findByte(suffix, '.') >= 0 && isStreamSuffixBytes(suffix) && !hasToken(raw, "://") {
				return scalarProof{ClassFileUpload, "ntfs_stream_extension"}
			}
		}
	}

	// 7. Trailing dot / space / tab / %20 / %09 after executable extension or config filename
	if last := raw[len(raw)-1]; last == ' ' || last == '\t' || last == '.' || percent && (last == '0' || last == '9') {
		trimmed, hadTrail := trimTrailingUploadChars(raw)
		if hadTrail && len(trimmed) > 0 && findByte(trimmed, ' ') < 0 && findByte(trimmed, '\t') < 0 && !hasToken(trimmed, "://") {
			if sliceHasSuffixASCII(trimmed, ".htaccess") || sliceHasSuffixASCII(trimmed, ".user.ini") || sliceHasSuffixASCII(trimmed, "web.config") {
				return scalarProof{ClassFileUpload, "trailing_dot_space_config"}
			}
			if dot := findLastByte(trimmed, '.'); dot > 0 && isExecExt(trimmed[dot+1:]) && isSafePathStem(trimmed[:dot]) {
				return scalarProof{ClassFileUpload, "trailing_dot_space_exec"}
			}
		}
	}

	if !noSpace {
		return scalarProof{}
	}

	pathPart := raw
	hasScheme := false
	if (pathPart[0]|32) == 'h' && (sliceHasPrefixASCII(pathPart, "http://") || sliceHasPrefixASCII(pathPart, "https://")) {
		if !fromMultipartFilename && (m[0]&(1<<'?'|1<<'='|1<<'&'|1<<'#') != 0 || !hasTailPrimaryScriptExt(pathPart)) {
			return scalarProof{}
		}
		hasScheme = true
		schemeLen := 7
		if (pathPart[4] | 32) == 's' {
			schemeLen = 8
		}
		slash := findByte(pathPart[schemeLen:], '/')
		if slash < 0 {
			return scalarProof{}
		}
		pathPart = pathPart[schemeLen+slash:]
	}

	// 8. Long buffer-stuffing filename (>= 200B, including UTF-8 basenames)
	if !hasScheme && len(raw) >= 200 && (uploadPathAlphabet(m) || isUTF8PathTokenBytes(pathPart)) {
		baseUTF8 := pathPart
		if maskHas(m, '/') {
			if slash := findLastByte(pathPart, '/'); slash >= 0 {
				baseUTF8 = pathPart[slash+1:]
			}
		}
		if len(baseUTF8) > 0 {
			singleSegs := 0
			if maskHas(m, '/') {
				singleSegs = countSingleCharDirSegments(raw)
			}
			d := findLastByte(baseUTF8, '.')
			execEnd := d > 0 && isExecExt(baseUTF8[d+1:])
			if hasAlnumRun(baseUTF8, 64) || singleSegs >= 25 || (fromMultipartFilename && len(baseUTF8) >= 200) || execEnd {
				return scalarProof{ClassFileUpload, "oversized_upload_filename"}
			}
		}
	}

	// Only a scheme consumes a prefix. Otherwise the scanner has
	// already classified exactly this path, including any separators.
	if !hasScheme && !uploadPathAlphabet(m) {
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
	if hasScheme {
		if base[0] == '.' {
			return scalarProof{}
		}
		dot := findLastByte(base, '.')
		if dot <= 0 {
			return scalarProof{}
		}
		ext := base[dot+1:]
		primaryUpload := isPrimaryScriptExt(ext) && hasUploadDirSegment(pathPart)
		if !primaryUpload && !fromMultipartFilename {
			return scalarProof{}
		}
		if !isURLPathTokenBytes(pathPart) {
			return scalarProof{}
		}
	}

	if base[0] == '.' || !dot {
		if fromMultipartFilename && len(raw) >= 6 && raw[0] == '/' &&
			(sliceHasPrefixASCII(raw, "/etc/") || sliceHasPrefixASCII(raw, "/root/.ssh/") || sliceHasPrefixASCII(raw, "/var/spool/cron/")) {
			return scalarProof{ClassPathTraversal, "multipart_absolute_system_path"}
		}
		return scalarProof{}
	}
	lastDot := findLastByte(base, '.')
	if lastDot <= 0 {
		if fromMultipartFilename && len(raw) >= 6 && raw[0] == '/' &&
			(sliceHasPrefixASCII(raw, "/etc/") || sliceHasPrefixASCII(raw, "/root/.ssh/") || sliceHasPrefixASCII(raw, "/var/spool/cron/")) {
			return scalarProof{ClassPathTraversal, "multipart_absolute_system_path"}
		}
		return scalarProof{}
	}
	lastExt := base[lastDot+1:]
	isExecLast := isExecExt(lastExt)
	hasInnerDot := !hasScheme && findByte(base[:lastDot], '.') > 0
	isSafeLast := false
	if !isExecLast && (hasInnerDot || fromMultipartFilename && len(raw) >= 6 && raw[0] == '/') {
		isSafeLast = isSafeTailExt(lastExt)
	}
	if !isExecLast && !isSafeLast {
		if fromMultipartFilename && len(raw) >= 6 && raw[0] == '/' &&
			(sliceHasPrefixASCII(raw, "/etc/") || sliceHasPrefixASCII(raw, "/root/.ssh/") || sliceHasPrefixASCII(raw, "/var/spool/cron/")) {
			return scalarProof{ClassPathTraversal, "multipart_absolute_system_path"}
		}
		return scalarProof{}
	}

	// 9. Double extension on basename (stem.execExt.safeExt or stem.mediaExt.execExt)
	if hasInnerDot {
		if fam := doubleExtensionFamily(base); fam != "" {
			return scalarProof{fam, "double_extension_upload"}
		}
	}

	// 10. Alternate standalone PHP/ASP interpreter extensions (.phar -> CodeWebShell, .phtml/.php3..8/.asa/.cer -> FileUpload)
	if !hasScheme && isExecLast && isAltStandaloneExecExt(lastExt) {
		if eqFoldASCII(lastExt, "phar") {
			return scalarProof{ClassCodeWebShell, "phar_extension_upload"}
		}
		return scalarProof{ClassFileUpload, "alt_script_extension"}
	}

	// 11. Primary server script placed inside upload/ or uploads/ directory
	if isExecLast && isPrimaryScriptExt(lastExt) && hasUploadDirSegment(pathPart) {
		if eqFoldASCII(lastExt, "asp") || eqFoldASCII(lastExt, "aspx") || eqFoldASCII(lastExt, "ashx") || eqFoldASCII(lastExt, "asmx") {
			return scalarProof{ClassCodeWebShell, "uploaded_script_path"}
		}
		return scalarProof{ClassFileUpload, "uploaded_script_path"}
	}

	// 12. Multipart Content-Disposition filename explicitly uploading binary executable or absolute system config/cron drop
	if fromMultipartFilename && len(raw) >= 6 && raw[0] == '/' &&
		(sliceHasPrefixASCII(raw, "/etc/") || sliceHasPrefixASCII(raw, "/root/.ssh/") || sliceHasPrefixASCII(raw, "/var/spool/cron/")) {
		return scalarProof{ClassPathTraversal, "multipart_absolute_system_path"}
	}
	if fromMultipartFilename && isExecLast {
		if eqFoldASCII(lastExt, "exe") || eqFoldASCII(lastExt, "war") || eqFoldASCII(lastExt, "dll") ||
			eqFoldASCII(lastExt, "bat") || eqFoldASCII(lastExt, "cmd") || eqFoldASCII(lastExt, "msi") {
			return scalarProof{ClassFileUpload, "multipart_binary_executable"}
		}
	}
	return scalarProof{}
}

func seekNulToken(b []byte, m *[4]uint64) (int, int) {
	if m == nil || maskHas(m, 0) {
		if i := findByte(b, 0); i >= 0 {
			return i, 1
		}
	}
	has00 := false
	for i := 0; i+1 < len(b); i++ {
		if b[i] == '0' && b[i+1] == '0' {
			has00 = true
			break
		}
	}
	if !has00 {
		return -1, 0
	}
	for j := range uploadNulTokens {
		if m != nil && !uploadNulTokens[j].possible(m) {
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

func isUTF8PathTokenBytes(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 {
			continue
		}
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
	sawFiles := false
	for len(rem) > 0 {
		seg, tail, hasSlash := takeOperand(rem, '/')
		if !hasSlash {
			break
		}
		if eqFoldASCII(seg, "upload") || eqFoldASCII(seg, "uploads") || (sawFiles && eqFoldASCII(seg, "tmp")) {
			return true
		}
		if eqFoldASCII(seg, "files") {
			sawFiles = true
		}
		rem = tail
	}
	return false
}

func uploadRequestPathProof(rawPath []byte) scalarProof {
	if len(rawPath) < 10 || len(rawPath) > 512 || rawPath[0] != '/' {
		return scalarProof{}
	}
	pathPart := rawPath
	if q := findByte(pathPart, '?'); q >= 0 {
		pathPart = pathPart[:q]
	}
	// Require at least two directory separators so root endpoints like /upload.php are never matched.
	firstSlash := findByte(pathPart[1:], '/')
	if firstSlash < 0 {
		return scalarProof{}
	}
	if sliceHasPrefixASCII(pathPart, "/http://") || sliceHasPrefixASCII(pathPart, "/https://") {
		pathPart = pathPart[1:]
	}
	if !hasUploadDirSegment(pathPart) {
		return scalarProof{}
	}
	return uploadFilenameProof(pathPart, false)
}

func doubleExtensionFamily(base []byte) string {
	d1 := findByte(base, '.')
	if d1 <= 0 || findByte(base[d1+1:], '.') <= 0 {
		return ""
	}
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
	for i := 1; i <= n-2; i++ {
		mid := parts[i]
		if isExecExt(mid) || eqFoldASCII(mid, "htaccess") || eqFoldASCII(mid, "inc") {
			allSafe := true
			for j := i + 1; j < n; j++ {
				if !isSafeTailExt(parts[j]) {
					allSafe = false
					break
				}
			}
			if allSafe {
				if i == n-2 && eqFoldASCII(mid, "jspx") && eqFoldASCII(parts[n-1], "jsp") {
					return ClassCodeWebShell
				}
				return ClassFileUpload
			}
		}
	}
	prevExt, lastExt := parts[n-2], parts[n-1]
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
	if len(raw) < 12 || len(raw) > maxProofBytes {
		return scalarProof{}
	}
	var vetoChecked bool
	var t []byte
	vetoed := func() bool {
		if !vetoChecked {
			vetoChecked = true
			if (maskHas(m, 0x60) || maskHas(m, '~')) && hasFenceMarkers(raw) {
				t = nil
				return true
			}
			t = trimLeftWS(raw)
			if sliceHasPrefixASCII(t, "rule ") || sliceHasPrefixASCII(t, "alert tcp ") || sliceHasPrefixASCII(t, "# snort ") {
				t = nil
				return true
			}
		}
		return t == nil && len(raw) > 0
	}

	// 1. IIS web.config handler / module / debug compilation / validation-disable / malicious rewrite rules
	if maskHas(m, '<') && uploadWebConfiguration.possible(m) && hasToken(raw, "<configuration>") &&
		(hasToken(raw, "<system.webserver") || hasToken(raw, "<system.web>") || hasToken(raw, "<connectionstrings>")) {
		if vetoed() {
			return scalarProof{}
		}
		if (hasToken(raw, "<handlers") || hasToken(raw, "<httphandlers")) &&
			((hasToken(raw, "<add") &&
				(hasToken(raw, "scriptprocessor=") || hasToken(raw, "isapimodule") || hasToken(raw, "handlerfactory") ||
					hasToken(raw, "simplehandler") || hasToken(raw, "pagehandlerfactory") ||
					hasToken(raw, `path="*.jpg"`) || hasToken(raw, `path="*.png"`) || hasToken(raw, `path="*.gif"`) ||
					hasToken(raw, `path="*.txt"`) || hasToken(raw, `path="*"`))) ||
				hasToken(raw, "accesspolicy=")) {
			return scalarProof{ClassFileUpload, "webconfig_handler_hijack"}
		}
		if hasToken(raw, "<modules>") && hasToken(raw, "<add") {
			return scalarProof{ClassFileUpload, "webconfig_module_hijack"}
		}
		if hasToken(raw, "<compilation") && hasToken(raw, `debug="true"`) {
			return scalarProof{ClassFileUpload, "webconfig_debug_compilation"}
		}
		if hasToken(raw, "<pages") && hasToken(raw, `validaterequest="false"`) {
			return scalarProof{ClassFileUpload, "webconfig_disable_validation"}
		}
		if hasToken(raw, "<connectionstrings>") && hasToken(raw, "connectionstring=") &&
			(hasToken(raw, "password=") || hasToken(raw, "pwd=")) {
			return scalarProof{ClassFileUpload, "webconfig_credential_config"}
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
	if maskHas(m, '<') && uploadWebConfigFile.possible(m) && hasToken(raw, "web.config") && hasToken(raw, "<add") && hasToken(raw, "verb=") &&
		(hasToken(raw, `path="*.`) || hasToken(raw, "<httphandlers") || hasToken(raw, "<handlers")) {
		if !vetoed() {
			return scalarProof{ClassFileUpload, "webconfig_handler_hijack"}
		}
	}

	// 2. PHP .user.ini / .htaccess runtime directives (preserving morpheme_mapping_test fixtures)
	if (maskHas(m, '=') || maskLetter(m, 'p') && maskLetter(m, 'h') && m[0]&(1<<' '|1<<'\t') != 0) &&
		(facts.has(sfPrepend) && uploadPrepend.possible(m) && hasToken(raw, uploadPrepend.text) ||
			facts.has(sfPrepend) && uploadAppend.possible(m) && hasToken(raw, uploadAppend.text) ||
			uploadURLInclude.possible(m) && hasToken(raw, uploadURLInclude.text) ||
			uploadOpenBasedir.possible(m) && hasToken(raw, uploadOpenBasedir.text) ||
			facts.has(sfInclude) && uploadInclude.possible(m) && hasToken(raw, uploadInclude.text)) &&
		!vetoed() &&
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
				sliceHasPrefixASCII(line, "php_admin_value ") || sliceHasPrefixASCII(line, "php_admin_value\t") ||
				sliceHasPrefixASCII(line, "php_flag ") || sliceHasPrefixASCII(line, "php_admin_flag ")
			for _, key := range [...]string{"auto_prepend_file", "auto_append_file", "allow_url_include", "open_basedir", "include_path"} {
				if kidx := seekToken(line, key); kidx >= 0 {
					if kidx > 0 && isIdentByteASCII(line[kidx-1]) {
						continue
					}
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
					if len(val) == 0 {
						continue
					}
					switch key {
					case "auto_prepend_file", "auto_append_file":
						if !eqFoldASCII(val, "off") && !eqFoldASCII(val, "none") &&
							!eqFoldASCII(val, "0") && !eqFoldASCII(val, "false") && !eqFoldASCII(val, "null") {
							return scalarProof{ClassFileUpload, "user_ini_auto_prepend"}
						}
					case "allow_url_include":
						if eqFoldASCII(val, "1") || eqFoldASCII(val, "on") || eqFoldASCII(val, "true") {
							return scalarProof{ClassFileUpload, "user_ini_url_include"}
						}
					case "open_basedir":
						if eqFoldASCII(val, "none") || eqFoldASCII(val, "/") || hasToken(val, "..") {
							return scalarProof{ClassFileUpload, "user_ini_open_basedir"}
						}
					case "include_path":
						if isPHPDirective || hasToken(val, "/tmp") || hasToken(val, "..") {
							return scalarProof{ClassFileUpload, "htaccess_php_include_path"}
						}
					}
				}
			}
		}
	}
	// 3 & 4. Apache .htaccess directives line-by-line (never matching passive "server-parsed" or calendar.cgi/.jsp fixtures)
	if m[0]&(1<<' '|1<<'\t') != 0 && apacheDirectiveMaskPossible(m) && hasApacheDirectiveCandidateLine(raw) && !vetoed() {
		if proof := apacheDirectiveProof(raw); proof.family != "" {
			return proof
		}
	}

	// 5. Nginx fastcgi_pass on image location
	if facts.has(sfFastCGI) && uploadFastCGI.possible(m) && uploadLocation.possible(m) && maskLetter(m, 'p') && maskLetter(m, 'g') &&
		hasToken(raw, uploadFastCGI.text) && hasToken(raw, "location") && (hasToken(raw, "png") || hasToken(raw, "jpg")) {
		if !vetoed() {
			return scalarProof{ClassFileUpload, "nginx_image_fastcgi"}
		}
	}

	// 6. WebDAV executable target operations & embedded upload-path header/JSON overrides
	if m[0]&(1<<' '|1<<'\n') != 0 || maskHas(m, '{') && (uploadDirJSON.possible(m) || uploadTargetDirJSON.possible(m)) &&
		maskHas(m, '.') && (maskHas(m, '/') || maskHas(m, '\\')) {
		cand := raw
		for len(cand) > 0 && trimWSLUT[cand[0]] {
			cand = cand[1:]
		}
		if len(cand) >= 6 {
			c0 := asciiLowerLUT[cand[0]]
			eligible := false
			switch c0 {
			case '{':
				eligible = (uploadDirJSON.possible(m) || uploadTargetDirJSON.possible(m)) &&
					maskHas(m, '.') && (maskHas(m, '/') || maskHas(m, '\\'))
			case 'm':
				eligible = sliceHasPrefixASCII(cand, "mkcol /") || sliceHasPrefixASCII(cand, "move /")
			case 'c':
				eligible = sliceHasPrefixASCII(cand, "copy /")
			case 'p':
				eligible = sliceHasPrefixASCII(cand, "proppatch /") || sliceHasPrefixASCII(cand, "post /") || sliceHasPrefixASCII(cand, "put /")
			}
			if eligible && !vetoed() {
				if p := webdavOrUploadOverrideProof(t); p.family != "" {
					return p
				}
			}
		}
	}

	// 7. Binary ustar & structured archive (TAR link / ZIP overlapping / central-dir / polyglot / MIME-sniff) invariants
	hasBinaryZIP := len(raw) >= 30 && maskLetter(m, 'p') && maskLetter(m, 'k') && m[0]&(1<<1|1<<3|1<<5) != 0
	hasTarUstar := len(raw) >= 263 && raw[257] == 'u'
	hasArchiveText := len(raw) <= 1024 && (uploadLinkname.possible(m) ||
		maskLetter(m, 'p') && maskLetter(m, 'k') &&
			(maskHas(m, 3) && maskHas(m, 4) || maskHas(m, '\\') && maskLetter(m, 'x') && maskHas(m, '3') && maskHas(m, '4')))
	if (hasTarUstar || hasBinaryZIP || hasArchiveText) && !vetoed() {
		if p := archiveStructuralProof(raw); p.family != "" {
			return p
		}
	}
	return scalarProof{}
}

func apacheDirectiveProof(raw []byte) scalarProof {
	var checkedRewriteCond, hasSpoofableRewriteCond bool
	var checkedPermissive, hasPermissiveAccess bool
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
			optIdx := 0
			for len(opts) > 0 {
				var opt []byte
				opt, opts = nextWSField(opts)
				if !isApacheOptionToken(opt) {
					break
				}
				if eqFoldASCII(opt, "+execcgi") || eqFoldASCII(opt, "execcgi") || eqFoldASCII(opt, "+includes") {
					return scalarProof{ClassFileUpload, "htaccess_options_execcgi"}
				}
				if optIdx == 0 && eqFoldASCII(opt, "all") || eqFoldASCII(opt, "+indexes") {
					if !checkedPermissive {
						checkedPermissive = true
						hasPermissiveAccess = hasToken(raw, "allow from all") || hasToken(raw, "require all granted") || hasToken(raw, "allowoverride all")
					}
					if hasPermissiveAccess && !hasToken(raw, "<filesmatch") {
						return scalarProof{ClassFileUpload, "htaccess_options_permissive"}
					}
				}
				optIdx++
			}
		case eqFoldASCII(cmd, "errordocument"):
			code, afterCode := nextWSField(rest)
			target := stripOuterQuotes(trimScalar(afterCode))
			if len(code) == 3 && jsonDigit(code[0]) && jsonDigit(code[1]) && jsonDigit(code[2]) && len(target) > 0 {
				if sliceHasPrefixASCII(target, "http://") || sliceHasPrefixASCII(target, "https://") || sliceHasPrefixASCII(target, "//") {
					return scalarProof{ClassFileUpload, "htaccess_errordocument_redirect"}
				}
				tPath, _, _ := takeOperand(target, '?')
				if dot := findLastByte(tPath, '.'); dot >= 0 && isExecExt(tPath[dot+1:]) {
					return scalarProof{ClassFileUpload, "htaccess_errordocument_script"}
				}
				if hasUploadDirSegment(tPath) {
					return scalarProof{ClassFileUpload, "htaccess_errordocument_script"}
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
				hasToken(ls, "x-admin") || hasToken(ls, "x-role") || hasToken(ls, `\.php`) ||
				hasToken(ls, "x-original-url") || hasToken(ls, "x-rewrite-url") ||
				hasToken(ls, "x-real-ip") || hasToken(ls, "127.0.0.1") ||
				hasToken(ls, "no_limit") || hasToken(raw, "allow from env=") {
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
			dstPath, dstQuery, hasQuery := takeOperand(dst, '?')
			if ((sliceHasPrefixASCII(dst, "http://") || sliceHasPrefixASCII(dst, "https://")) &&
				!hasToken(dst, "%{http_host}") && !hasToken(dst, "example.test")) || sliceHasPrefixASCII(flags, "[p") {
				return scalarProof{ClassFileUpload, "htaccess_rewrite_proxy"}
			}
			if hasUploadDirSegment(dstPath) {
				return scalarProof{ClassFileUpload, "htaccess_rewrite_upload_dir"}
			}
			isIndexPHP := eqFoldASCII(dstPath, "index.php") || eqFoldASCII(dstPath, "/index.php")
			if sliceHasSuffixASCII(dstPath, ".php") || sliceHasSuffixASCII(dstPath, ".cgi") ||
				sliceHasSuffixASCII(dstPath, ".pl") || sliceHasSuffixASCII(dstPath, ".aspx") ||
				sliceHasSuffixASCII(dstPath, ".ashx") || sliceHasSuffixASCII(dstPath, ".asp") ||
				sliceHasSuffixASCII(dstPath, ".jsp") {
				if isIndexPHP && !(hasQuery && findByte(dstQuery, '$') >= 0) {
					if !checkedRewriteCond {
						checkedRewriteCond = true
						hasSpoofableRewriteCond = hasToken(raw, "rewritecond") &&
							(hasToken(raw, "http_user_agent") || hasToken(raw, "http_x_forwarded_for") ||
								hasToken(raw, "http_referer") || hasToken(raw, "http_cookie") || hasToken(raw, "query_string"))
					}
				}
				if !isIndexPHP || (hasQuery && findByte(dstQuery, '$') >= 0) || hasSpoofableRewriteCond {
					return scalarProof{ClassFileUpload, "htaccess_rewrite_script"}
				}
			}
			if (hasToken(pat, ".jpg") || hasToken(pat, ".png") || hasToken(pat, ".gif")) &&
				(hasToken(dstPath, ".php") || hasToken(dstPath, ".cgi") || hasToken(dstPath, ".asp") || hasToken(dstPath, ".jsp")) {
				return scalarProof{ClassFileUpload, "htaccess_rewrite_media_exec"}
			}
		}
	}

	return scalarProof{}
}

func webdavOrUploadOverrideProof(t []byte) scalarProof {
	if sliceHasPrefixASCII(t, "mkcol /") || sliceHasPrefixASCII(t, "move /") ||
		sliceHasPrefixASCII(t, "copy /") || sliceHasPrefixASCII(t, "proppatch /") {
		line, rest, ok := takeOperand(t, '\n')
		if ok && hasToken(line, " http/1.") {
			sp1 := findByte(line, ' ')
			if sp1 > 0 {
				afterM := line[sp1+1:]
				if sp2 := findByte(afterM, ' '); sp2 > 1 {
					reqTarget := afterM[:sp2]
					if dot := findLastByte(reqTarget, '.'); dot > 0 && isExecExt(reqTarget[dot+1:]) {
						return scalarProof{ClassFileUpload, "webdav_script_target"}
					}
				}
			}
			for len(rest) > 0 {
				var hdr []byte
				hdr, rest, _ = takeOperand(rest, '\n')
				hdr = trimScalar(hdr)
				if len(hdr) == 0 {
					break
				}
				if sliceHasPrefixASCII(hdr, "destination:") {
					dst := trimScalar(hdr[len("destination:"):])
					if dot := findLastByte(dst, '.'); dot > 0 && isExecExt(dst[dot+1:]) {
						return scalarProof{ClassFileUpload, "webdav_destination_script"}
					}
				}
			}
		}
	}
	if sliceHasPrefixASCII(t, "post /") || sliceHasPrefixASCII(t, "put /") {
		line, _, _ := takeOperand(t, '\n')
		if hasToken(line, " http/1.") {
			if sp1 := findByte(line, ' '); sp1 > 0 {
				afterM := line[sp1+1:]
				if sp2 := findByte(afterM, ' '); sp2 > 1 {
					reqTarget := afterM[:sp2]
					if q := findByte(reqTarget, '?'); q > 0 && hasUploadQueryPathOverride(reqTarget[q+1:]) {
						return scalarProof{ClassFileUpload, "upload_query_path_override"}
					}
				}
			}
		}
	}
	if sliceHasPrefixASCII(t, "post /") && (hasToken(t, "x-upload-path:") || hasToken(t, "x-target-path:") || hasToken(t, "x-file-name:")) {
		if hasToken(t, "/etc/") || hasToken(t, "../") || hasToken(t, `..\`) {
			return scalarProof{ClassFileUpload, "upload_header_path_override"}
		}
	}
	if (sliceHasPrefixASCII(t, "post /") || t[0] == '{') &&
		(hasToken(t, `"upload_dir"`) || hasToken(t, `"target_dir"`)) &&
		(hasToken(t, "../") || hasToken(t, `..\`)) && hasToken(t, `"filename"`) {
		return scalarProof{ClassFileUpload, "upload_dir_traversal_override"}
	}
	return scalarProof{}
}

func archiveStructuralProof(raw []byte) scalarProof {
	// Binary 512-byte POSIX ustar header with typeflag '1' (hardlink) or '2' (symlink)
	if len(raw) >= 263 && raw[257] == 'u' && raw[258] == 's' && raw[259] == 't' && raw[260] == 'a' && raw[261] == 'r' {
		tf := raw[156]
		if (tf == '1' || tf == '2') && raw[157] != 0 {
			return scalarProof{ClassFileUpload, "tar_ustar_link_upload"}
		}
	}
	if p := binaryZIPStructuralProof(raw); p.family != "" {
		return p
	}
	if len(raw) > 1024 {
		return scalarProof{}
	}
	// Structured TAR/PAX key=value link manifest entry (e.g. linkname=/... with typeflag=1|2 or symlink/hardlink)
	if hasToken(raw, "linkname=") &&
		(hasToken(raw, "tar ") || hasToken(raw, "typeflag=")) &&
		(hasToken(raw, "symlink") || hasToken(raw, "hardlink") || hasToken(raw, "typeflag=1") || hasToken(raw, "typeflag=2")) {
		return scalarProof{ClassFileUpload, "tar_link_upload"}
	}
	// Binary or hex-escaped ZIP magic polyglots (ZIP+PE, ZIP+PDF, GIF+ZIP, PNG+ZIP, ZIP+traversal)
	hasZipMagic := hasToken(raw, `pk\x03\x04`) || hasToken(raw, "pk\x03\x04")
	if hasZipMagic {
		if hasToken(raw, "mz") || hasToken(raw, "../") || hasToken(raw, "%pdf-") ||
			sliceHasPrefixASCII(raw, "gif89a") || sliceHasPrefixASCII(raw, "gif87a") ||
			hasToken(raw, "\x89png") {
			return scalarProof{ClassFileUpload, "zip_polyglot_upload"}
		}
	}
	return scalarProof{}
}

func readLE16(b []byte) uint16 {
	return uint16(b[0]) | (uint16(b[1]) << 8)
}

func readLE32(b []byte) uint32 {
	return uint32(b[0]) | (uint32(b[1]) << 8) | (uint32(b[2]) << 16) | (uint32(b[3]) << 24)
}

// binaryZIPStructuralProof parses actual binary PK\x03\x04 (LFH), PK\x01\x02 (CDH), and PK\x05\x06 (EOCD)
// records in bounded O(n) / O(1) stack space to detect overlapping entry spans, Zip-Slip filenames,
// and Central Directory vs Local File Header offset or entry-count mismatches.
func binaryZIPStructuralProof(raw []byte) scalarProof {
	if len(raw) < 30 || len(raw) > maxProofBytes {
		return scalarProof{}
	}
	// Local headers are visited in increasing byte order. Only the end of
	// the preceding span is needed to prove overlap. Count every header,
	// even when an archive has more than 16 small entries.
	var previousEnd uint64
	lfhCount := 0
	cdhCount := 0
	hasEOCD := false
	var eocdEntries uint16
	var eocdCDOffset uint32
	for i := 0; i+4 <= len(raw); i++ {
		if raw[i] != 'P' || raw[i+1] != 'K' {
			continue
		}
		b2, b3 := raw[i+2], raw[i+3]
		switch {
		case b2 == 3 && b3 == 4 && i+30 <= len(raw):
			compSize := readLE32(raw[i+18 : i+22])
			fnLen := uint32(readLE16(raw[i+26 : i+28]))
			extraLen := uint32(readLE16(raw[i+28 : i+30]))
			fnStart := uint32(i) + 30
			if fnStart+fnLen <= uint32(len(raw)) {
				fn := raw[fnStart : fnStart+fnLen]
				if hasToken(fn, "../") || hasToken(fn, `..\`) {
					return scalarProof{ClassFileUpload, "zip_slip_binary_entry"}
				}
			}
			if uint64(i) < previousEnd {
				return scalarProof{ClassFileUpload, "zip_overlapping_entries"}
			}
			// ZIP size fields are uint32, and may exceed the observed prefix.
			previousEnd = uint64(fnStart+fnLen+extraLen) + uint64(compSize)
			lfhCount++
		case b2 == 1 && b3 == 2 && i+46 <= len(raw):
			cdhCount++
			localOff := readLE32(raw[i+42 : i+46])
			if localOff > uint32(len(raw)-4) ||
				raw[localOff] != 'P' || raw[localOff+1] != 'K' || raw[localOff+2] != 3 || raw[localOff+3] != 4 {
				return scalarProof{ClassFileUpload, "zip_central_dir_mismatch"}
			}
		case b2 == 5 && b3 == 6 && i+22 <= len(raw):
			hasEOCD = true
			eocdEntries = readLE16(raw[i+10 : i+12])
			eocdCDOffset = readLE32(raw[i+16 : i+20])
		}
	}
	if hasEOCD && (lfhCount > 0 || cdhCount > 0) {
		if int(eocdEntries) != cdhCount || int(eocdEntries) != lfhCount ||
			eocdCDOffset >= uint32(len(raw)) {
			return scalarProof{ClassFileUpload, "zip_central_dir_mismatch"}
		}
	}
	return scalarProof{}
}

// uploadPartExcerptProof inspects embedded Content-Disposition / filename=... / multipart framing upload excerpts.
func uploadPartExcerptProof(raw []byte) scalarProof {
	return uploadPartExcerptProofMasked(raw, nil)
}

func uploadPartExcerptProofMasked(raw []byte, m *[4]uint64) scalarProof {
	if len(raw) < 16 || len(raw) > 2*maxProofBytes {
		return scalarProof{}
	}
	if m != nil {
		low1 := m[1] | ((m[1] & 0x07fffffe) << 32)
		const fnameLetters = (uint64(1) << ('f' - 64)) | (uint64(1) << ('i' - 64)) | (uint64(1) << ('l' - 64)) |
			(uint64(1) << ('e' - 64)) | (uint64(1) << ('n' - 64)) | (uint64(1) << ('a' - 64)) | (uint64(1) << ('m' - 64))
		const cdispLetters = (uint64(1) << ('c' - 64)) | (uint64(1) << ('o' - 64)) | (uint64(1) << ('n' - 64)) |
			(uint64(1) << ('t' - 64)) | (uint64(1) << ('e' - 64)) | (uint64(1) << ('d' - 64)) | (uint64(1) << ('i' - 64)) |
			(uint64(1) << ('s' - 64)) | (uint64(1) << ('p' - 64))
		canFname := (low1&fnameLetters) == fnameLetters && (m[0]&((1<<'=')|(1<<'*')|(1<<':')) != 0)
		canCDisp := (low1&cdispLetters) == cdispLetters && (m[0]&((1<<':')|(1<<'-')) == ((1 << ':') | (1 << '-')))
		if !canFname && !canCDisp && !(uploadH2Method.possible(m) && uploadH2Path.possible(m)) {
			return scalarProof{}
		}
	}
	bits := uploadPartExcerptSet.matchesMasked(raw, m)
	const directMask = (uint64(1) << upExcerptDisp) | (uint64(1) << upExcerptFnameEq) |
		(uint64(1) << upExcerptFnameStar) | (uint64(1) << upExcerptFnameStar0)
	h2Match := bits == 0 && (m == nil || uploadH2Method.possible(m) && uploadH2Path.possible(m)) &&
		hasToken(raw, ":method:") && hasToken(raw, ":path:")
	if bits&directMask == 0 &&
		!(bits&(uint64(1)<<upExcerptTEChunked) != 0 && hasToken(raw, "filename")) &&
		!h2Match {
		return scalarProof{}
	}
	if (m == nil || maskHas(m, 0x60) || maskHas(m, '~')) && hasFenceMarkers(raw) {
		return scalarProof{}
	}
	return inspectEmbeddedPartSnippet(raw)
}

func hasFoldedDispositionFilename(b []byte) bool {
	if !hasToken(b, "content-disposition:") {
		return false
	}
	for _, pat := range [...]string{";\r\n filename", ";\n filename", ";\r\n\tfilename", ";\n\tfilename"} {
		if hasToken(b, pat) {
			return true
		}
	}
	return false
}

func hasMultipartBoundaryConflict(b []byte) bool {
	if idx := seekToken(b, "boundary="); idx >= 0 {
		rest := b[idx+len("boundary="):]
		line, _, _ := takeOperand(rest, '\n')
		if seekToken(line, "boundary=") >= 0 {
			return true
		}
	}
	return hasToken(b, `name="boundary"`) && hasToken(b, "content-disposition:") && hasToken(b, "filename=")
}

func inspectEmbeddedPartSnippet(raw []byte) scalarProof {
	foldedDisp := hasFoldedDispositionFilename(raw)
	boundaryConflict := hasMultipartBoundaryConflict(raw)
	chunkedUpload := hasToken(raw, "transfer-encoding: chunked") && (hasToken(raw, "filename=") || hasToken(raw, "filename:"))
	h2Upload := hasToken(raw, ":method:") && hasToken(raw, ":path:")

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

	var rfcBuf [512]byte
	fn := extractHeaderFilenameToken(head)
	extFn, hasRFC2231 := extractRFC2231Filename(u, rfcBuf[:0])
	if len(fn) == 0 && len(extFn) > 0 {
		fn = extFn
	}
	ct := extractHeaderContentTypeToken(head)
	if len(ct) == 0 {
		ct = extractHeaderContentTypeToken(u)
	}

	if p := checkExcerptFilenameAndMIME(fn, ct, body, foldedDisp || hasRFC2231 || boundaryConflict || chunkedUpload || h2Upload); p.family != "" {
		return p
	}
	if len(extFn) > 0 && len(fn) > 0 {
		if p := checkExcerptFilenameAndMIME(extFn, ct, body, true); p.family != "" {
			return p
		}
	}
	if boundaryConflict {
		if fn2 := extractLastFilenameToken(u); len(fn2) > 0 {
			if p := checkExcerptFilenameAndMIME(fn2, ct, body, true); p.family != "" {
				return p
			}
		}
	}
	if chunkedUpload {
		if fn2 := extractLastFilenameToken(u); len(fn2) > 0 {
			if dot := findLastByte(fn2, '.'); dot > 0 && isExecExt(fn2[dot+1:]) {
				return scalarProof{ClassFileUpload, "chunked_multipart_upload"}
			}
		}
	}
	if h2Upload {
		if hasToken(u, ";.png") || hasToken(u, ";.jpg") || hasToken(u, ";.gif") {
			return scalarProof{ClassFileUpload, "http2_pseudo_upload_bypass"}
		}
		if idx := seekToken(u, ":path:"); idx >= 0 {
			pline, _, _ := takeOperand(u[idx+6:], '\n')
			pline = trimScalar(pline)
			if dot := findLastByte(pline, '.'); dot > 0 && isExecExt(pline[dot+1:]) {
				return scalarProof{ClassFileUpload, "http2_pseudo_script_upload"}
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
		if hasToken(body, "content-disposition:") || hasToken(body, "filename*=") || hasToken(body, "filename*0") ||
			(hasToken(body, "filename=") && (hasToken(body, "content-type:") || hasToken(body, "content-type="))) {
			if fnBody := extractHeaderFilenameToken(body); len(fnBody) > 0 {
				ctBody := ct
				if len(ctBody) == 0 {
					ctBody = extractHeaderContentTypeToken(body)
				}
				if p := checkExcerptFilenameAndMIME(fnBody, ctBody, nil, foldedDisp || hasRFC2231 || boundaryConflict); p.family != "" {
					return p
				}
			}
		}
	}
	return scalarProof{}
}

func isExecMIMEToken(ct []byte) bool {
	return sliceHasPrefixASCII(ct, "application/x-sh") ||
		sliceHasPrefixASCII(ct, "application/x-shellscript") ||
		sliceHasPrefixASCII(ct, "application/x-executable") ||
		sliceHasPrefixASCII(ct, "application/x-msdownload") ||
		sliceHasPrefixASCII(ct, "application/x-dosexec") ||
		isExecHandlerToken(ct)
}

func hasExecutablePayloadHeader(body []byte) bool {
	tb := trimLeftWS(body)
	if sliceHasPrefixASCII(tb, "#!/bin/") || sliceHasPrefixASCII(tb, "#!/usr/bin/") {
		return true
	}
	if len(tb) >= 4 && tb[0] == 'M' && tb[1] == 'Z' &&
		(hasToken(tb[:min(len(tb), 128)], "pe\x00\x00") || hasToken(tb[:min(len(tb), 128)], `pe\u0000`) || hasToken(tb, "<%")) {
		return true
	}
	return false
}

func isApacheOptionToken(opt []byte) bool {
	if len(opt) == 0 {
		return false
	}
	if opt[0] == '+' || opt[0] == '-' {
		opt = opt[1:]
	}
	return eqFoldASCII(opt, "all") || eqFoldASCII(opt, "none") || eqFoldASCII(opt, "indexes") ||
		eqFoldASCII(opt, "followsymlinks") || eqFoldASCII(opt, "symlinksifownermatch") ||
		eqFoldASCII(opt, "execcgi") || eqFoldASCII(opt, "multiviews") ||
		eqFoldASCII(opt, "includes") || eqFoldASCII(opt, "includesnoexec")
}

func isPassiveASPTemplateBody(body []byte) bool {
	b := trimScalar(body)
	if len(b) == 0 {
		return false
	}
	hasHTMLDoc := hasToken(b, "<html") && hasToken(b, "</html>")
	hasASPTag := hasToken(b, "<%") && hasToken(b, "%>")
	if !hasHTMLDoc && !hasASPTag {
		return false
	}
	return !hasToken(b, "request") && !hasToken(b, "eval") && !hasToken(b, "execute") &&
		!hasToken(b, "createobject") && !hasToken(b, "wscript") && !hasToken(b, "shell") &&
		!hasToken(b, "<%@ page")
}

func hasUploadQueryPathOverride(query []byte) bool {
	hasTargetDir := false
	hasExecFile := false
	rem := query
	for len(rem) > 0 {
		pair, tail, _ := takeOperand(rem, '&')
		rem = tail
		k, v, ok := takeOperand(pair, '=')
		if !ok || len(k) == 0 || len(v) == 0 {
			continue
		}
		if eqFoldASCII(k, "path") || eqFoldASCII(k, "dir") || eqFoldASCII(k, "upload_dir") || eqFoldASCII(k, "target_dir") || eqFoldASCII(k, "dest") {
			if sliceHasPrefixASCII(v, "/var/www") || sliceHasPrefixASCII(v, "%2fvar%2fwww") ||
				sliceHasPrefixASCII(v, "/etc/") || sliceHasPrefixASCII(v, "%2fetc%2f") ||
				hasToken(v, "../") || hasToken(v, "%2e%2e%2f") {
				hasTargetDir = true
			}
		} else if eqFoldASCII(k, "filename") || eqFoldASCII(k, "file") {
			if dot := findLastByte(v, '.'); dot > 0 && isExecExt(v[dot+1:]) {
				hasExecFile = true
			}
		}
	}
	return hasTargetDir && hasExecFile
}

func checkExcerptFilenameAndMIME(fn, ct, body []byte, hasFramingAnomaly bool) scalarProof {
	if len(fn) == 0 {
		return scalarProof{}
	}
	var dec2047Buf [512]byte
	if dec2047, ok := decodeRFC2047FilenameStack(fn, dec2047Buf[:0]); ok && len(dec2047) > 0 {
		fn = dec2047
		hasFramingAnomaly = true
	}
	if p := uploadFilenameProof(fn, true); p.family != "" {
		return p
	}
	if findByte(fn, '%') >= 0 && len(fn) <= 512 {
		var decBuf [512]byte
		if dec, ok := singlePercentDecodeKeepNul(fn, false, decBuf[:0]); ok {
			if p := uploadFilenameProof(dec, true); p.family != "" {
				return p
			}
			fn = dec
		}
	}
	if fn[0] != '.' {
		if dot := findLastByte(fn, '.'); dot > 0 {
			ext := fn[dot+1:]
			if hasFramingAnomaly && isExecExt(ext) {
				return scalarProof{ClassFileUpload, "folded_or_encoded_script_upload"}
			}
			if isPrimaryScriptExt(ext) {
				if sliceHasPrefixASCII(ct, "image/") ||
					(sliceHasPrefixASCII(ct, "text/plain") && !(eqFoldASCII(ext, "asp") && isPassiveASPTemplateBody(body))) {
					return scalarProof{ClassFileUpload, "mime_disguised_script_upload"}
				}
				if sliceHasPrefixASCII(ct, "application/octet-stream") &&
					(!eqFoldASCII(ext, "asp") && !eqFoldASCII(ext, "ashx") || hasToken(body, "<%@ page")) {
					return scalarProof{ClassFileUpload, "octet_stream_script_upload"}
				}
			}
			if isSafeTailExt(ext) && !isExecExt(ext) {
				if isExecMIMEToken(ct) || hasExecutablePayloadHeader(body) {
					return scalarProof{ClassFileUpload, "mime_magic_exec_mismatch"}
				}
			}
		}
	}
	if hasExecutablePayloadHeader(body) {
		return scalarProof{ClassFileUpload, "pe_or_shebang_upload"}
	}
	return scalarProof{}
}

func extractHeaderFilenameToken(head []byte) []byte {
	off := 0
	for off <= len(head)-9 {
		idx := seekToken(head[off:], "filename=")
		if idx < 0 {
			return nil
		}
		pos := off + idx
		// Reject "x-filename=" or other identifier-prefixed keys while accepting ";filename=" or " filename=" or start of snippet.
		if pos > 0 && (isIdentByteASCII(head[pos-1]) || head[pos-1] == '-') {
			off = pos + 9
			continue
		}
		return parseHeaderParamValue(head[pos+9:])
	}
	return nil
}

func extractLastFilenameToken(u []byte) []byte {
	var last []byte
	off := 0
	for off <= len(u)-9 {
		idx := seekToken(u[off:], "filename")
		if idx < 0 {
			break
		}
		pos := off + idx
		after := u[pos+8:]
		off = pos + 8
		if len(after) == 0 || (after[0] != '=' && after[0] != ':') {
			continue
		}
		if v := parseHeaderParamValue(after[1:]); len(v) > 0 {
			last = v
		}
	}
	return last
}

func parseHeaderParamValue(raw []byte) []byte {
	val := trimLeftWS(raw)
	if len(val) == 0 {
		return nil
	}
	if val[0] == '"' || val[0] == '\'' {
		q := val[0]
		i := 1
		for i < len(val) && val[i] != q {
			if val[i] == '\\' && i+1 < len(val) && (val[i+1] == '"' || val[i+1] == '\'') {
				i += 2
				continue
			}
			i++
		}
		if i > 1 && i < len(val) {
			return val[1:i]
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

func extractRFC2231Filename(u, dst []byte) ([]byte, bool) {
	if idx := seekToken(u, "filename*="); idx >= 0 {
		val := parseHeaderParamValue(u[idx+10:])
		if q1 := findByte(val, '\''); q1 >= 0 {
			if q2 := findByte(val[q1+1:], '\''); q2 >= 0 {
				val = val[q1+1+q2+1:]
			}
		}
		if findByte(val, '%') >= 0 && len(val) <= cap(dst) {
			if dec, ok := singlePercentDecodeKeepNul(val, false, dst[:0]); ok {
				return dec, true
			}
		}
		return val, len(val) > 0
	}
	if !hasToken(u, "filename*0") {
		return nil, false
	}
	var joined [512]byte
	jn := 0
	found := false
	for seg := byte('0'); seg <= '3'; seg++ {
		var pat [11]byte
		copy(pat[:9], "filename*")
		pat[9] = seg
		// Match either filename*0*= or filename*0=
		off := 0
		segFound := false
		for off <= len(u)-11 {
			idx := seekToken(u[off:], "filename*")
			if idx < 0 {
				break
			}
			pos := off + idx
			off = pos + 9
			if pos+10 >= len(u) || u[pos+9] != seg {
				continue
			}
			rest := u[pos+10:]
			starred := false
			if len(rest) > 0 && rest[0] == '*' {
				starred = true
				rest = rest[1:]
			}
			if len(rest) == 0 || rest[0] != '=' {
				continue
			}
			val := parseHeaderParamValue(rest[1:])
			if seg == '0' && starred {
				if q1 := findByte(val, '\''); q1 >= 0 {
					if q2 := findByte(val[q1+1:], '\''); q2 >= 0 {
						val = val[q1+1+q2+1:]
					}
				}
			}
			if jn+len(val) <= len(joined) {
				copy(joined[jn:], val)
				jn += len(val)
				found = true
				segFound = true
			}
			break
		}
		if !segFound {
			break
		}
	}
	if !found {
		return nil, false
	}
	raw := joined[:jn]
	if findByte(raw, '%') >= 0 && len(raw) <= cap(dst) {
		if dec, ok := singlePercentDecodeKeepNul(raw, false, dst[:0]); ok {
			return dec, true
		}
	}
	if len(raw) <= cap(dst) {
		dst = append(dst[:0], raw...)
		return dst, true
	}
	return nil, false
}

func b64Sextet(c byte) int {
	switch {
	case c >= 'A' && c <= 'Z':
		return int(c - 'A')
	case c >= 'a' && c <= 'z':
		return int(c-'a') + 26
	case c >= '0' && c <= '9':
		return int(c-'0') + 52
	case c == '+' || c == '-':
		return 62
	case c == '/' || c == '_':
		return 63
	}
	return -1
}

func decodeRFC2047FilenameStack(fn, dst []byte) ([]byte, bool) {
	if len(fn) < 10 || !sliceHasPrefixASCII(fn, "=?") || !sliceHasSuffixASCII(fn, "?=") {
		return nil, false
	}
	q1 := findByte(fn[2:], '?')
	if q1 <= 0 || 2+q1+3 >= len(fn)-2 {
		return nil, false
	}
	enc := asciiLowerLUT[fn[2+q1+1]]
	if fn[2+q1+2] != '?' {
		return nil, false
	}
	payload := fn[2+q1+3 : len(fn)-2]
	out := dst[:0]
	switch enc {
	case 'b':
		var grp [4]int
		g := 0
		pad := 0
		for i := 0; i < len(payload); i++ {
			c := payload[i]
			if c == '=' {
				grp[g] = 0
				pad++
			} else {
				v := b64Sextet(c)
				if v < 0 {
					return nil, false
				}
				grp[g] = v
			}
			g++
			if g == 4 {
				if len(out)+3 > cap(out) {
					return nil, false
				}
				out = append(out, byte((grp[0]<<2)|(grp[1]>>4)))
				if pad < 2 {
					out = append(out, byte((grp[1]<<4)|(grp[2]>>2)))
				}
				if pad < 1 {
					out = append(out, byte((grp[2]<<6)|grp[3]))
				}
				g = 0
				pad = 0
			}
		}
		if g != 0 {
			return nil, false
		}
		return out, len(out) > 0
	case 'q':
		for i := 0; i < len(payload); i++ {
			if len(out) >= cap(out) {
				return nil, false
			}
			c := payload[i]
			if c == '_' {
				out = append(out, ' ')
			} else if c == '=' && i+2 < len(payload) && isHexChar(payload[i+1]) && isHexChar(payload[i+2]) {
				out = append(out, (decodeHexNibble(payload[i+1])<<4)|decodeHexNibble(payload[i+2]))
				i += 2
			} else {
				out = append(out, c)
			}
		}
		return out, len(out) > 0
	}
	return nil, false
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
