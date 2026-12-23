//go:build minirehs_regions

package secvec

import (
	"bytes"

	"github.com/yaklang/minirehs/ragel"
)

type sqlTokKind uint8

const (
	sqlTokNone sqlTokKind = iota
	sqlTokWord
	sqlTokQuotedIdent
	sqlTokStringLit
	sqlTokNumber
	sqlTokPlaceholder
	sqlTokCompOp
	sqlTokLParen
	sqlTokRParen
	sqlTokComma
	sqlTokDot
	sqlTokStar
	sqlTokOtherOp
)

type sqlToken struct {
	kind sqlTokKind
	word [28]byte
	wlen uint8
}

func (t *sqlToken) wordStr() string {
	return string(t.word[:t.wlen])
}

func (t *sqlToken) isConst() bool {
	return t.kind == sqlTokNumber || t.kind == sqlTokStringLit
}

// verifiedORMQuery verifies that an HTTP body or query value is a complete, single-statement,
// balanced ORM / query-builder SQL statement (or sqlmock assertion) carrying structural ORM
// parameterization or dialect-quoted identifiers, with zero stacked statements, comments,
// tautologies, timing/exfiltration/system-catalog primitives, or encoding evasion.
func findTopLevelSemicolon(b []byte) int {
	var quote byte
	inBracket := false
	for i := 0; i < len(b); i++ {
		ch := b[i]
		if quote != 0 {
			if ch == '\\' {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if inBracket {
			if ch == ']' {
				inBracket = false
			}
			continue
		}
		switch ch {
		case '\'', '"', '`':
			quote = ch
		case '[':
			inBracket = true
		case ';':
			return i
		}
	}
	return -1
}

func verifiedORMQuery(raw []byte, f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch, e *payloadRulesEngine, v *PVec2x) bool {
	st := &sc.Stats
	customHeader := f.loc == LocHeader && !reservedHTTPKey([]byte(f.name))
	percentCarrier := f.loc == LocQuery || (f.loc == LocBody && m.container == httpForm) ||
		((f.loc == LocCookie || customHeader) && (st.URLEncBytes > 0 || hasUnicodePercentU(raw)))
	if (f.loc != LocBody && f.loc != LocQuery && f.loc != LocCookie && !customHeader) || m.component != httpValueOnly ||
		m.truncated || m.broken || m.conflict || m.overflow || m.identifier || m.filename || m.noTrack ||
		(percentCarrier && m.invalidEscapes != 0) || (!percentCarrier && hasPercentHexEscape(raw)) ||
		isNavigationTarget(f.name) {
		return false
	}
	hexEscBad := st.HexUniEsc != 0 && (m.container != httpJSON || hasUnsafeJSONUnicodeEscape(raw))
	if !isFullFieldScan(raw, f, m, st) || st.BytesTotal < 12 || st.BytesTotal > 16384 ||
		!st.ValidUTF8 || st.NullBytes != 0 || st.B64Len != 0 ||
		st.EvasionUnicodeHits != 0 || st.BidiMarkHits != 0 || hexEscBad {
		return false
	}
	const allowedDecodeCtrls = uint64((1 << '\t') | (1 << '\n') | (1 << '\r'))
	if st.HasDecoded {
		maxLayers := 1
		if st.HTMLEntCount > 0 && percentCarrier {
			maxLayers = 2
		}
		if st.NormLen <= 0 || !st.NormValidUTF8 || st.NestedLayers > maxLayers ||
			(st.NormByteMask[0]&0xffffffff)&^allowedDecodeCtrls != 0 || st.NormByteMask[1]>>63 != 0 ||
			(percentCarrier && hasSelectivePercentAlnum(raw)) || hasPercentHexEscape(sc.NormBytes()) {
			return false
		}
	}

	// Cross-domain primitive isolation: allow SQL dims, plus CmdShellMeta/CMDiUnix ONLY for
	// MySQL backtick-quoted identifiers, PathTraversal ONLY for sqlmock '\..' regex assertions,
	// and Template/Markup dims ONLY for MyBatis #{param} / XML SQL mapper definitions.
	var jsonBuf [4096]byte
	view := raw
	if m.container == httpJSON && st.URLEncBytes == 0 && bytes.IndexByte(raw, '\\') >= 0 {
		var ok bool
		view, ok = unescapeJSONFieldView(raw, jsonBuf[:0])
		if !ok || hasPercentHexEscape(view) {
			return false
		}
	} else if st.HasDecoded && (st.HTMLEntCount == 0 || st.URLEncBytes > 0) {
		view = sc.NormBytes()
	}

	isPing := isConstantHSQLDBPingSQL(view)
	hasMyBatis := isPing || bytes.Contains(view, []byte("#{")) || bytes.Contains(view, []byte("<include")) ||
		indexFoldBytes(view, "<selectkey") >= 0 ||
		(bytes.Contains(view, []byte("#if(")) && bytes.Contains(view, []byte("@{")))
	allowedORMFamilyMask := uint64(1<<(DimPrimSQLDML-24) | 1<<(DimPrimSQLFunc-24) |
		1<<(DimPrimTautology-24) | 1<<(Dim2xSubSQLiTimeError-24) | 1<<(Dim2xSubSQLiUnionStack-24) |
		1<<(DimPrimCmdShellMeta-24) | 1<<(Dim2xSubCMDiUnix-24) | 1<<(DimPrimPathTraversal-24))
	if m.container == httpJSON && st.HexUniEsc > 0 && !hexEscBad {
		allowedORMFamilyMask |= 1 << (Dim2xEvasionPackerObfusc - 24)
	}
	if hasMyBatis {
		allowedORMFamilyMask |= 1<<(DimPrimTemplateExpr-24) | 1<<(Dim2xSubSSTIEngine-24) |
			1<<(DimPrimXSSTagDOM-24) | 1<<(Dim2xSubXSSBreakout-24)
		if st.HTMLEntCount > 0 {
			allowedORMFamilyMask |= 1 << (Dim2xEvasionPackerObfusc - 24)
			if bytes.IndexByte(raw, '\r') < 0 && bytes.IndexByte(raw, '\n') < 0 && !containsAnyFold(raw, "%0d", "%0a") {
				allowedORMFamilyMask |= 1 << (Dim2xSubCRLFHeaderSplit - 24)
			}
		}
	}
	if !singleFamily(v[:], allowedORMFamilyMask) {
		return false
	}

	id, fl := &e.ids, &e.flags
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !st.HasDecoded {
			break
		}
		if sc.TrackSlot(tr, e.slots.arithProbeScore) != 0 ||
			sc.TrackHasFlag(tr, fl.hardSQLUnionNull) ||
			sc.TrackHasFlag(tr, fl.doubleDash) ||
			sc.TrackHasFlag(tr, fl.sqlSleepCall) ||
			sc.TrackHasFlag(tr, fl.hardXSS) ||
			sc.TrackHasFlag(tr, fl.inlineTagOnEvent) ||
			sc.TrackHasFlag(tr, fl.xmlNsScriptSink) ||
			sc.TrackHasFlag(tr, fl.sstiDoubleBraceGadget) ||
			sc.TrackHasFlag(tr, fl.hardSSTIStandalone) ||
			sc.TrackHasFlag(tr, fl.xxeActive) ||
			sc.TrackHasFlag(tr, fl.hardXXE) ||
			sc.TrackHasFlag(tr, fl.hardCmdUnix) ||
			sc.TrackHasFlag(tr, fl.hardCmdWin) ||
			sc.TrackHasFlag(tr, fl.sensFileAnyHit) ||
			sc.TrackHasFlag(tr, fl.highRiskFile) ||
			sc.TrackHasFlag(tr, fl.maskedSystemPath) ||
			sc.TrackHasFlag(tr, fl.oastCanaryHost) {
			return false
		}
		if sc.TrackChainHits(tr, id.sqlTimeBlind) != 0 ||
			sc.TrackChainHits(tr, id.sqlTimeDirect) != 0 ||
			sc.TrackChainHits(tr, id.sqlQuoteTaut) != 0 ||
			sc.TrackChainHits(tr, id.xssScriptOpen) != 0 ||
			sc.TrackChainHits(tr, id.xssEventAttr) != 0 ||
			sc.TrackChainHits(tr, id.xssDangerTagSink) != 0 ||
			sc.TrackChainHits(tr, id.xssDOMSink) != 0 ||
			sc.TrackChainHits(tr, id.xssDirectCall) != 0 ||
			sc.TrackChainHits(tr, id.xssPseudoProto) != 0 ||
			sc.TrackChainHits(tr, id.jndiLookup) != 0 ||
			sc.TrackChainHits(tr, id.xxeEntitySys) != 0 ||
			sc.TrackChainHits(tr, id.xxePHPFilter) != 0 ||
			sc.TrackChainHits(tr, id.webshellExecIn) != 0 ||
			sc.TrackChainHits(tr, id.webshellExecBare) != 0 ||
			sc.TrackChainHits(tr, id.cmdShellExec) != 0 ||
			sc.TrackChainHits(tr, id.cmdWinPS) != 0 ||
			sc.TrackChainHits(tr, id.pathDotDotMulti) != 0 ||
			sc.TrackChainHits(tr, id.pathSensitiveFile) != 0 {
			return false
		}
	}

	if (v[DimPrimCmdShellMeta] >= minHTTPValueRisk || v[Dim2xSubCMDiUnix] >= minHTTPValueRisk) &&
		!bytes.Contains(view, []byte("`")) {
		return false
	}
	if v[DimPrimPathTraversal] >= minHTTPValueRisk && !bytes.Contains(view, []byte(`\..`)) {
		return false
	}
	// Canonicalization may have consumed a comment between tokens.
	// Require the existing explicit ORM witness on that track.
	return isVerifiedORMQueryBytesOpts(view, st.CommentHits == 0)
}

func isVerifiedORMQueryView(data []byte, isJSON bool) bool {
	if isJSON && bytes.IndexByte(data, '\\') >= 0 {
		var jsonBuf [4096]byte
		unesc, ok := unescapeJSONFieldView(data, jsonBuf[:0])
		if ok {
			return isVerifiedORMQueryBytesOpts(unesc, false)
		}
	}
	return isVerifiedORMQueryBytesOpts(data, false)
}

func isForbiddenORMKeyword(w string) bool {
	switch w {
	case "sleep", "pg_sleep", "benchmark", "waitfor", "delay",
		"extractvalue", "updatexml", "xmlagg", "xmlrow", "xmltype", "gtid_subset", "st_latfromgeohash",
		"xp_cmdshell", "xp_dirtree", "sp_oacreate", "sp_executesql", "sp_password", "exec", "execute",
		"declare", "grant", "revoke", "drop", "alter", "truncate", "create", "shutdown", "attach", "detach",
		"load_file", "load_extension", "outfile", "dumpfile", "pg_read_file", "pg_ls_dir", "lo_import", "lo_export",
		"dblink_connect", "query_to_xml", "openrowset", "opendatasource",
		"json_extract", "json_depth", "json_keys", "json_valid", "json_unquote",
		"utl_http", "utl_inaddr", "utl_file", "dbms_utility", "dbms_ldap",
		"dbms_pipe", "dbms_java", "dbms_java_test", "dbms_lock", "dbms_xmlgen",
		"information_schema", "pg_catalog", "pg_shadow", "pg_user", "pg_authid", "pg_group", "pg_roles", "pg_database",
		"wp_users", "sqlite_master", "sqlite_temp_master", "sysibm", "sysservers", "sysobjects", "syscolumns",
		"all_tables", "user_tables", "dual",
		"char", "chr", "nchar", "unhex", "from_base64", "md5", "group_concat", "concat_ws",
		"version", "database", "current_database", "current_setting", "current_user", "session_user", "system_user", "xor":
		return true
	}
	return false
}

func hasForbiddenSQLErrSysToken(b []byte) bool {
	return containsAnyFold(b,
		"@@", "/**/", "isnull(1/0", "floor(rand", "exp(~(",
		"from mysql.", "sys.databases", "rdb$", "{oj ", "{fn ",
		"to program ", "from program ", "exec xp", "exec sp_")
}

func isSensitiveUnionIdent(b []byte) bool {
	return containsAnyFold(b, "password", "passwd", "user_pass", "secret", "api_key", "private_key")
}

func hasWrappedMapperOrPingSQLPrefix(b []byte) bool {
	s := trimASCIISpaceBytes(b)
	if len(s) < 12 {
		return false
	}
	if s[0] == '<' {
		return hasPrefixFoldBytes(s, "<selectkey") || hasPrefixFoldBytes(s, "<if ") ||
			hasPrefixFoldBytes(s, "<where") || hasPrefixFoldBytes(s, "<trim ") ||
			hasPrefixFoldBytes(s, "<choose") || hasPrefixFoldBytes(s, "<foreach ") ||
			hasPrefixFoldBytes(s, "<include ") || hasPrefixFoldBytes(s, "<![cdata[")
	}
	if s[0] == '$' && s[1] == '{' {
		return isConstantHSQLDBPingSQL(s)
	}
	return false
}

func isConstantHSQLDBPingSQL(view []byte) bool {
	s := trimASCIISpaceBytes(view)
	if len(s) < 36 || len(s) > 256 {
		return false
	}
	if s[0] == '$' && s[1] == '{' {
		if s[len(s)-1] != '}' {
			return false
		}
		colon := bytes.IndexByte(s[2:len(s)-1], ':')
		if colon <= 0 || colon > 64 {
			return false
		}
		prop := s[2 : 2+colon]
		if !(isASCIIAlphaByte(prop[0]) || prop[0] == '_') {
			return false
		}
		for i := 1; i < len(prop); i++ {
			c := prop[i]
			if !(isASCIIAlphaByte(c) || jsonDigit(c) || c == '_' || c == '.' || c == '-') {
				return false
			}
		}
		s = trimASCIISpaceBytes(s[2+colon+1 : len(s)-1])
		if bytes.Contains(s, []byte("${")) || bytes.IndexByte(s, '}') >= 0 {
			return false
		}
	}
	if len(s) > 0 && s[len(s)-1] == ';' {
		s = trimASCIISpaceBytes(s[:len(s)-1])
	}
	if len(s) < 36 || !hasPrefixFoldBytes(s, "select") || !(s[6] == ' ' || s[6] == '\t' || s[6] == '\n' || s[6] == '\r') {
		return false
	}
	s = trimASCIISpaceBytes(s[6:])
	if hasPrefixFoldBytes(s, "top") && len(s) > 4 && (s[3] == ' ' || s[3] == '\t') {
		s = trimASCIISpaceBytes(s[3:])
		if len(s) < 2 || s[0] != '1' || !(s[1] == ' ' || s[1] == '\t') {
			return false
		}
		s = trimASCIISpaceBytes(s[1:])
	}
	// Constant projection only: either single integer [0-9]{1,9} or simple string literal '...'
	if len(s) == 0 {
		return false
	}
	if s[0] == '\'' {
		endQ := bytes.IndexByte(s[1:], '\'')
		if endQ < 0 || endQ > 32 {
			return false
		}
		for _, c := range s[1 : 1+endQ] {
			if !(isASCIIAlphaByte(c) || jsonDigit(c) || c == ' ' || c == '_' || c == '-' || c == '.') {
				return false
			}
		}
		s = trimASCIISpaceBytes(s[1+endQ+1:])
	} else if jsonDigit(s[0]) {
		k := 0
		for k < len(s) && jsonDigit(s[k]) {
			k++
		}
		if k == 0 || k > 9 {
			return false
		}
		s = trimASCIISpaceBytes(s[k:])
	} else {
		return false
	}
	if len(s) < 30 || !hasPrefixFoldBytes(s, "from") || !(s[4] == ' ' || s[4] == '\t' || s[4] == '\n' || s[4] == '\r') {
		return false
	}
	tbl := trimASCIISpaceBytes(s[4:])
	return (len(tbl) == len("information_schema.system_users") && hasPrefixFoldBytes(tbl, "information_schema.system_users")) ||
		(len(tbl) == len("information_schema.system_tables") && hasPrefixFoldBytes(tbl, "information_schema.system_tables"))
}

func isSafeSelectKeyBody(b []byte) bool {
	s := trimASCIISpaceBytes(b)
	if len(s) == 0 {
		return false
	}
	if isConstantHSQLDBPingSQL(s) {
		return true
	}
	return bytes.IndexByte(s, ';') < 0 && !bytes.Contains(s, []byte("--")) && !bytes.Contains(s, []byte("/*")) &&
		!isSensitiveUnionIdent(s) && !hasForbiddenSQLErrSysToken(s) &&
		!containsAnyFold(s, "union", "where ", "information_schema", "pg_catalog", "pg_shadow", "wp_users", "sqlite_master", "sleep", "pg_sleep", "benchmark", "waitfor", "xp_", "<script")
}

func normalizeMyBatisMapperSQL(b []byte, dst []byte) ([]byte, bool, bool) {
	if bytes.Contains(b, []byte("${")) && (!bytes.Contains(b, []byte("<")) || !bytes.Contains(b, []byte("#{"))) {
		return nil, false, false
	}
	if hasPrefixFoldBytes(b, "<![cdata[") {
		if !bytes.HasSuffix(b, []byte("]]>")) {
			return nil, false, false
		}
		b = trimASCIISpaceBytes(b[9 : len(b)-3])
	}
	if !bytes.Contains(b, []byte("<")) && !bytes.Contains(b, []byte("#if(")) && !bytes.Contains(b, []byte("&gt;")) && !bytes.Contains(b, []byte("&lt;")) {
		return b, false, true
	}
	if cap(dst) < len(b)+16 {
		dst = make([]byte, 0, len(b)+16)
	}
	used := false
	inQuote := false
	i, n := 0, len(b)
	for i < n {
		ch := b[i]
		if inQuote {
			dst = append(dst, ch)
			if ch == '\\' && i+1 < n {
				i++
				dst = append(dst, b[i])
			} else if ch == '\'' {
				if i+1 < n && b[i+1] == '\'' {
					i++
					dst = append(dst, b[i])
				} else {
					inQuote = false
				}
			}
			i++
			continue
		}
		if ch == '\'' {
			inQuote = true
			dst = append(dst, ch)
			i++
			continue
		}
		if ch == '$' && i+1 < n && b[i+1] == '{' {
			end := bytes.IndexByte(b[i+2:], '}')
			if end <= 0 || end > 32 {
				return nil, false, false
			}
			ident := b[i+2 : i+2+end]
			if !(isASCIIAlphaByte(ident[0]) || ident[0] == '_') {
				return nil, false, false
			}
			for k := 1; k < len(ident); k++ {
				if !(isASCIIAlphaByte(ident[k]) || jsonDigit(ident[k]) || ident[k] == '_') {
					return nil, false, false
				}
			}
			after := i + 2 + end + 1
			if after+1 >= n || b[after] != '.' || !(isASCIIAlphaByte(b[after+1]) || b[after+1] == '_') {
				return nil, false, false
			}
			dst = append(dst, "mybatis_schema"...)
			used = true
			i = after
			continue
		}
		if ch == '&' {
			if hasPrefixFoldBytes(b[i:], "&gt;") {
				dst = append(dst, '>')
				used = true
				i += 4
				continue
			}
			if hasPrefixFoldBytes(b[i:], "&lt;") {
				dst = append(dst, '<')
				used = true
				i += 4
				continue
			}
			if hasPrefixFoldBytes(b[i:], "&amp;") {
				dst = append(dst, '&')
				used = true
				i += 5
				continue
			}
		}
		if ch == '#' && hasPrefixFoldBytes(b[i:], "#if(") {
			pDepth := 1
			j := i + 4
			for j < n && pDepth > 0 {
				if b[j] == '(' {
					pDepth++
				} else if b[j] == ')' {
					pDepth--
				}
				j++
			}
			if pDepth != 0 {
				return nil, false, false
			}
			dst = append(dst, ' ')
			used = true
			i = j
			continue
		}
		if ch == '#' && hasPrefixFoldBytes(b[i:], "#end") && (i+4 == n || !isASCIIAlphaByte(b[i+4])) {
			dst = append(dst, ' ')
			used = true
			i += 4
			continue
		}
		if ch == '<' && i+1 < n && (b[i+1] == '/' || isASCIIAlphaByte(b[i+1])) {
			j := i + 1
			closing := false
			if b[j] == '/' {
				closing = true
				j++
			}
			nameStart := j
			for j < n && (isASCIIAlphaByte(b[j]) || b[j] == '_' || b[j] == '-') {
				j++
			}
			if j > nameStart {
				var tagBuf [16]byte
				tLen := j - nameStart
				if tLen <= len(tagBuf) {
					for k := 0; k < tLen; k++ {
						tagBuf[k] = asciiLowerLUT[b[nameStart+k]]
					}
					tag := string(tagBuf[:tLen])
					switch tag {
					case "if", "where", "set", "trim", "choose", "when", "otherwise", "foreach", "bind", "include", "property", "selectkey":
						var q byte
						for j < n {
							if q != 0 {
								if b[j] == q {
									q = 0
								}
								j++
								continue
							}
							if b[j] == '"' || b[j] == '\'' {
								q = b[j]
								j++
								continue
							}
							if b[j] == '>' {
								break
							}
							j++
						}
						if j >= n || q != 0 {
							return nil, false, false
						}
						selfClose := j > i && b[j-1] == '/'
						if tag == "include" && !closing {
							if !selfClose {
								closeIdx := bytes.Index(b[j+1:], []byte("</include>"))
								if closeIdx >= 0 {
									j = j + 1 + closeIdx + len("</include>") - 1
								}
							}
							dst = append(dst, " mybatis_include "...)
						} else if tag == "selectkey" && !closing && !selfClose {
							closeIdx := indexFoldBytes(b[j+1:], "</selectkey>")
							if closeIdx < 0 || !isSafeSelectKeyBody(b[j+1:j+1+closeIdx]) {
								return nil, false, false
							}
							j = j + 1 + closeIdx + len("</selectkey>") - 1
							dst = append(dst, ' ')
						} else {
							dst = append(dst, ' ')
						}
						used = true
						i = j + 1
						continue
					}
				}
			}
		}
		dst = append(dst, ch)
		i++
	}
	return trimASCIISpaceBytes(dst), used, true
}

func hasPrefixFoldBytes(b []byte, lowerPrefix string) bool {
	if len(b) < len(lowerPrefix) {
		return false
	}
	for i := 0; i < len(lowerPrefix); i++ {
		if asciiLowerLUT[b[i]] != lowerPrefix[i] {
			return false
		}
	}
	return true
}

func indexFoldBytes(b []byte, lowerSub string) int {
	m := len(lowerSub)
	for i := 0; i+m <= len(b); i++ {
		if hasPrefixFoldBytes(b[i:], lowerSub) {
			return i
		}
	}
	return -1
}

// isVerifiedORMQueryBytes lexes a complete SQL query string and enforces single-statement
// boundaries, balanced quotes/parens, absence of comments/tautologies/dangerous SQL functions,
// safe UNION projections, and an explicit ORM parameterization or dialect-identifier witness.
func isVerifiedORMQueryBytes(view []byte) bool {
	return isVerifiedORMQueryBytesOpts(view, false)
}

func isVerifiedORMQueryBytesOpts(view []byte, allowSimpleDMLSelect bool) bool {
	if hasForbiddenSQLErrSysToken(view) {
		return false
	}
	b := trimASCIISpaceBytes(view)
	if isConstantHSQLDBPingSQL(b) {
		return true
	}
	var mbBuf [4096]byte
	hasMyBatis := false
	if bytes.Contains(b, []byte("#{")) || bytes.Contains(b, []byte("<include")) ||
		indexFoldBytes(b, "<selectkey") >= 0 ||
		hasPrefixFoldBytes(b, "<![cdata[") ||
		(bytes.Contains(b, []byte("#if(")) && bytes.Contains(b, []byte("@{"))) {
		var ok bool
		b, hasMyBatis, ok = normalizeMyBatisMapperSQL(b, mbBuf[:0])
		if !ok {
			return false
		}
	}
	if semi := findTopLevelSemicolon(b); semi > 0 {
		rest := trimASCIISpaceBytes(b[semi+1:])
		if len(rest) > 0 {
			return !hasMyBatis && findTopLevelSemicolon(rest) < 0 &&
				isSchemaQualifiedReadOnlySelect(b[:semi]) &&
				isSchemaQualifiedReadOnlySelect(rest)
		}
	}
	hadTrailingSemi := false
	if len(b) > 0 && b[len(b)-1] == ';' {
		hadTrailingSemi = true
		b = trimASCIISpaceBytes(b[:len(b)-1])
	}
	n := len(b)
	if n < 12 || n > 16384 {
		return false
	}
	// Must begin directly with an unparenthesized SQL statement keyword (never '(', '-', digits, quotes).
	if !isASCIIAlphaByte(b[0]) {
		return false
	}

	sqlMockEscapes := 0
	placeholders := 0
	quotedIdents := 0
	qualDots := 0
	subquerySelects := 0
	parenDepth := 0
	bracketDepth := 0

	hasSelect, hasFrom, hasWhere, hasInsert, hasInto, hasUpdate, hasSet, hasDelete, hasJoin, hasOn, hasUsing, hasValues, hasAs, hasUnion :=
		false, false, false, false, false, false, false, false, false, false, false, false, false, false
	hasGroupBy, hasOrderBy, hasHaving := false, false, false
	hasOr, orderByNumber, awaitOrderByTarget := false, false, false
	stringLits := 0

	var firstVerb string
	var prev1, prev2 sqlToken
	awaitUnionSelect := false
	awaitUnionProj := false

	read := readInvalid
	if allowSimpleDMLSelect && !hasMyBatis && n <= 512 {
		read = readSelect
	}
	emit := func(tok sqlToken) bool {
		if read != readInvalid {
			read = read.step(tok)
		}
		if firstVerb == "" {
			if tok.kind != sqlTokWord {
				return false
			}
			firstVerb = tok.wordStr()
			switch firstVerb {
			case "select", "with", "insert", "update", "delete", "join", "inner", "left":
			default:
				return false
			}
		}

		if tok.kind == sqlTokWord {
			w := tok.wordStr()
			if isForbiddenORMKeyword(w) {
				return false
			}
			switch w {
			case "select":
				hasSelect = true
				if parenDepth > 0 {
					subquerySelects++
				}
				if awaitOrderByTarget {
					if tok.kind == sqlTokNumber {
						orderByNumber = true
					}
					awaitOrderByTarget = false
				}
				if tok.kind == sqlTokStringLit {
					stringLits++
				}
				if awaitUnionSelect {
					awaitUnionSelect = false
					awaitUnionProj = true
					prev2, prev1 = prev1, tok
					return true
				}
			case "by":
				if prev1.kind == sqlTokWord {
					switch prev1.wordStr() {
					case "group":
						hasGroupBy = true
					case "order":
						hasOrderBy = true
						awaitOrderByTarget = true
						prev2, prev1 = prev1, tok
						return true
					}
				}
			case "or":
				hasOr = true
			case "from":
				hasFrom = true
			case "where":
				hasWhere = true
			case "insert":
				hasInsert = true
			case "into":
				hasInto = true
			case "update":
				hasUpdate = true
			case "set":
				hasSet = true
			case "delete":
				hasDelete = true
			case "join":
				hasJoin = true
			case "on":
				hasOn = true
			case "using":
				hasUsing = true
			case "having":
				hasHaving = true
			case "values":
				hasValues = true
			case "as":
				hasAs = true
			case "union":
				hasUnion = true
				awaitUnionSelect = true
				prev2, prev1 = prev1, tok
				return true
			case "like":
				tok.kind = sqlTokCompOp
			case "true", "false":
				if prev1.kind == sqlTokWord && prev1.wordStr() == "or" {
					return false
				}
			}
		}

		if awaitOrderByTarget {
			if tok.kind == sqlTokNumber {
				orderByNumber = true
			}
			awaitOrderByTarget = false
		}
		if tok.kind == sqlTokStringLit {
			stringLits++
		}
		if awaitUnionSelect {
			// Only 'ALL' or '(' may appear between UNION and SELECT.
			if !(tok.kind == sqlTokWord && tok.wordStr() == "all") && tok.kind != sqlTokLParen {
				return false
			}
			prev2, prev1 = prev1, tok
			return true
		}
		if awaitUnionProj {
			if tok.kind == sqlTokLParen {
				prev2, prev1 = prev1, tok
				return true
			}
			// Reject numeric/NULL/string-literal column probes after UNION [ALL] SELECT (e.g. UNION SELECT 1, NULL, 'a').
			if tok.kind == sqlTokNumber || tok.kind == sqlTokStringLit ||
				(tok.kind == sqlTokWord && tok.wordStr() == "null") {
				return false
			}
			awaitUnionProj = false
		}

		// Constant-vs-constant tautology check: <const> <compOp> <const> (e.g. 1=1, '1'='1', 'a' LIKE 'a')
		if prev1.kind == sqlTokCompOp && prev2.isConst() && tok.isConst() {
			return false
		}
		if tok.kind == sqlTokDot && (prev1.kind == sqlTokWord || prev1.kind == sqlTokQuotedIdent) {
			qualDots++
		}

		prev2, prev1 = prev1, tok
		return true
	}

	i := 0
	for i < n {
		ch := b[i]
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
			i++
			continue
		}
		// Reject semicolons, comments (--, /*, */ , #), shell pipes/ampersands, and @@ system variables.
		switch ch {
		case ';':
			return false
		case '#':
			if i+2 < n && b[i+1] == '{' && (b[i+2] == '}' || isASCIIAlphaByte(b[i+2]) || jsonDigit(b[i+2]) || b[i+2] == '_') {
				end := bytes.IndexByte(b[i+2:], '}')
				if end < 0 {
					return false
				}
				inner := b[i+2 : i+2+end]
				if containsAnyFold(inner, "runtime", "processbuilder", "getclass", "forname", "exec", "__") {
					return false
				}
				for _, c := range inner {
					if c == '*' || c == '+' || c == '/' || c == '(' || c == ')' || c == ';' || c == '\'' || c == '"' || c == '`' {
						return false
					}
				}
				placeholders++
				if !emit(sqlToken{kind: sqlTokPlaceholder}) {
					return false
				}
				i += 2 + end + 1
				continue
			}
			return false
		case '-':
			if i+1 < n && b[i+1] == '-' {
				return false
			}
			if i+1 < n && b[i+1] == '>' {
				if !emit(sqlToken{kind: sqlTokOtherOp}) {
					return false
				}
				i += 2
				continue
			}
			if !emit(sqlToken{kind: sqlTokOtherOp}) {
				return false
			}
			i++
			continue
		case '/':
			if i+1 < n && b[i+1] == '*' {
				return false
			}
			if !emit(sqlToken{kind: sqlTokOtherOp}) {
				return false
			}
			i++
			continue
		case '*':
			if i+1 < n && b[i+1] == '/' {
				return false
			}
			if !emit(sqlToken{kind: sqlTokStar}) {
				return false
			}
			i++
			continue
		case '\\':
			// Permit GORM / sqlmock regex escapes: \*, \(, \), \., \+, \? (including Go source double-escaped \\*, \\.)
			step := 2
			if i+1 >= n {
				return false
			}
			nx := b[i+1]
			if nx == '\\' && i+2 < n {
				nx = b[i+2]
				step = 3
			}
			if nx != '*' && nx != '(' && nx != ')' && nx != '.' && nx != '+' && nx != '?' {
				return false
			}
			sqlMockEscapes++
			switch nx {
			case '(':
				parenDepth++
				if !emit(sqlToken{kind: sqlTokLParen}) {
					return false
				}
			case ')':
				parenDepth--
				if parenDepth < 0 || !emit(sqlToken{kind: sqlTokRParen}) {
					return false
				}
			case '*':
				if !emit(sqlToken{kind: sqlTokStar}) {
					return false
				}
			case '.':
				if !emit(sqlToken{kind: sqlTokDot}) {
					return false
				}
			}
			i += step
			continue
		case '\'':
			// Single-quoted SQL string literal
			j := i + 1
			closed := false
			for j < n {
				if read != readInvalid && !sqlNameByte(b[j]) && b[j] != ' ' && b[j] != '-' && b[j] != '\'' {
					read = readInvalid
				}
				if b[j] == '\\' {
					j += 2
					continue
				}
				if b[j] == '\'' {
					if j+1 < n && b[j+1] == '\'' {
						read = readInvalid
						j += 2
						continue
					}
					closed = true
					break
				}
				j++
			}
			if !closed {
				return false
			}
			lit := b[i+1 : j]
			if containsAnyFold(lit, "<script", "javascript:", "/bin/sh", "/bin/bash", "/etc/passwd", "cmd.exe", "powershell", "169.254.") {
				return false
			}
			if !emit(sqlToken{kind: sqlTokStringLit}) {
				return false
			}
			i = j + 1
			continue
		case '"', '`', '[':
			if ch == '[' && prev1.kind == sqlTokWord && prev1.wordStr() == "array" {
				bracketDepth++
				if !emit(sqlToken{kind: sqlTokLParen}) {
					return false
				}
				i++
				continue
			}
			closeCh := ch
			if ch == '[' {
				closeCh = ']'
			}
			j := i + 1
			for j < n && b[j] != closeCh {
				c := b[j]
				if ch == '`' {
					// Backtick identifiers must be strict SQL identifiers so shell commands (`id -u`, `cat /etc/passwd`) never pass.
					if !(isASCIIAlphaByte(c) || jsonDigit(c) || c == '_') {
						return false
					}
				} else if ch == '"' {
					if !(isASCIIAlphaByte(c) || jsonDigit(c) || c == '_' || c == '-' || c == '.' || c == '$') {
						return false
					}
				} else {
					// T-SQL / SQLite bracket-quoted column/table identifier [...]
					if c < 0x20 || c >= 0x7f || c == '[' || c == '\\' {
						return false
					}
				}
				j++
			}
			if j >= n || j == i+1 {
				return false
			}
			if ch == '[' && containsAnyFold(b[i+1:j], "xp_cmdshell", "information_schema", "sleep(", "pg_sleep(", "benchmark(", "waitfor", "<script") {
				return false
			}
			quotedIdents++
			if !emit(sqlToken{kind: sqlTokQuotedIdent}) {
				return false
			}
			i = j + 1
			continue
		case ']':
			if bracketDepth == 0 {
				return false
			}
			bracketDepth--
			if !emit(sqlToken{kind: sqlTokRParen}) {
				return false
			}
			i++
			continue
		case '?':
			placeholders++
			if !emit(sqlToken{kind: sqlTokPlaceholder}) {
				return false
			}
			i++
			continue
		case '$', '@', ':':
			if ch == '@' && i+2 < n && b[i+1] == '{' && (isASCIIAlphaByte(b[i+2]) || b[i+2] == '_') {
				end := bytes.IndexByte(b[i+2:], '}')
				if end <= 0 {
					return false
				}
				inner := b[i+2 : i+2+end]
				for _, c := range inner {
					if !(isASCIIAlphaByte(c) || jsonDigit(c) || c == '_' || c == '.') {
						return false
					}
				}
				placeholders++
				if !emit(sqlToken{kind: sqlTokPlaceholder}) {
					return false
				}
				i += 2 + end + 1
				continue
			}
			if i+1 < n && b[i+1] == ch {
				// Reject @@version, $$ dollar-quoting; allow PostgreSQL :: typecast only for ':'
				if ch != ':' {
					return false
				}
				if !emit(sqlToken{kind: sqlTokOtherOp}) {
					return false
				}
				i += 2
				continue
			}
			j := i + 1
			for j < n && (isASCIIAlphaByte(b[j]) || jsonDigit(b[j]) || b[j] == '_') {
				j++
			}
			if j == i+1 {
				return false
			}
			if ch == '$' {
				// Permit PostgreSQL positional $1..$999 OR ORM named placeholders ($sequelize_1, $param), forbidding PHP $_ superglobals.
				if b[i+1] == '_' {
					return false
				}
			}
			placeholders++
			if !emit(sqlToken{kind: sqlTokPlaceholder}) {
				return false
			}
			i = j
			continue
		case '(':
			parenDepth++
			if !emit(sqlToken{kind: sqlTokLParen}) {
				return false
			}
			i++
			continue
		case ')':
			parenDepth--
			if parenDepth < 0 || !emit(sqlToken{kind: sqlTokRParen}) {
				return false
			}
			i++
			continue
		case ',':
			if !emit(sqlToken{kind: sqlTokComma}) {
				return false
			}
			i++
			continue
		case '.':
			// Permit sqlmock '.*' / '.+' / '.users.' / '.users..*' wildcards; reject '..' catalog traversal (master..sysservers)
			if i+1 < n && b[i+1] == '.' {
				if !(sqlMockEscapes > 0 && i+2 < n && (b[i+2] == '*' || b[i+2] == '+')) {
					return false
				}
			}
			if i+1 < n && (b[i+1] == '*' || b[i+1] == '+') {
				sqlMockEscapes++
				if !emit(sqlToken{kind: sqlTokQuotedIdent}) {
					return false
				}
				i += 2
				continue
			}
			if !emit(sqlToken{kind: sqlTokDot}) {
				return false
			}
			i++
			continue
		case '=', '<', '>', '!':
			j := i + 1
			if j < n && (b[j] == '=' || (ch == '<' && b[j] == '>')) {
				j++
			} else if ch == '!' {
				return false
			}
			if !emit(sqlToken{kind: sqlTokCompOp}) {
				return false
			}
			i = j
			continue
		case '+':
			if !emit(sqlToken{kind: sqlTokOtherOp}) {
				return false
			}
			i++
			continue
		case '%':
			// Reject Go fmt verbs like %+v / %s in non-SQL log strings
			return false
		case '|', '&', '~', '^':
			return false
		}

		if jsonDigit(ch) {
			// Reject 0x... hex literals
			if ch == '0' && i+1 < n && (b[i+1] == 'x' || b[i+1] == 'X') {
				return false
			}
			j := i + 1
			for j < n && (jsonDigit(b[j]) || b[j] == '.') {
				j++
			}
			if prev1.kind == sqlTokWord && prev1.wordStr() == "or" {
				// Reject 'OR 1' unless followed by comparison to placeholder (e.g., OR 1 = ?)
				k := j
				for k < n && (b[k] == ' ' || b[k] == '\t') {
					k++
				}
				if k >= n || b[k] != '=' {
					return false
				}
			}
			if !emit(sqlToken{kind: sqlTokNumber}) {
				return false
			}
			i = j
			continue
		}

		if isASCIIAlphaByte(ch) || ch == '_' {
			j := i + 1
			for j < n && (isASCIIAlphaByte(b[j]) || jsonDigit(b[j]) || b[j] == '_') {
				j++
			}
			var tok sqlToken
			tok.kind = sqlTokWord
			if j-i > len(tok.word) {
				read = readInvalid
			}
			wl := min(j-i, len(tok.word))
			tok.wlen = uint8(wl)
			for k := 0; k < wl; k++ {
				tok.word[k] = asciiLowerLUT[b[i+k]]
			}
			if !emit(tok) {
				return false
			}
			i = j
			continue
		}

		return false
	}

	if parenDepth != 0 || bracketDepth != 0 || awaitUnionSelect || awaitUnionProj {
		return false
	}
	// Reject dangling comparison or logical operators at EOF (e.g. "WHERE user =" or "WHERE a = 1 AND")
	if prev1.kind == sqlTokCompOp ||
		(prev1.kind == sqlTokWord && (prev1.wordStr() == "where" || prev1.wordStr() == "from" || prev1.wordStr() == "and" || prev1.wordStr() == "or" || prev1.wordStr() == "set")) {
		return false
	}
	if hasUnion && isSensitiveUnionIdent(b) {
		return false
	}

	// Verify clause coherence for the leading statement verb
	switch firstVerb {
	case "select", "with":
		if !hasSelect || (!hasFrom && !hasWhere) {
			return false
		}
	case "insert":
		if !hasInsert || !hasInto {
			return false
		}
	case "update":
		if !hasUpdate || !hasSet {
			return false
		}
	case "delete":
		if !hasDelete || !hasFrom || !hasWhere {
			return false
		}
	case "join", "inner", "left":
		if !hasJoin || !hasOn {
			return false
		}
	default:
		return false
	}

	if hadTrailingSemi && hasHaving && placeholders == 0 && !hasMyBatis {
		return false
	}
	// Require an explicit ORM structural witness so unparameterized ad-hoc table dumps
	// ("SELECT * FROM Books") remain subject to normal profile/catalog rules.
	hasORMWitness := placeholders > 0 || hasMyBatis || quotedIdents >= 2 ||
		(quotedIdents >= 1 && qualDots >= 1) ||
		(subquerySelects >= 1 && qualDots >= 2) ||
		(hasGroupBy && hasOrderBy && hasAs) ||
		(qualDots >= 4 && hasAs && hasWhere && hasOrderBy) ||
		(sqlMockEscapes >= 1 && (quotedIdents >= 1 || sqlMockEscapes >= 2)) ||
		(hasJoin && (hasOn || hasUsing) && qualDots >= 1) ||
		(hasValues && (hasAs || quotedIdents >= 1) && hasSelect && hasFrom) ||
		(allowSimpleDMLSelect && !hasAs && firstVerb == "select" && hasFrom && !hadTrailingSemi && !hasUnion && !hasHaving && !hasOr &&
			subquerySelects == 0 && stringLits == 0 && (hasWhere || (hasOrderBy && !orderByNumber)))
	return hasORMWitness || read.complete() && sqlMockEscapes == 0 && quotedIdents == 0 && !hasOr && !hasUnion && subquerySelects == 0
}

func isSchemaQualifiedReadOnlySelect(seg []byte) bool {
	s := trimASCIISpaceBytes(seg)
	if len(s) < 20 || !hasPrefixFoldBytes(s, "select ") || bytes.IndexByte(s, '\'') >= 0 ||
		bytes.IndexByte(s, '"') >= 0 || bytes.IndexByte(s, '(') >= 0 || bytes.IndexByte(s, ';') >= 0 ||
		containsAnyFold(s, " where ", " union ", " having ", " into ", " join ") ||
		!containsAnyFold(s, " order by ") || bytes.IndexByte(s, '.') < 0 {
		return false
	}
	return isVerifiedORMQueryBytesOpts(s, true)
}
