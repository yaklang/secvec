package secvec

// Pure byte-slice helpers for single-pass TrackState verifiers (zero stdlib bytes/strings imports).

func streamIndexByte(b []byte, c byte) int {
	for i := 0; i < len(b); i++ {
		if b[i] == c {
			return i
		}
	}
	return -1
}

func streamIndexAny(b []byte, chars string) int {
	for i := 0; i < len(b); i++ {
		c := b[i]
		for j := 0; j < len(chars); j++ {
			if c == chars[j] {
				return i
			}
		}
	}
	return -1
}

func streamIndexBytes(b, sep []byte) int {
	n := len(sep)
	if n == 0 {
		return 0
	}
	if n > len(b) {
		return -1
	}
	c0 := sep[0]
	limit := len(b) - n
	for i := 0; i <= limit; i++ {
		if b[i] != c0 {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			if b[i+j] != sep[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func streamContainsBytes(b, sep []byte) bool {
	return streamIndexBytes(b, sep) >= 0
}

func streamCountBytes(b, sep []byte) int {
	n := len(sep)
	if n == 0 {
		return len(b) + 1
	}
	count := 0
	for len(b) >= n {
		idx := streamIndexBytes(b, sep)
		if idx < 0 {
			break
		}
		count++
		b = b[idx+n:]
	}
	return count
}

func streamHasPrefixBytes(b, pfx []byte) bool {
	if len(b) < len(pfx) {
		return false
	}
	for i := 0; i < len(pfx); i++ {
		if b[i] != pfx[i] {
			return false
		}
	}
	return true
}

func streamHasSuffixBytes(b, sfx []byte) bool {
	if len(b) < len(sfx) {
		return false
	}
	off := len(b) - len(sfx)
	for i := 0; i < len(sfx); i++ {
		if b[off+i] != sfx[i] {
			return false
		}
	}
	return true
}

func streamHasPrefixFold(b []byte, lowerPrefix string) bool {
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

func streamHasSuffixFold(b []byte, lowerSuffix string) bool {
	if len(b) < len(lowerSuffix) {
		return false
	}
	off := len(b) - len(lowerSuffix)
	for i := 0; i < len(lowerSuffix); i++ {
		if asciiLowerLUT[b[off+i]] != lowerSuffix[i] {
			return false
		}
	}
	return true
}

func streamIndexFold(b []byte, lowerNeedle string) int {
	n := len(lowerNeedle)
	if n == 0 {
		return 0
	}
	if n > len(b) {
		return -1
	}
	c0 := lowerNeedle[0]
	limit := len(b) - n
	for i := 0; i <= limit; i++ {
		if asciiLowerLUT[b[i]] != c0 {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			if asciiLowerLUT[b[i+j]] != lowerNeedle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func streamContainsAnyFold(b []byte, lowerNeedles ...string) bool {
	for _, s := range lowerNeedles {
		if streamIndexFold(b, s) >= 0 {
			return true
		}
	}
	return false
}

func decodeJSONFieldStream(raw, dst []byte, benign bool) ([]byte, bool) {
	b, tags, ok := decodeJSONSpelling(raw, dst)
	return jsonFieldResult(b, tags, ok, benign)
}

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
	kind           sqlTokKind
	plain, integer bool
	word           [28]byte
	wlen           uint8
}

type sqlFirstVerb uint8

const (
	sqlVerbNone sqlFirstVerb = iota
	sqlVerbSelect
	sqlVerbWith
	sqlVerbInsert
	sqlVerbUpdate
	sqlVerbDelete
	sqlVerbJoin
)

func (t *sqlToken) wordBytes() []byte {
	return t.word[:t.wlen]
}

func (t *sqlToken) eq(s string) bool {
	return string(t.word[:t.wlen]) == s
}

func (t *sqlToken) isConst() bool {
	return t.kind == sqlTokNumber || t.kind == sqlTokStringLit
}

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

func isForbiddenORMKeyword(w []byte) bool {
	switch string(w) {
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
	return streamContainsAnyFold(b,
		"@@", "/**/", "isnull(1/0", "floor(rand", "exp(~(",
		"from mysql.", "sys.databases", "rdb$", "{oj ", "{fn ",
		"to program ", "from program ", "exec xp", "exec sp_")
}

func isSensitiveUnionIdent(b []byte) bool {
	return streamContainsAnyFold(b, "password", "passwd", "user_pass", "secret", "api_key", "private_key")
}

func hasWrappedMapperOrPingSQLPrefix(b []byte) bool {
	s := trimASCIISpaceBytes(b)
	if len(s) < 12 {
		return false
	}
	if s[0] == '<' {
		return streamHasPrefixFold(s, "<selectkey") || streamHasPrefixFold(s, "<if ") ||
			streamHasPrefixFold(s, "<where") || streamHasPrefixFold(s, "<trim ") ||
			streamHasPrefixFold(s, "<choose") || streamHasPrefixFold(s, "<foreach ") ||
			streamHasPrefixFold(s, "<include ") || streamHasPrefixFold(s, "<![cdata[")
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
		colon := streamIndexByte(s[2:len(s)-1], ':')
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
		if streamContainsBytes(s, []byte("${")) || streamIndexByte(s, '}') >= 0 {
			return false
		}
	}
	if len(s) > 0 && s[len(s)-1] == ';' {
		s = trimASCIISpaceBytes(s[:len(s)-1])
	}
	if len(s) < 36 || !streamHasPrefixFold(s, "select") || !(s[6] == ' ' || s[6] == '\t' || s[6] == '\n' || s[6] == '\r') {
		return false
	}
	s = trimASCIISpaceBytes(s[6:])
	if streamHasPrefixFold(s, "top") && len(s) > 4 && (s[3] == ' ' || s[3] == '\t') {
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
		endQ := streamIndexByte(s[1:], '\'')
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
	if len(s) < 30 || !streamHasPrefixFold(s, "from") || !(s[4] == ' ' || s[4] == '\t' || s[4] == '\n' || s[4] == '\r') {
		return false
	}
	tbl := trimASCIISpaceBytes(s[4:])
	return (len(tbl) == len("information_schema.system_users") && streamHasPrefixFold(tbl, "information_schema.system_users")) ||
		(len(tbl) == len("information_schema.system_tables") && streamHasPrefixFold(tbl, "information_schema.system_tables"))
}

func isSafeSelectKeyBody(b []byte) bool {
	s := trimASCIISpaceBytes(b)
	if len(s) == 0 {
		return false
	}
	if isConstantHSQLDBPingSQL(s) {
		return true
	}
	return streamIndexByte(s, ';') < 0 && !streamContainsBytes(s, []byte("--")) && !streamContainsBytes(s, []byte("/*")) &&
		!isSensitiveUnionIdent(s) && !hasForbiddenSQLErrSysToken(s) &&
		!streamContainsAnyFold(s, "union", "where ", "information_schema", "pg_catalog", "pg_shadow", "wp_users", "sqlite_master", "sleep", "pg_sleep", "benchmark", "waitfor", "xp_", "<script")
}

func normalizeMyBatisMapperSQL(b []byte, dst []byte) ([]byte, bool, bool) {
	if streamContainsBytes(b, []byte("${")) && (!streamContainsBytes(b, []byte("<")) || !streamContainsBytes(b, []byte("#{"))) {
		return nil, false, false
	}
	if streamHasPrefixFold(b, "<![cdata[") {
		if !streamHasSuffixBytes(b, []byte("]]>")) {
			return nil, false, false
		}
		b = trimASCIISpaceBytes(b[9 : len(b)-3])
	}
	if !streamContainsBytes(b, []byte("<")) && !streamContainsBytes(b, []byte("#if(")) && !streamContainsBytes(b, []byte("&gt;")) && !streamContainsBytes(b, []byte("&lt;")) {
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
			end := streamIndexByte(b[i+2:], '}')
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
			if streamHasPrefixFold(b[i:], "&gt;") {
				dst = append(dst, '>')
				used = true
				i += 4
				continue
			}
			if streamHasPrefixFold(b[i:], "&lt;") {
				dst = append(dst, '<')
				used = true
				i += 4
				continue
			}
			if streamHasPrefixFold(b[i:], "&amp;") {
				dst = append(dst, '&')
				used = true
				i += 5
				continue
			}
		}
		if ch == '#' && streamHasPrefixFold(b[i:], "#if(") {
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
		if ch == '#' && streamHasPrefixFold(b[i:], "#end") && (i+4 == n || !isASCIIAlphaByte(b[i+4])) {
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
								closeIdx := streamIndexBytes(b[j+1:], []byte("</include>"))
								if closeIdx >= 0 {
									j = j + 1 + closeIdx + len("</include>") - 1
								}
							}
							dst = append(dst, " mybatis_include "...)
						} else if tag == "selectkey" && !closing && !selfClose {
							closeIdx := streamIndexFold(b[j+1:], "</selectkey>")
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

// isVerifiedORMQueryBytes lexes a complete SQL query string and enforces single-statement
// boundaries, balanced quotes/parens, absence of comments/tautologies/dangerous SQL functions,
// safe UNION projections, and an explicit ORM parameterization or dialect-identifier witness.
func isVerifiedORMQueryBytes(view []byte) bool {
	var mb [4096]byte
	strict, _ := verifyORMQueryBytes(view, mb[:0])
	return strict
}

func verifyORMQueryBytes(view []byte, mbScratch []byte) (strictOK, recOK bool) {
	b := trimASCIISpaceBytes(view)
	if len(b) < 12 || len(b) > 16384 {
		return false, false
	}
	// Fast 1-byte SQL/envelope opener rejection before multi-pattern scans.
	switch b[0] {
	case 's', 'S', 'w', 'W', 'i', 'I', 'u', 'U', 'd', 'D', 'j', 'J', 'l', 'L',
		'<', '$', '#', '{', '[', 'h', 'H', 'e', 'E':
	default:
		return false, false
	}
	if hasForbiddenSQLErrSysToken(view) {
		return false, false
	}
	record := bareStatement
	switch b[0] {
	case '{', '[', 'h', 'H', 'e', 'E':
		b, record = unwrapQueryRecord(b)
		if record == bareStatement {
			return false, false
		}
	case 'j', 'J', 's', 'S':
		if streamHasPrefixFold(b, "jpql: ") || streamHasPrefixFold(b, "jpql query: ") || streamHasPrefixFold(b, "sql: ") {
			b, record = unwrapQueryRecord(b)
			if record == bareStatement {
				return false, false
			}
		}
	}
	if record == bareStatement && (isBenignSPARQLRead(b) || isBenignTTLDelete(b)) {
		return false, true
	}
	if isConstantHSQLDBPingSQL(b) {
		return record == bareStatement, true
	}
	hasMyBatis := false
	if streamContainsBytes(b, []byte("#{")) || streamContainsBytes(b, []byte("<include")) ||
		streamIndexFold(b, "<selectkey") >= 0 ||
		streamHasPrefixFold(b, "<![cdata[") ||
		(streamContainsBytes(b, []byte("#if(")) && streamContainsBytes(b, []byte("@{"))) {
		var ok bool
		b, hasMyBatis, ok = normalizeMyBatisMapperSQL(b, mbScratch[:0])
		if !ok {
			return false, false
		}
	}
	if semi := findTopLevelSemicolon(b); semi > 0 {
		rest := trimASCIISpaceBytes(b[semi+1:])
		if len(rest) > 0 {
			ok := record == bareStatement && !hasMyBatis && findTopLevelSemicolon(rest) < 0 &&
				isSchemaQualifiedReadOnlySelect(b[:semi], mbScratch) &&
				isSchemaQualifiedReadOnlySelect(rest, mbScratch)
			return ok, ok
		}
	}
	hadTrailingSemi := false
	if len(b) > 0 && b[len(b)-1] == ';' {
		hadTrailingSemi = true
		b = trimASCIISpaceBytes(b[:len(b)-1])
	}
	n := len(b)
	if n < 12 || n > 16384 {
		return false, false
	}
	// Must begin directly with an unparenthesized SQL statement keyword (never '(', '-', digits, quotes).
	if !isASCIIAlphaByte(b[0]) {
		return false, false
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

	var firstVerb sqlFirstVerb
	var prev1, prev2 sqlToken
	awaitUnionSelect := false
	awaitUnionProj := false

	read := readInvalid
	var appendLog logAppend
	wild, narrowed := false, false
	if !hasMyBatis && n <= 512 {
		read = readSelect
	}
	emit := func(tok sqlToken) bool {
		if read != readInvalid {
			if read == readSelect && tok.eq("insert") && record == bareStatement {
				appendLog.step = logInto
				read = readInvalid
			} else if read == readProjection && tok.kind == sqlTokStar && prev1.eq("select") {
				read, wild = readFrom, true
			} else {
				if read == readFiltered && (tok.eq("and") || tok.eq("limit")) {
					narrowed = true
				}
				read = read.step(tok, record == queryLog)
			}
		} else if appendLog.step != 0 {
			appendLog.consume(tok)
		}
		if firstVerb == sqlVerbNone {
			if tok.kind != sqlTokWord {
				return false
			}
			switch string(tok.wordBytes()) {
			case "select":
				firstVerb = sqlVerbSelect
			case "with":
				firstVerb = sqlVerbWith
			case "insert":
				firstVerb = sqlVerbInsert
			case "update":
				firstVerb = sqlVerbUpdate
			case "delete":
				firstVerb = sqlVerbDelete
			case "join", "inner", "left":
				firstVerb = sqlVerbJoin
			default:
				return false
			}
		}

		if tok.kind == sqlTokWord {
			w := tok.wordBytes()
			if isForbiddenORMKeyword(w) {
				return false
			}
			switch string(w) {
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
					switch string(prev1.wordBytes()) {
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
				if prev1.kind == sqlTokWord && prev1.eq("or") {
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
			if !(tok.kind == sqlTokWord && tok.eq("all")) && tok.kind != sqlTokLParen {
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
				(tok.kind == sqlTokWord && tok.eq("null")) {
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
			return false, false
		case '#':
			if i+2 < n && b[i+1] == '{' && (b[i+2] == '}' || isASCIIAlphaByte(b[i+2]) || jsonDigit(b[i+2]) || b[i+2] == '_') {
				end := streamIndexByte(b[i+2:], '}')
				if end < 0 {
					return false, false
				}
				inner := b[i+2 : i+2+end]
				if streamContainsAnyFold(inner, "runtime", "processbuilder", "getclass", "forname", "exec", "__") {
					return false, false
				}
				for _, c := range inner {
					if c == '*' || c == '+' || c == '/' || c == '(' || c == ')' || c == ';' || c == '\'' || c == '"' || c == '`' {
						return false, false
					}
				}
				placeholders++
				if !emit(sqlToken{kind: sqlTokPlaceholder}) {
					return false, false
				}
				i += 2 + end + 1
				continue
			}
			return false, false
		case '-':
			if i+1 < n && b[i+1] == '-' {
				return false, false
			}
			if i+1 < n && b[i+1] == '>' {
				if !emit(sqlToken{kind: sqlTokOtherOp}) {
					return false, false
				}
				i += 2
				continue
			}
			if !emit(sqlToken{kind: sqlTokOtherOp}) {
				return false, false
			}
			i++
			continue
		case '/':
			if i+1 < n && b[i+1] == '*' {
				return false, false
			}
			if !emit(sqlToken{kind: sqlTokOtherOp}) {
				return false, false
			}
			i++
			continue
		case '*':
			if i+1 < n && b[i+1] == '/' {
				return false, false
			}
			if !emit(sqlToken{kind: sqlTokStar}) {
				return false, false
			}
			i++
			continue
		case '\\':
			// Permit GORM / sqlmock regex escapes: \*, \(, \), \., \+, \? (including Go source double-escaped \\*, \\.)
			step := 2
			if i+1 >= n {
				return false, false
			}
			nx := b[i+1]
			if nx == '\\' && i+2 < n {
				nx = b[i+2]
				step = 3
			}
			if nx != '*' && nx != '(' && nx != ')' && nx != '.' && nx != '+' && nx != '?' {
				return false, false
			}
			sqlMockEscapes++
			switch nx {
			case '(':
				parenDepth++
				if !emit(sqlToken{kind: sqlTokLParen}) {
					return false, false
				}
			case ')':
				parenDepth--
				if parenDepth < 0 || !emit(sqlToken{kind: sqlTokRParen}) {
					return false, false
				}
			case '*':
				if !emit(sqlToken{kind: sqlTokStar}) {
					return false, false
				}
			case '.':
				if !emit(sqlToken{kind: sqlTokDot}) {
					return false, false
				}
			}
			i += step
			continue
		case '\'':
			// Single-quoted SQL string literal
			j := i + 1
			closed := false
			member := read == readPathMember
			if member {
				if j+2 >= n || b[j] != '$' || b[j+1] != '.' || !isASCIIAlphaByte(b[j+2]) {
					return false, false
				}
				j += 2
			}
			plain := true
			for j < n {
				if member && !sqlNameByte(b[j]) && b[j] != '\'' {
					return false, false
				}
				if (read != readInvalid || appendLog.step != 0) && !sqlNameByte(b[j]) && b[j] != ' ' && b[j] != '-' && b[j] != '\'' {
					if b[j] != '.' || j == i+1 || j+1 >= n || !sqlNameByte(b[j-1]) || !sqlNameByte(b[j+1]) {
						plain = false
						read = readInvalid
					}
				}
				if b[j] == '\\' {
					j += 2
					continue
				}
				if b[j] == '\'' {
					if j+1 < n && b[j+1] == '\'' {
						plain = false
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
				return false, false
			}
			lit := b[i+1 : j]
			if streamContainsAnyFold(lit, "<script", "javascript:", "/bin/sh", "/bin/bash", "/etc/passwd", "cmd.exe", "powershell", "169.254.") {
				return false, false
			}
			if !emit(sqlToken{kind: sqlTokStringLit, plain: plain && (member || len(lit) > 0 && isASCIIAlphaByte(lit[0]))}) {
				return false, false
			}
			i = j + 1
			continue
		case '"', '`', '[':
			if ch == '[' && prev1.kind == sqlTokWord && prev1.eq("array") {
				bracketDepth++
				if !emit(sqlToken{kind: sqlTokLParen}) {
					return false, false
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
						return false, false
					}
				} else if ch == '"' {
					if !(isASCIIAlphaByte(c) || jsonDigit(c) || c == '_' || c == '-' || c == '.' || c == '$') {
						return false, false
					}
				} else {
					// T-SQL / SQLite bracket-quoted column/table identifier [...]
					if c < 0x20 || c >= 0x7f || c == '[' || c == '\\' {
						return false, false
					}
				}
				j++
			}
			if j >= n || j == i+1 {
				return false, false
			}
			if ch == '[' && streamContainsAnyFold(b[i+1:j], "xp_cmdshell", "information_schema", "sleep(", "pg_sleep(", "benchmark(", "waitfor", "<script") {
				return false, false
			}
			quotedIdents++
			if !emit(sqlToken{kind: sqlTokQuotedIdent}) {
				return false, false
			}
			i = j + 1
			continue
		case ']':
			if bracketDepth == 0 {
				return false, false
			}
			bracketDepth--
			if !emit(sqlToken{kind: sqlTokRParen}) {
				return false, false
			}
			i++
			continue
		case '?':
			placeholders++
			if !emit(sqlToken{kind: sqlTokPlaceholder}) {
				return false, false
			}
			i++
			continue
		case '$', '@', ':':
			if ch == '@' && i+2 < n && b[i+1] == '{' && (isASCIIAlphaByte(b[i+2]) || b[i+2] == '_') {
				end := streamIndexByte(b[i+2:], '}')
				if end <= 0 {
					return false, false
				}
				inner := b[i+2 : i+2+end]
				for _, c := range inner {
					if !(isASCIIAlphaByte(c) || jsonDigit(c) || c == '_' || c == '.') {
						return false, false
					}
				}
				placeholders++
				if !emit(sqlToken{kind: sqlTokPlaceholder}) {
					return false, false
				}
				i += 2 + end + 1
				continue
			}
			if i+1 < n && b[i+1] == ch {
				// Reject @@version, $$ dollar-quoting; allow PostgreSQL :: typecast only for ':'
				if ch != ':' {
					return false, false
				}
				if !emit(sqlToken{kind: sqlTokOtherOp}) {
					return false, false
				}
				i += 2
				continue
			}
			j := i + 1
			for j < n && (isASCIIAlphaByte(b[j]) || jsonDigit(b[j]) || b[j] == '_') {
				j++
			}
			if j == i+1 {
				return false, false
			}
			if ch == '$' {
				// Permit PostgreSQL positional $1..$999 OR ORM named placeholders ($sequelize_1, $param), forbidding PHP $_ superglobals.
				if b[i+1] == '_' {
					return false, false
				}
			}
			placeholders++
			if !emit(sqlToken{kind: sqlTokPlaceholder}) {
				return false, false
			}
			i = j
			continue
		case '(':
			parenDepth++
			if !emit(sqlToken{kind: sqlTokLParen}) {
				return false, false
			}
			i++
			continue
		case ')':
			parenDepth--
			if parenDepth < 0 || !emit(sqlToken{kind: sqlTokRParen}) {
				return false, false
			}
			i++
			continue
		case ',':
			if !emit(sqlToken{kind: sqlTokComma}) {
				return false, false
			}
			i++
			continue
		case '.':
			// Permit sqlmock '.*' / '.+' / '.users.' / '.users..*' wildcards; reject '..' catalog traversal (master..sysservers)
			if i+1 < n && b[i+1] == '.' {
				if !(sqlMockEscapes > 0 && i+2 < n && (b[i+2] == '*' || b[i+2] == '+')) {
					return false, false
				}
			}
			if i+1 < n && (b[i+1] == '*' || b[i+1] == '+') {
				sqlMockEscapes++
				if !emit(sqlToken{kind: sqlTokQuotedIdent}) {
					return false, false
				}
				i += 2
				continue
			}
			if !emit(sqlToken{kind: sqlTokDot}) {
				return false, false
			}
			i++
			continue
		case '=', '<', '>', '!':
			j := i + 1
			if j < n && (b[j] == '=' || (ch == '<' && b[j] == '>')) {
				j++
			} else if ch == '!' {
				return false, false
			}
			if !emit(sqlToken{kind: sqlTokCompOp}) {
				return false, false
			}
			i = j
			continue
		case '+':
			if !emit(sqlToken{kind: sqlTokOtherOp}) {
				return false, false
			}
			i++
			continue
		case '%':
			// Reject Go fmt verbs like %+v / %s in non-SQL log strings
			return false, false
		case '|', '&', '~', '^':
			return false, false
		}

		if jsonDigit(ch) {
			// Reject 0x... hex literals
			if ch == '0' && i+1 < n && (b[i+1] == 'x' || b[i+1] == 'X') {
				return false, false
			}
			j := i + 1
			dots := 0
			for j < n && (jsonDigit(b[j]) || b[j] == '.') {
				if b[j] == '.' {
					dots++
				}
				j++
			}
			if prev1.kind == sqlTokWord && prev1.eq("or") {
				// Reject 'OR 1' unless followed by comparison to placeholder (e.g., OR 1 = ?)
				k := j
				for k < n && (b[k] == ' ' || b[k] == '\t') {
					k++
				}
				if k >= n || b[k] != '=' {
					return false, false
				}
			}
			if dots > 1 || b[j-1] == '.' {
				read = readInvalid
			}
			if !emit(sqlToken{kind: sqlTokNumber, integer: dots == 0 && j-i <= 6}) {
				return false, false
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
				appendLog.step = 0
			}
			wl := min(j-i, len(tok.word))
			tok.wlen = uint8(wl)
			for k := 0; k < wl; k++ {
				tok.word[k] = asciiLowerLUT[b[i+k]]
			}
			if !emit(tok) {
				return false, false
			}
			i = j
			continue
		}

		return false, false
	}

	if parenDepth != 0 || bracketDepth != 0 || awaitUnionSelect || awaitUnionProj {
		return false, false
	}
	// Reject dangling comparison or logical operators at EOF (e.g. "WHERE user =" or "WHERE a = 1 AND")
	if prev1.kind == sqlTokCompOp ||
		(prev1.kind == sqlTokWord && (prev1.eq("where") || prev1.eq("from") || prev1.eq("and") || prev1.eq("or") || prev1.eq("set"))) {
		return false, false
	}
	if hasUnion && isSensitiveUnionIdent(b) {
		return false, false
	}

	// Verify clause coherence for the leading statement verb
	switch firstVerb {
	case sqlVerbSelect, sqlVerbWith:
		if !hasSelect || (!hasFrom && !hasWhere) {
			return false, false
		}
	case sqlVerbInsert:
		if !hasInsert || !hasInto {
			return false, false
		}
	case sqlVerbUpdate:
		if !hasUpdate || !hasSet {
			return false, false
		}
	case sqlVerbDelete:
		if !hasDelete || !hasFrom || !hasWhere {
			return false, false
		}
	case sqlVerbJoin:
		if !hasJoin || !hasOn {
			return false, false
		}
	default:
		return false, false
	}

	if hadTrailingSemi && hasHaving && placeholders == 0 && !hasMyBatis {
		return false, false
	}
	// Require an explicit ORM structural witness so unparameterized ad-hoc table dumps
	// ("SELECT * FROM Books") remain subject to normal profile/catalog rules.
	baseORMWitness := placeholders > 0 || hasMyBatis || quotedIdents >= 2 ||
		(quotedIdents >= 1 && qualDots >= 1) ||
		(subquerySelects >= 1 && qualDots >= 2) ||
		(hasGroupBy && hasOrderBy && hasAs) ||
		(qualDots >= 4 && hasAs && hasWhere && hasOrderBy) ||
		(sqlMockEscapes >= 1 && (quotedIdents >= 1 || sqlMockEscapes >= 2)) ||
		(hasJoin && (hasOn || hasUsing) && qualDots >= 1) ||
		(hasValues && (hasAs || quotedIdents >= 1) && hasSelect && hasFrom)
	literalRecordWitness := !hasAs && firstVerb == sqlVerbSelect && hasFrom && !hadTrailingSemi && !hasUnion && !hasHaving && !hasOr &&
		subquerySelects == 0 && stringLits == 0 && (hasWhere || (hasOrderBy && !orderByNumber))
	filtered := read.complete() && (!wild || narrowed || record == queryPlan) && sqlMockEscapes == 0 && quotedIdents == 0 && !hasOr && !hasUnion && subquerySelects == 0
	if record != bareStatement {
		return false, filtered && (record != queryLog || placeholders > 0 || (!wild && stringLits == 0 && !hadTrailingSemi))
	}
	rec := baseORMWitness || literalRecordWitness || filtered || (appendLog.step == logAppendDone && sqlMockEscapes == 0 && quotedIdents == 0 && placeholders == 0)
	return baseORMWitness, rec
}

func isSchemaQualifiedReadOnlySelect(seg []byte, mbScratch []byte) bool {
	s := trimASCIISpaceBytes(seg)
	if len(s) < 20 || !streamHasPrefixFold(s, "select ") || streamIndexByte(s, '\'') >= 0 ||
		streamIndexByte(s, '"') >= 0 || streamIndexByte(s, '(') >= 0 || streamIndexByte(s, ';') >= 0 ||
		streamContainsAnyFold(s, " where ", " union ", " having ", " into ", " join ") ||
		!streamContainsAnyFold(s, " order by ") || streamIndexByte(s, '.') < 0 {
		return false
	}
	_, recOK := verifyORMQueryBytes(s, mbScratch)
	return recOK
}

const (
	ormBitValidStrict int32 = 1 << iota
	ormBitValidRecord
	ormBitJSONStrict
	ormBitJSONRecord
	ormBitHasBacktick
	ormBitHasEscDotDot
	ormBitHasMyBatis
	ormBitHasSemiDash
	ormBitStartsInsert
	ormBitHasPctHex
	ormBitHasPctU
	ormBitHasSelPctAlnum
	ormBitHasUnsafeJSONUni
	ormBitHasEncCRLF
	ormBitJSONHasBacktick
	ormBitJSONHasEscDotDot
	ormBitJSONHasMyBatis
	ormBitJSONHasSemiDash
	ormBitJSONStartsInsert
	ormBitStandaloneRecord
)

func evalORMStreamBits(b []byte, mask *[4]uint64, hasURLEnc bool, scratch, mbScratch []byte) int32 {
	if len(b) < 12 || len(b) > 16384 {
		return 0
	}
	var bits int32
	if maskHas(mask, '%') {
		if hasPercentHexEscapeStream(b) {
			bits |= ormBitHasPctHex
		}
		if hasUnicodePercentUStream(b) {
			bits |= ormBitHasPctU
		}
		if hasSelectivePercentAlnumStream(b) {
			bits |= ormBitHasSelPctAlnum
		}
		if streamContainsAnyFold(b, "%0d", "%0a") {
			bits |= ormBitHasEncCRLF
		}
	}
	if maskHas(mask, '\\') && hasUnsafeJSONUnicodeEscapeStream(b) {
		bits |= ormBitHasUnsafeJSONUni
	}
	checkView := func(view []byte, strictBit, recBit, btBit, dotBit, mbBit, sdBit, insBit int32) {
		strictOK, recOK := verifyORMQueryBytes(view, mbScratch)
		if !recOK {
			return
		}
		if strictOK {
			bits |= strictBit
		}
		bits |= recBit
		if streamIndexByte(view, '`') >= 0 {
			bits |= btBit
		}
		if streamContainsBytes(view, []byte(`\..`)) {
			bits |= dotBit
		}
		if isConstantHSQLDBPingSQL(view) || streamContainsBytes(view, []byte("#{")) ||
			streamContainsBytes(view, []byte("<include")) || streamIndexFold(view, "<selectkey") >= 0 ||
			(streamContainsBytes(view, []byte("#if(")) && streamContainsBytes(view, []byte("@{"))) {
			bits |= mbBit
		}
		if streamContainsBytes(view, []byte("; --")) || streamContainsBytes(view, []byte(";--")) {
			bits |= sdBit
		}
		if streamHasPrefixFold(trimASCIISpaceBytes(view), "insert") {
			bits |= insBit
		}
	}
	checkView(b, ormBitValidStrict, ormBitValidRecord, ormBitHasBacktick, ormBitHasEscDotDot, ormBitHasMyBatis, ormBitHasSemiDash, ormBitStartsInsert)
	if bits&ormBitValidRecord != 0 {
		if _, kind := unwrapQueryRecord(b); kind == queryLog || kind == queryObject {
			bits |= ormBitStandaloneRecord
		}
	}
	if !hasURLEnc && maskHas(mask, '\\') && len(b) <= 4096 && cap(scratch) >= len(b) {
		if unesc, ok := decodeJSONFieldStream(b, scratch[:0], true); ok && !hasPercentHexEscapeStream(unesc) {
			checkView(unesc, ormBitJSONStrict, ormBitJSONRecord, ormBitJSONHasBacktick, ormBitJSONHasEscDotDot, ormBitJSONHasMyBatis, ormBitJSONHasSemiDash, ormBitJSONStartsInsert)
		}
	}
	return bits
}

func streamCutByte(b []byte, sep byte) (before, after []byte, found bool) {
	if i := streamIndexByte(b, sep); i >= 0 {
		return b[:i], b[i+1:], true
	}
	return b, nil, false
}

func streamLastIndexByte(b []byte, c byte) int {
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] == c {
			return i
		}
	}
	return -1
}

// A query carried in a log record or a one-property JSON object must
// satisfy the read grammar itself. An envelope is never a positive proof.
type queryEnvelope uint8

const (
	bareStatement queryEnvelope = iota
	queryObject
	queryLog
	queryPlan
)

func unwrapQueryRecord(b []byte) ([]byte, queryEnvelope) {
	if len(b) < 20 || len(b) > 512 {
		return b, bareStatement
	}
	k := bareStatement
	body := b
	switch b[0] {
	case '{':
		if b[len(b)-1] != '}' {
			return b, bareStatement
		}
		x := trimASCIISpaceBytes(b[1 : len(b)-1])
		prefix, rest, ok := streamCutByte(x, ':')
		key := trimASCIISpaceBytes(prefix)
		if !ok || !eqFoldASCII(key, "\"sql\"") && !eqFoldASCII(key, "\"query\"") {
			return b, bareStatement
		}
		rest = trimASCIISpaceBytes(rest)
		if len(rest) < 2 || rest[0] != '"' || rest[len(rest)-1] != '"' {
			return b, bareStatement
		}
		body, k = rest[1:len(rest)-1], queryObject
	case '[', 'h', 'H', 'e', 'E', 'j', 'J', 's', 'S':
		switch {
		case streamHasPrefixFold(b, "[sql] "):
			body, k = b[len("[sql] "):], queryLog
		case streamHasPrefixFold(b, "hibernate: "):
			body, k = b[len("hibernate: "):], queryLog
		case streamHasPrefixFold(b, "jpql: "):
			body, k = b[len("jpql: "):], queryLog
		case streamHasPrefixFold(b, "jpql query: "):
			body, k = b[len("jpql query: "):], queryLog
		case streamHasPrefixFold(b, "sql: "):
			body, k = b[len("sql: "):], queryLog
		case streamHasPrefixFold(b, "explain analyze "):
			body, k = b[len("explain analyze "):], queryPlan
		}
	}
	if k == bareStatement {
		return b, k
	}
	x := trimASCIISpaceBytes(body)
	if !streamHasPrefixFold(x, "select ") || streamIndexAny(body, "\"\\\r\n\t%/@#$~[]{}") >= 0 || hasBadRecordColon(body) {
		return b, bareStatement
	}
	return x, k
}

func hasBadRecordColon(body []byte) bool {
	for i := 0; i < len(body); i++ {
		if body[i] != ':' {
			continue
		}
		if i+1 >= len(body) || !(isASCIIAlphaByte(body[i+1]) || body[i+1] == '_') {
			return true
		}
		if i > 0 {
			switch body[i-1] {
			case ' ', '=', '(', ',', '<', '>', '!':
			default:
				return true
			}
		}
	}
	return false
}

// isBenignSPARQLRead strictly matches a read-only SPARQL triple query
// (`SELECT ?s ?p ?o WHERE { ?s ?p ?o } [LIMIT N]`) with zero SQL quotes,
// operators, comments, or injection keywords.
func isBenignSPARQLRead(b []byte) bool {
	if len(b) < 24 || len(b) > 256 || !streamHasPrefixFold(b, "select ") ||
		streamIndexByte(b, '?') < 0 || streamIndexByte(b, '{') < 0 || streamIndexByte(b, '}') < 0 ||
		streamIndexAny(b, "'\"`;=<>()|&$\\/#%!") >= 0 {
		return false
	}
	i := 7
	n := len(b)
	skipWS := func() {
		for i < n && (b[i] == ' ' || b[i] == '\t') {
			i++
		}
	}
	readWord := func() []byte {
		skipWS()
		st := i
		for i < n && (isASCIIAlphaByte(b[i]) || jsonDigit(b[i]) || b[i] == '_' || b[i] == '?' || b[i] == ':') {
			i++
		}
		return b[st:i]
	}
	isVar := func(w []byte) bool {
		if len(w) < 2 || w[0] != '?' || !(isASCIIAlphaByte(w[1]) || w[1] == '_') {
			return false
		}
		for k := 2; k < len(w); k++ {
			if !(isASCIIAlphaByte(w[k]) || jsonDigit(w[k]) || w[k] == '_') {
				return false
			}
		}
		return true
	}
	vars := 0
	for {
		w := readWord()
		if len(w) == 0 {
			return false
		}
		if eqFoldASCII(w, "where") {
			break
		}
		if !isVar(w) || vars >= 8 {
			return false
		}
		vars++
	}
	if vars == 0 {
		return false
	}
	skipWS()
	if i >= n || b[i] != '{' {
		return false
	}
	i++
	terms := 0
	for {
		skipWS()
		if i >= n {
			return false
		}
		if b[i] == '}' {
			i++
			break
		}
		if b[i] == '.' {
			i++
			continue
		}
		w := readWord()
		if len(w) == 0 || terms >= 18 {
			return false
		}
		if !isVar(w) {
			if !isASCIIAlphaByte(w[0]) || isForbiddenORMKeyword(w) {
				return false
			}
		}
		terms++
	}
	if terms < 3 {
		return false
	}
	skipWS()
	if i == n {
		return true
	}
	if !eqFoldASCII(readWord(), "limit") {
		return false
	}
	num := readWord()
	if len(num) == 0 || len(num) > 6 {
		return false
	}
	for _, c := range num {
		if !jsonDigit(c) {
			return false
		}
	}
	skipWS()
	return i == n
}

// isBenignTTLDelete strictly matches a single-table TTL cleanup statement
// (`DELETE FROM <table> WHERE <col> < NOW()` or `CURRENT_TIMESTAMP`) with
// zero quotes, semicolons, OR/UNION clauses, or function arguments.
func isBenignTTLDelete(b []byte) bool {
	if len(b) < 28 || len(b) > 128 || !streamHasPrefixFold(b, "delete ") ||
		streamIndexAny(b, "'\"`;=|&\\/#%@$,") >= 0 {
		return false
	}
	i, n := 7, len(b)
	skipWS := func() {
		for i < n && (b[i] == ' ' || b[i] == '\t') {
			i++
		}
	}
	readIdent := func() []byte {
		skipWS()
		st := i
		if i >= n || !(isASCIIAlphaByte(b[i]) || b[i] == '_') {
			return nil
		}
		i++
		for i < n && (isASCIIAlphaByte(b[i]) || jsonDigit(b[i]) || b[i] == '_') {
			i++
		}
		return b[st:i]
	}
	if !eqFoldASCII(readIdent(), "from") {
		return false
	}
	tbl := readIdent()
	if len(tbl) == 0 || isForbiddenORMKeyword(tbl) {
		return false
	}
	if !eqFoldASCII(readIdent(), "where") {
		return false
	}
	col := readIdent()
	if len(col) == 0 || isForbiddenORMKeyword(col) {
		return false
	}
	skipWS()
	if i >= n || b[i] != '<' {
		return false
	}
	i++
	if i < n && b[i] == '=' {
		i++
	}
	fn := readIdent()
	if eqFoldASCII(fn, "now") {
		skipWS()
		if i+1 >= n || b[i] != '(' || b[i+1] != ')' {
			return false
		}
		i += 2
	} else if !eqFoldASCII(fn, "current_timestamp") {
		return false
	}
	skipWS()
	return i == n
}

// A single append to a log or audit table, with identified columns,
// one literal per column and no expressions, modifiers or trailing SQL.
// Never accept a write merely because the first two tokens are INSERT INTO.
type logAppend struct {
	step    uint8
	columns uint8
}

const (
	logInto = 1 + iota
	logTarget
	logOpenColumns
	logColumn
	logAfterColumn
	logValues
	logOpenValues
	logLiteral
	logAfterLiteral
	logAppendDone
)

func (a *logAppend) consume(t sqlToken) {
	switch a.step {
	case logInto:
		if t.eq("into") {
			a.step = logTarget
			return
		}
	case logTarget:
		if t.kind != sqlTokWord {
			break
		}
		tab := t.word[:t.wlen]
		if i := streamLastIndexByte(tab, '_'); i >= 0 {
			tab = tab[i+1:]
		}
		switch string(tab) {
		case "log", "logs", "audit", "events":
			a.step = logOpenColumns
			return
		}
	case logOpenColumns:
		if t.kind == sqlTokLParen {
			a.step = logColumn
			return
		}
	case logColumn:
		switch string(t.wordBytes()) {
		case "message", "event", "event_type", "actor", "action", "target", "level", "severity", "source", "detail", "description", "category", "status":
			a.columns++
			a.step = logAfterColumn
			return
		}
	case logAfterColumn:
		if t.kind == sqlTokRParen {
			a.step = logValues
			return
		}
		if t.kind == sqlTokComma && a.columns < 8 {
			a.step = logColumn
			return
		}
	case logValues:
		if t.eq("values") {
			a.step = logOpenValues
			return
		}
	case logOpenValues:
		if t.kind == sqlTokLParen {
			a.step = logLiteral
			return
		}
	case logLiteral:
		if t.kind == sqlTokStringLit && t.plain {
			a.step = logAfterLiteral
			a.columns--
			return
		}
	case logAfterLiteral:
		if a.columns == 0 && t.kind == sqlTokRParen {
			a.step = logAppendDone
			return
		}
		if a.columns > 0 && t.kind == sqlTokComma {
			a.step = logLiteral
			return
		}
	}
	a.step = 0
}

// Consume the same tokens as the ORM verifier. This extra witness permits
// a terminal semicolon and literal filters only for a complete projected
// read. A string cannot act as an identifier or open a new clause.
type filteredRead uint8

const (
	readInvalid filteredRead = iota
	readSelect
	readProjection
	readProjectedMember
	readAlias
	readAfterAlias
	readAfterColumn
	readPathOpen
	readPathColumn
	readPathComma
	readPathMember
	readCountOpen
	readCountStar
	readFunctionClose
	readFrom
	readTable
	readTableAlias
	readWhere
	readColumn
	readMember
	readComparison
	readLower
	readAnd
	readValue
	readFiltered
	readBy
	readSort
	readDirection
	readLimit
	readComplete
)

func (r filteredRead) step(t sqlToken, logRead bool) filteredRead {
	w := t.word[:t.wlen]
	name := t.kind == sqlTokWord && t.wlen > 0 && isASCIIAlphaByte(t.word[0])
	if name {
		switch string(w) {
		case "select", "from", "where", "into", "and", "or", "not", "between", "like", "true", "false", "null",
			"order", "by", "asc", "desc", "union", "having", "limit", "case", "when", "end", "as", "current_date", "current_time", "current_timestamp",
			"insert", "update", "delete", "values", "set", "offset", "join", "group", "on", "all", "distinct":
			name = false
		}
	}
	switch r {
	case readSelect:
		if string(w) == "select" {
			return readProjection
		}
	case readProjection:
		if string(w) == "json_value" {
			return readPathOpen
		}
		if string(w) == "count" {
			return readCountOpen
		}
		if name {
			return readAfterColumn
		}
	case readAfterColumn:
		if logRead && t.kind == sqlTokDot {
			return readProjectedMember
		}
		if logRead && string(w) == "as" {
			return readAlias
		}
		fallthrough
	case readAfterAlias:
		if t.kind == sqlTokComma {
			return readProjection
		}
		fallthrough
	case readFrom:
		if string(w) == "from" {
			return readTable
		}
	case readProjectedMember:
		if name {
			return readAfterColumn
		}
	case readAlias:
		if name {
			return readAfterAlias
		}
	case readLimit:
		if t.kind == sqlTokNumber && t.integer {
			return readComplete
		}
	case readPathOpen:
		if t.kind == sqlTokLParen {
			return readPathColumn
		}
	case readPathColumn:
		if name {
			return readPathComma
		}
	case readPathComma:
		if t.kind == sqlTokComma {
			return readPathMember
		}
	case readPathMember:
		if t.kind == sqlTokStringLit && t.plain {
			return readFunctionClose
		}
	case readCountOpen:
		if t.kind == sqlTokLParen {
			return readCountStar
		}
	case readCountStar:
		if t.kind == sqlTokStar {
			return readFunctionClose
		}
	case readFunctionClose:
		if t.kind == sqlTokRParen {
			return readFrom
		}
	case readTable:
		if name {
			return readWhere
		}
	case readWhere:
		if logRead && name {
			return readTableAlias
		}
		fallthrough
	case readTableAlias:
		if string(w) == "where" {
			return readColumn
		}
	case readColumn, readMember:
		if name {
			return readComparison
		}
	case readComparison:
		if logRead && t.kind == sqlTokDot {
			return readMember
		}
		if t.kind == sqlTokCompOp {
			return readValue
		}
		if string(w) == "between" {
			return readLower
		}
	case readLower:
		if t.isConst() {
			return readAnd
		}
	case readAnd:
		if string(w) == "and" {
			return readValue
		}
	case readValue:
		if t.isConst() || logRead && (t.kind == sqlTokPlaceholder || (t.kind == sqlTokWord && (t.eq("true") || t.eq("false")))) {
			return readFiltered
		}
	case readFiltered:
		if string(w) == "limit" {
			return readLimit
		}
		if string(w) == "and" {
			return readColumn
		}
		if string(w) == "order" {
			return readBy
		}
	case readBy:
		if string(w) == "by" {
			return readSort
		}
	case readSort:
		if name {
			return readDirection
		}
	case readDirection:
		if logRead && t.kind == sqlTokDot {
			return readSort
		}
		if string(w) == "asc" || string(w) == "desc" {
			return readComplete
		}
	}
	return readInvalid
}

func (r filteredRead) complete() bool {
	return r == readFiltered || r == readDirection || r == readComplete
}
