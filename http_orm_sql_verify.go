package secvec

import (
	"bytes"

	"github.com/yaklang/minirehs/ragel"
)

const (
	ormTokDollarBrace = iota
	ormTokDashDash
	ormTokSlashStar
	ormTokLT
	ormTokHashBrace
	ormTokIfOpen
	ormTokGTEnt
	ormTokLTEnt
	ormTokIncludeOpen
	ormTokAtBrace
	ormTokCDATAClose
)

var ormSQLMarkerPlan = func() *ragel.BytePatternPlan {
	p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
		Patterns: []ragel.BytePattern{
			{ID: ormTokDollarBrace, Text: "${"},
			{ID: ormTokDashDash, Text: "--"},
			{ID: ormTokSlashStar, Text: "/*"},
			{ID: ormTokLT, Text: "<"},
			{ID: ormTokHashBrace, Text: "#{"},
			{ID: ormTokIfOpen, Text: "#if("},
			{ID: ormTokGTEnt, Text: "&gt;"},
			{ID: ormTokLTEnt, Text: "&lt;"},
			{ID: ormTokIncludeOpen, Text: "<include"},
			{ID: ormTokAtBrace, Text: "@{"},
			{ID: ormTokCDATAClose, Text: "]]>"},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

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

func isForbiddenORMKeyword(b []byte) bool {
	switch string(b) {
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

var ormSystemTerms = compileTerms(
	"@@", "/**/", "isnull(1/0", "floor(rand", "exp(~(", "from mysql.", "sys.databases", "rdb$",
	"{oj ", "{fn ", "to program ", "from program ", "exec xp", "exec sp_",
)

func hasForbiddenSQLErrSysToken(b []byte) bool {
	return ormSystemTerms.ContainsAny(b)
}

var ormSensitiveNamesTerms = compileTerms("password", "passwd", "user_pass", "secret", "api_key", "private_key")

func isSensitiveUnionIdent(b []byte) bool {
	return ormSensitiveNamesTerms.ContainsAny(b)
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
		if ormSQLMarkerPlan.Scan(s)&(1<<ormTokDollarBrace) != 0 || bytes.IndexByte(s, '}') >= 0 {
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

var selectKeyRestrictionsTerms = compileTerms(
	"union", "where ", "information_schema", "pg_catalog", "pg_shadow", "wp_users",
	"sqlite_master", "sleep", "pg_sleep", "benchmark", "waitfor", "xp_", "<script",
)

func isSafeSelectKeyBody(b []byte) bool {
	s := trimASCIISpaceBytes(b)
	if len(s) == 0 {
		return false
	}
	if isConstantHSQLDBPingSQL(s) {
		return true
	}
	return bytes.IndexByte(s, ';') < 0 && ormSQLMarkerPlan.Scan(s)&((1<<ormTokDashDash)|(1<<ormTokSlashStar)) == 0 &&
		!isSensitiveUnionIdent(s) && !hasForbiddenSQLErrSysToken(s) &&
		!selectKeyRestrictionsTerms.ContainsAny(s)
}

func normalizeMyBatisMapperSQL(b []byte, dst []byte) ([]byte, bool, bool) {
	m := ormSQLMarkerPlan.Scan(b)
	if m&(1<<ormTokDollarBrace) != 0 && (m&(1<<ormTokLT) == 0 || m&(1<<ormTokHashBrace) == 0) {
		return nil, false, false
	}
	if hasPrefixFoldBytes(b, "<![cdata[") {
		if ormSQLMarkerPlan.MatchSuffix(b)&(1<<ormTokCDATAClose) == 0 {
			return nil, false, false
		}
		b = trimASCIISpaceBytes(b[9 : len(b)-3])
		m = ormSQLMarkerPlan.Scan(b)
	}
	if m&((1<<ormTokLT)|(1<<ormTokIfOpen)|(1<<ormTokGTEnt)|(1<<ormTokLTEnt)) == 0 {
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
								if closeIdx := findExactTagClose(b[j+1:], []byte("</include>")); closeIdx >= 0 {
									j = j + 1 + closeIdx + len("</include>") - 1
								}
							}
							dst = append(dst, " mybatis_include "...)
						} else if tag == "selectkey" && !closing && !selfClose {
							closeIdx := fastSeekLowerNeedle(b[j+1:], "</selectkey>")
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

func findExactTagClose(b, closeTag []byte) int {
	for i := 0; i+len(closeTag) <= len(b); {
		rel := bytes.IndexByte(b[i:len(b)-len(closeTag)+1], '<')
		if rel < 0 {
			return -1
		}
		pos := i + rel
		if bytes.Equal(b[pos:pos+len(closeTag)], closeTag) {
			return pos
		}
		i = pos + 1
	}
	return -1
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

// isVerifiedORMQueryBytes lexes a complete SQL query string and enforces single-statement
// boundaries, balanced quotes/parens, absence of comments/tautologies/dangerous SQL functions,
// safe UNION projections, and an explicit ORM parameterization or dialect-identifier witness.
func isVerifiedORMQueryBytes(view []byte) bool {
	return isVerifiedORMQueryBytesOpts(view, false)
}

var (
	ormExpressionTerms = compileTerms("runtime", "processbuilder", "getclass", "forname", "exec", "__")
	ormQuotedTerms     = compileTerms(
		"<script", "javascript:", "/bin/sh", "/bin/bash", "/etc/passwd", "cmd.exe", "powershell",
		"169.254.",
	)
	ormBracketTerms = compileTerms(
		"xp_cmdshell", "information_schema", "sleep(", "pg_sleep(", "benchmark(", "waitfor",
		"<script",
	)
)

func isVerifiedORMQueryBytesOpts(view []byte, allowLiteralRecord bool) bool {
	if hasForbiddenSQLErrSysToken(view) {
		return false
	}
	b := trimASCIISpaceBytes(view)
	record := bareStatement
	if allowLiteralRecord {
		b, record = unwrapQueryRecord(b)
	}
	if isConstantHSQLDBPingSQL(b) {
		return true
	}
	var mbBuf [4096]byte
	hasMyBatis := false
	ormBits := ormSQLMarkerPlan.Scan(b)
	if ormBits&((1<<ormTokHashBrace)|(1<<ormTokIncludeOpen)) != 0 ||
		fastSeekLowerNeedle(b, "<selectkey") >= 0 ||
		hasPrefixFoldBytes(b, "<![cdata[") ||
		ormBits&((1<<ormTokIfOpen)|(1<<ormTokAtBrace)) == ((1<<ormTokIfOpen)|(1<<ormTokAtBrace)) {
		var ok bool
		b, hasMyBatis, ok = normalizeMyBatisMapperSQL(b, mbBuf[:0])
		if !ok {
			return false
		}
	}
	if semi := findTopLevelSemicolon(b); semi > 0 {
		rest := trimASCIISpaceBytes(b[semi+1:])
		if len(rest) > 0 {
			return record == bareStatement && !hasMyBatis && findTopLevelSemicolon(rest) < 0 &&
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

	type sqlVerb uint8
	const (
		verbNone sqlVerb = iota
		verbSelect
		verbWith
		verbInsert
		verbUpdate
		verbDelete
		verbJoin
		verbInner
		verbLeft
	)
	firstVerb := verbNone
	var prev1, prev2 sqlToken
	awaitUnionSelect := false
	awaitUnionProj := false

	read := readInvalid
	var appendLog logAppend
	wild, narrowed := false, false
	if allowLiteralRecord && !hasMyBatis && n <= 512 {
		read = readSelect
	}
	emit := func(tok sqlToken) bool {
		if read != readInvalid {
			if read == readSelect && string(tok.word[:tok.wlen]) == "insert" && record == bareStatement {
				appendLog.step = logInto
				read = readInvalid
			} else if read == readProjection && tok.kind == sqlTokStar && string(prev1.word[:prev1.wlen]) == "select" {
				read, wild = readFrom, true
			} else {
				if read == readFiltered && (string(tok.word[:tok.wlen]) == "and" || string(tok.word[:tok.wlen]) == "limit") {
					narrowed = true
				}
				read = read.step(tok, record == queryLog)
			}
		} else if appendLog.step != 0 {
			appendLog.consume(tok)
		}
		if firstVerb == verbNone {
			if tok.kind != sqlTokWord {
				return false
			}
			switch string(tok.word[:tok.wlen]) {
			case "select":
				firstVerb = verbSelect
			case "with":
				firstVerb = verbWith
			case "insert":
				firstVerb = verbInsert
			case "update":
				firstVerb = verbUpdate
			case "delete":
				firstVerb = verbDelete
			case "join":
				firstVerb = verbJoin
			case "inner":
				firstVerb = verbInner
			case "left":
				firstVerb = verbLeft
			default:
				return false
			}
		}

		if tok.kind == sqlTokWord {
			wb := tok.word[:tok.wlen]
			if isForbiddenORMKeyword(wb) {
				return false
			}
			switch string(wb) {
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
					switch string(prev1.word[:prev1.wlen]) {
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
				if prev1.kind == sqlTokWord && string(prev1.word[:prev1.wlen]) == "or" {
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
			if !(tok.kind == sqlTokWord && string(tok.word[:tok.wlen]) == "all") && tok.kind != sqlTokLParen {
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
				(tok.kind == sqlTokWord && string(tok.word[:tok.wlen]) == "null") {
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
				if ormExpressionTerms.ContainsAny(inner) {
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
			member := read == readPathMember
			if member {
				if j+2 >= n || b[j] != '$' || b[j+1] != '.' || !isASCIIAlphaByte(b[j+2]) {
					return false
				}
				j += 2
			}
			plain := true
			for j < n {
				if member && !sqlNameByte(b[j]) && b[j] != '\'' {
					return false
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
				return false
			}
			lit := b[i+1 : j]
			if ormQuotedTerms.ContainsAny(lit) {
				return false
			}
			if !emit(sqlToken{kind: sqlTokStringLit, plain: plain && (member || len(lit) > 0 && isASCIIAlphaByte(lit[0]))}) {
				return false
			}
			i = j + 1
			continue
		case '"', '`', '[':
			if ch == '[' && prev1.kind == sqlTokWord && string(prev1.word[:prev1.wlen]) == "array" {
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
			if ch == '[' && ormBracketTerms.ContainsAny(b[i+1:j]) {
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
			dots := 0
			for j < n && (jsonDigit(b[j]) || b[j] == '.') {
				if b[j] == '.' {
					dots++
				}
				j++
			}
			if prev1.kind == sqlTokWord && string(prev1.word[:prev1.wlen]) == "or" {
				// Reject 'OR 1' unless followed by comparison to placeholder (e.g., OR 1 = ?)
				k := j
				for k < n && (b[k] == ' ' || b[k] == '\t') {
					k++
				}
				if k >= n || b[k] != '=' {
					return false
				}
			}
			if dots > 1 || b[j-1] == '.' {
				read = readInvalid
			}
			if !emit(sqlToken{kind: sqlTokNumber, integer: dots == 0 && j-i <= 6}) {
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
				appendLog.step = 0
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
		(prev1.kind == sqlTokWord && (string(prev1.word[:prev1.wlen]) == "where" || string(prev1.word[:prev1.wlen]) == "from" || string(prev1.word[:prev1.wlen]) == "and" || string(prev1.word[:prev1.wlen]) == "or" || string(prev1.word[:prev1.wlen]) == "set")) {
		return false
	}
	if hasUnion && isSensitiveUnionIdent(b) {
		return false
	}

	// Verify clause coherence for the leading statement verb
	switch firstVerb {
	case verbSelect, verbWith:
		if !hasSelect || (!hasFrom && !hasWhere) {
			return false
		}
	case verbInsert:
		if !hasInsert || !hasInto {
			return false
		}
	case verbUpdate:
		if !hasUpdate || !hasSet {
			return false
		}
	case verbDelete:
		if !hasDelete || !hasFrom || !hasWhere {
			return false
		}
	case verbJoin, verbInner, verbLeft:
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
		(allowLiteralRecord && !hasAs && firstVerb == verbSelect && hasFrom && !hadTrailingSemi && !hasUnion && !hasHaving && !hasOr &&
			subquerySelects == 0 && stringLits == 0 && (hasWhere || (hasOrderBy && !orderByNumber)))
	filtered := read.complete() && (!wild || narrowed || record == queryPlan) && sqlMockEscapes == 0 && quotedIdents == 0 && !hasOr && !hasUnion && subquerySelects == 0
	if record != bareStatement {
		return filtered && (record != queryLog || placeholders > 0)
	}
	return hasORMWitness || filtered || appendLog.step == logAppendDone && sqlMockEscapes == 0 && quotedIdents == 0 && placeholders == 0
}

var (
	ormReadClausesTerms = compileTerms(" where ", " union ", " having ", " into ", " join ")
	ormOrderingTerms    = compileTerms(" order by ")
)

func isSchemaQualifiedReadOnlySelect(seg []byte) bool {
	s := trimASCIISpaceBytes(seg)
	if len(s) < 20 || !hasPrefixFoldBytes(s, "select ") || bytes.IndexByte(s, '\'') >= 0 ||
		bytes.IndexByte(s, '"') >= 0 || bytes.IndexByte(s, '(') >= 0 || bytes.IndexByte(s, ';') >= 0 ||
		ormReadClausesTerms.ContainsAny(s) ||
		!ormOrderingTerms.ContainsAny(s) || bytes.IndexByte(s, '.') < 0 {
		return false
	}
	return isVerifiedORMQueryBytesOpts(s, true)
}
