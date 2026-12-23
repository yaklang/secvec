package secvec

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
		if t.isConst() || logRead && t.kind == sqlTokPlaceholder {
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
		if string(w) == "asc" || string(w) == "desc" {
			return readComplete
		}
	}
	return readInvalid
}

func (r filteredRead) complete() bool {
	return r == readFiltered || r == readDirection || r == readComplete
}
