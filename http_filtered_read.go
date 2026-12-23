//go:build minirehs_regions

package secvec

// Consume the same tokens as the ORM verifier. This extra witness permits
// a terminal semicolon and literal filters only for a complete projected
// read. A string cannot act as an identifier or open a new clause.
type filteredRead uint8

const (
	readInvalid filteredRead = iota
	readSelect
	readProjection
	readAfterColumn
	readCountOpen
	readCountStar
	readCountClose
	readFrom
	readTable
	readWhere
	readColumn
	readComparison
	readLower
	readAnd
	readValue
	readFiltered
	readBy
	readSort
	readDirection
	readComplete
)

func (r filteredRead) step(t sqlToken) filteredRead {
	w := t.word[:t.wlen]
	name := t.kind == sqlTokWord
	if name {
		switch string(w) {
		case "select", "from", "where", "into", "and", "or", "not", "between", "like", "true", "false", "null",
			"order", "by", "asc", "desc", "union", "having", "limit", "case", "when", "end", "as", "current_date", "current_time", "current_timestamp":
			name = false
		}
	}
	switch r {
	case readSelect:
		if string(w) == "select" {
			return readProjection
		}
	case readProjection:
		if string(w) == "count" {
			return readCountOpen
		}
		if name {
			return readAfterColumn
		}
	case readAfterColumn:
		if t.kind == sqlTokComma {
			return readProjection
		}
		fallthrough
	case readFrom:
		if string(w) == "from" {
			return readTable
		}
	case readCountOpen:
		if t.kind == sqlTokLParen {
			return readCountStar
		}
	case readCountStar:
		if t.kind == sqlTokStar {
			return readCountClose
		}
	case readCountClose:
		if t.kind == sqlTokRParen {
			return readFrom
		}
	case readTable:
		if name {
			return readWhere
		}
	case readWhere:
		if string(w) == "where" {
			return readColumn
		}
	case readColumn:
		if name {
			return readComparison
		}
	case readComparison:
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
		if t.isConst() {
			return readFiltered
		}
	case readFiltered:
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
