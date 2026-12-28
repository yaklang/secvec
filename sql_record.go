package secvec

import "bytes"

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
		prefix, rest, ok := bytes.Cut(x, []byte{':'})
		key := trimASCIISpaceBytes(prefix)
		if !ok || !eqFoldASCII(key, "\"sql\"") && !eqFoldASCII(key, "\"query\"") {
			return b, bareStatement
		}
		rest = trimASCIISpaceBytes(rest)
		if len(rest) < 2 || rest[0] != '"' || rest[len(rest)-1] != '"' {
			return b, bareStatement
		}
		body, k = rest[1:len(rest)-1], queryObject
	case '[', 'h', 'H', 'e', 'E':
		for _, prefix := range [...]string{"[sql] ", "hibernate: ", "explain analyze "} {
			if hasPrefixFoldBytes(b, prefix) {
				body, k = b[len(prefix):], queryLog
				if prefix == "explain analyze " {
					k = queryPlan
				}
				break
			}
		}
	}
	if k == bareStatement {
		return b, k
	}
	x := trimASCIISpaceBytes(body)
	if !hasPrefixFoldBytes(x, "select ") || bytes.IndexAny(body, "\"\\\r\n\t%/@#$~[]{}:") >= 0 {
		return b, bareStatement
	}
	return x, k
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
		if string(t.word[:t.wlen]) == "into" {
			a.step = logTarget
			return
		}
	case logTarget:
		if t.kind != sqlTokWord {
			break
		}
		tab := t.word[:t.wlen]
		if i := bytes.LastIndexByte(tab, '_'); i >= 0 {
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
		switch string(t.word[:t.wlen]) {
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
		if string(t.word[:t.wlen]) == "values" {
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
