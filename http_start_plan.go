package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"strings"
)

var httpStartPlan = func() *ragel.StartPlan {
	p, err := ragel.CompileStartPlan(ragel.StartSpec{
		Methods: []string{"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "CONNECT", "TRACE", "TRACK", "PRI", "DEBUG"},
		Target:  inlineRequestHeaders.LiteralMask, TargetSkip: 1, TargetLimit: 512,
	})
	if err != nil {
		panic(err)
	}
	return p
}()

func requestFields(line []byte, e *ragel.StartLine) (method string, target, path, query, authority []byte) {
	method = e.Method
	if method == "" {
		if m := e.Primary.HeadEnd; m > 0 && m < len(line) {
			method = strings.ToUpper(string(line[:m]))
		} else {
			method = "GET"
		}
	}
	target = line[e.TargetStart:e.TargetEnd]
	path = line[e.PathStart:e.PathEnd]
	if e.QueryStart >= 0 {
		query = line[e.QueryStart:e.TargetEnd]
	}
	if e.AuthorityStart >= 0 {
		authority = line[e.AuthorityStart:e.AuthorityEnd]
	}
	return
}

func splitFirstRequestLine(line []byte) (method, target, ver []byte, unusual, ok bool) {
	var e ragel.StartLine
	httpStartPlan.Line(line, false, &e)
	if !e.RecordValid {
		return nil, nil, nil, false, false
	}
	c := e.Record
	return line[:c.HeadEnd], line[c.Start:c.End], line[c.Tail:], e.Unusual, true
}

func parseStatusCode(line []byte) int {
	var e ragel.StartLine
	httpStartPlan.Line(line, true, &e)
	return e.Code
}
