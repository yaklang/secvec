package plans

import "github.com/yaklang/minirehs/ragel"

const fieldNameBytes = "!#$%&'*+-.^_" + "`" + "|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// Request and response rows subscribe to different column projections.
// The first interpretation uses SP. The second also accepts HTAB.
var startRows = func() *StartPlan {
	versions, err := ragel.CompileASCIIClassifier([]string{
		"(?i:http/)[.0-9]+", "(?i:http/)1\\.0", "(?i:http/)1\\.1", "(?i:http/)2", "(?i:http/)3",
	}, 64)
	if err != nil {
		panic(err)
	}
	req, err := ragel.CompileRow(ragel.RowSpec{
		End: '\n', Padding: '\r', Separator: ' ', Alternate: '\t',
		Labels:     []string{"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "CONNECT", "TRACE", "TRACK", "PRI", "DEBUG"},
		LabelBytes: fieldNameBytes, Match: ragel.RowMatch{MinWidth: 10, MinLabel: 3, Suffix: 1, RequireMarker: true},
		Marker: "HTTP/", MaxSuffix: 9, Suffix: versions,
		Locator: &ragel.LocatorSpec{Authorities: []string{"http", "https"}, Literals: inlineRequestHeaders, Skip: 1, Limit: 512},
	})
	if err != nil {
		panic(err)
	}
	reply, err := ragel.CompileRow(ragel.RowSpec{
		End: '\n', Padding: '\r', Separator: ' ', Alternate: ' ', DecimalWidth: 3,
	})
	if err != nil {
		panic(err)
	}
	return &StartPlan{request: req, response: reply}
}()

type StartPlan struct{ request, response *ragel.RowPlan }

func Start() *StartPlan { return startRows }

func (p *StartPlan) Row(reply bool) *ragel.RowPlan {
	if reply {
		return p.response
	}
	return p.request
}

// StartLine offsets Start, End and Next are absolute. Remaining offsets
// refer to the original row. Record preserves the alternate column view.
type StartLine struct {
	Start, End, Next                    int
	Primary, Record                     ragel.Columns
	TargetStart, TargetEnd              int
	PathStart, PathEnd, QueryStart      int
	AuthorityStart, AuthorityEnd        int
	Method, RecordMethod, RecordVersion string
	Code                                int
	Status                              ragel.GrammarStatus
	Terminated, Ambiguous, HTTP1        bool
	RecordValid, RecordLower, Unusual   bool
	HasUserinfo, TargetHit              bool
}

func (e *StartLine) Supported(strict bool) bool {
	n := e.Next - e.End
	return e.HTTP1 && e.Terminated && (n == 2 || n == 1 && !strict)
}

// Project attaches protocol meaning to a committed row, without a view
// of the original input. Classification bits are local to the declaration.
func (e *StartLine) Project(x *ragel.RowFacts, reply bool) {
	*e = StartLine{Start: x.Start, End: x.End, Next: x.Next, Terminated: x.Terminated, Status: x.Status,
		Primary: x.Primary, Record: x.Either, Code: x.Number, QueryStart: -1, AuthorityStart: -1, AuthorityEnd: -1}
	if reply {
		return
	}
	n, a := x.End-x.Start, x.Primary
	e.Method, e.RecordMethod, e.RecordLower = x.Label, x.AlternateLabel, x.Lower
	e.TargetStart, e.TargetEnd = x.MiddleStart, x.MiddleEnd
	e.PathStart, e.PathEnd, e.QueryStart = x.Locator.PathStart, x.Locator.PathEnd, x.Locator.QueryStart
	e.AuthorityStart, e.AuthorityEnd = x.Locator.AuthorityStart, x.Locator.AuthorityEnd
	e.HasUserinfo, e.TargetHit = x.Locator.UserInfo, x.Locator.Found
	e.Ambiguous, e.RecordValid, e.Unusual = x.Ambiguous, x.Matched, x.Irregular
	switch x.SuffixMask & 30 {
	case 2:
		e.RecordVersion = "HTTP/1.0"
	case 4:
		e.RecordVersion = "HTTP/1.1"
	case 8:
		e.RecordVersion = "HTTP/2"
	case 16:
		e.RecordVersion = "HTTP/3"
	}
	e.HTTP1 = !e.Ambiguous && !x.BadLabel && a.HeadEnd <= 32 && a.Start-a.HeadEnd == 1 && n-a.End == 9 && x.PrimarySuffix&6 != 0
}

func (p *StartPlan) Line(data []byte, reply bool, out *StartLine) {
	var x ragel.RowFacts
	p.Row(reply).Project(data, &x)
	out.Project(&x, reply)
}
func (p *StartPlan) Split(data []byte, reply bool, out *StartLine) (line, rest []byte) {
	return p.split(data, reply, out, nil)
}
func (p *StartPlan) split(data []byte, reply bool, out *StartLine, path *ragel.PathBatch) (line, rest []byte) {
	var r ragel.RowReader
	var row ragel.RowFacts
	_ = r.Reset(p.Row(reply), 0)
	_, _, _ = r.Next(data, true, path, &row)
	out.Project(&row, reply)
	if row.Terminated {
		rest = data[row.Next:]
	}
	return data[:row.End], rest
}

var inlineRequestHeaders = func() *ragel.LiteralMask {
	var patterns []string
	for _, version := range []string{"%20http/1.0%20", "%20http/1.1%20"} {
		for _, key := range []string{"host", "content-length", "transfer-encoding", "x-forwarded-for", "authorization"} {
			for _, sep := range []string{":", "%3a"} {
				patterns = append(patterns, version+key+sep)
			}
		}
	}
	return headerAlternatives(patterns...)
}()

func headerAlternatives(literals ...string) *ragel.LiteralMask {
	terms := make([]ragel.LiteralBit, len(literals))
	for i, text := range literals {
		terms[i].Text = text
	}
	p, err := ragel.CompileLiteralMask(terms)
	if err != nil {
		panic(err)
	}
	return p
}

// RequestFields borrows the original row using the committed column offsets.
func (e *StartLine) RequestFields(line []byte) (method string, target, path, query, authority []byte) {
	method = e.Method
	if method == "" {
		if m := e.Primary.HeadEnd; m > 0 && m < len(line) {
			method = ragel.FoldASCIIString(string(line[:m]), true)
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
