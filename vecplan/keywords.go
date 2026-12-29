package vecplan

import "github.com/yaklang/minirehs/ragel"

// Tag ranges separate domains, languages and roles. An identifier can be a
// member of several families without creating a second matching pass.
const (
	XSS        ragel.Class = 1 << 0
	SQLi       ragel.Class = 1 << 1
	CMDi       ragel.Class = 1 << 2
	JavaScript ragel.Class = 1 << 16
	SQL        ragel.Class = 1 << 17
	Shell      ragel.Class = 1 << 18
	Network    ragel.Class = 1 << 32
	Callable   ragel.Class = 1 << 33
	Statement  ragel.Class = 1 << 34
)

const (
	PrototypeName   ragel.WordID = 58
	ConstructorName ragel.WordID = 59
	TildeFence      ragel.WordID = 60
	BacktickFence   ragel.WordID = 61
	BlockStart      ragel.WordID = 62
	Axios           ragel.WordID = 1
	Fetch           ragel.WordID = 2
	Select          ragel.WordID = 3
	Eval            ragel.WordID = 4
)

func surfaceWords() []ragel.Word {
	return []ragel.Word{{ID: TildeFence, Text: "~~~", Match: ragel.WordContains}, {ID: BacktickFence, Text: "\x60\x60\x60", Match: ragel.WordContains}, {ID: BlockStart, Text: "<pre", Match: ragel.WordContains, FoldASCII: true}}
}

func keywords() ([]ragel.Word, error) {
	// Independent feature declarations share the same spelling and stable ID.
	return ragel.JoinWords(surfaceWords(),
		[]ragel.Word{
			{ID: PrototypeName, Text: "__proto__", Match: ragel.WordContains, FoldASCII: true},
			{ID: ConstructorName, Text: "constructor", Match: ragel.WordContains, FoldASCII: true},
			{ID: Axios, Text: "axios", Match: ragel.WordBoundary, Class: XSS | JavaScript},
			{ID: Fetch, Text: "fetch", Match: ragel.WordBoundary, Class: XSS | JavaScript},
			{ID: Eval, Text: "eval", Match: ragel.WordBoundary, Class: XSS | JavaScript | Callable},
			{ID: Select, Text: "select", Match: ragel.WordBoundary, FoldASCII: true, Class: SQLi | SQL | Statement},
		},
		[]ragel.Word{
			{ID: Axios, Text: "axios", Match: ragel.WordBoundary, Class: Network | Callable},
			{ID: Fetch, Text: "fetch", Match: ragel.WordBoundary, Class: Network | Callable},
			{ID: Eval, Text: "eval", Match: ragel.WordBoundary, Class: CMDi | Shell},
		})
}
