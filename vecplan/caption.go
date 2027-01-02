//go:build minirehs_regions

package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
)

// Caption recognizes descriptions at a field origin. The declarations
// are independent of transport and do not apply to a more aggressively
// normalized track.
func Caption() *ragel.MappedClassifier { return caption }

var caption = func() *ragel.MappedClassifier {
	c, err := ragel.CompileASCIIClassifier([]string{
		`(?i:H{2,8}:?[ \t]+(?:\([a-z][+*/-][a-z]\)=[a-z]|\([a-z]=[0-9]+\)(?:[ \t]+(?:and|or)[ \t]+\([a-z]=[0-9]+\))+))`,
		`(?i:H{2,10}:[ \t]*(?:[0-9]+[ \t]+(?:and|or|xor)[ \t]+[0-9]+[ \t]*(?:=|!=|<>|[<>]=?)[ \t]*[0-9]+[ \t]+H{2,24}|select[ \t]+(?:\*|[a-z_][a-z0-9_]*)[ \t]+from[ \t]+[a-z_][a-z0-9_]*[ \t]+(?:H{2,8}[ \t]*[0-9]+(?:ms|s)|where[ \t]+[a-z_][a-z0-9_]*[ \t]*=[ \t]*[0-9]+))\.?)`,
		`(?i:H{2,12}[ \t]+javascript:[ \t]+H{2,24}|(?:html[ \t]+)?H{2,12}:[ \t]*&lt;/?script&gt;|[a-zH]{2,12}:[ \t]*[a-z0-9_]*<script>[ \t]+H{2,24})`,
	}, 1024)
	if err != nil {
		panic(err)
	}

	ranges := []ragel.SymbolRange{
		{First: '：', Last: '：', Bytes: ":"},
		{First: '。', Last: '。', Bytes: "."},
		{First: '！', Last: '！', Bytes: "."},
		{First: '？', Last: '？', Bytes: "."},
	}
	reject := ragel.SymbolValue{Class: 1}
	table, err := ragel.CompileScriptMap(reject, reject, ranges, "Han", ragel.SymbolValue{Byte: 'H'})
	if err != nil {
		panic(err)
	}
	m, err := ragel.CompileMappedClassifier(c, table, MaxNumericView)
	if err != nil {
		panic(err)
	}
	return m
}()
