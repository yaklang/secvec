package vecplan

import (
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

var runtimeNames = [...]string{"invokertransformer", "instantiatetransformer", "clonetransformer", "prototypetransformer", "prototypeclonefactory", "prototypeserializationfactory", "instantiatefactory", "chainedtransformer", "constanttransformer"}

// RuntimeReference requires a complete, trimmed scalar. The spelling alone
// is not sufficient if it occurs inside a sentence or a longer name.
func RuntimeReference() *ragel.TrackClassifier { return runtimeReference }

var runtimeReference = func() *ragel.TrackClassifier {
	const ws = "[ \\t\\r\\n]*"
	const head = "(?:runtime[.]|org[.]apache[.]commons[.]collections4?[.]functors[.](?:(?s:.*)[.])?)"
	q, e := ragel.CompileASCIIClassifier([]string{ws + "(?i:" + head + "(?:" + strings.Join(runtimeNames[:], "|") + "))" + ws}, 512)
	if e != nil {
		panic(e)
	}
	t, e := ragel.CompileTrackClassifier(q, ragel.TrackMaskRaw|ragel.TrackMaskDecoded, 0)
	if e != nil {
		panic(e)
	}
	return t
}()
