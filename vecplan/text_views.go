package vecplan

import "github.com/yaklang/minirehs/ragel"

// ShiftedText declares the conservative implicit text view shared by
// standalone fields and declared entity bodies. Selection is independent
// of a model outcome. The transducer never reads another field.
func ShiftedText() *ragel.ShiftedWordsPlan { return shiftedText }

var shiftedText = func() *ragel.ShiftedWordsPlan {
	p, err := ragel.CompileShiftedWords(ragel.ShiftedWordsSpec{
		Sample: 4096, First: 'A', Low: 'C', High: 'H', MaxRun: 64,
		Initial: "<>'$()|", Reject: "\"\\&=,{}[]",
	})
	if err != nil {
		panic(err)
	}
	return p
}()
