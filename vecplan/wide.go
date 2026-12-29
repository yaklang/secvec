package vecplan

import "github.com/yaklang/minirehs/ragel"

// The budget is in raw positions. Projection windows count emitted symbols.
var payloadGrams = func() *ragel.GramSamplePlan {
	p, err := ragel.CompileGramSample(ragel.GramSampleSpec{
		Head: 320, Center: 160, Tail: 160, MaxSource: 128 << 10, IndexLimit: DocumentSourceLimit,
		FoldASCII: true, Percent: true,
		Taps: []ragel.GramTap{
			{Positions: 0b11, Salt: 0x20000, Weight: .6},
			{Positions: 0b111, Salt: 0x3000000, Weight: 1},
			{Positions: 0b101, Salt: 0x50000, Weight: .7},
			{Positions: 0b11111, Salt: 0x55aa55aa, Weight: .85},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

func PayloadGrams() *ragel.GramSamplePlan { return payloadGrams }
