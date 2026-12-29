package vecplan

import "github.com/yaklang/minirehs/ragel"

// The lexical residual uses ordered, signed keys. It is independent of
// the pooled wide sketch and cannot be recovered from its 64 bins.
const (
	LexicalBuckets     = 1 << 14
	LexicalKeyCapacity = 96 * 6
)

var lexicalKeyPlan = func() *ragel.GramStridePlan {
	p, err := ragel.CompileGramStride(ragel.GramStrideSpec{
		Min: 3, Max: 5, PrefixBytes: 64, PrefixStep: 2, TailStarts: 64, BucketBits: 14,
		Salts:     [2]uint64{0x9e3779b97f4a7c15, 0xd6e8feb86659fd93},
		FoldASCII: true, Space: []byte{'\t', '\n', '\r'},
	})
	if err != nil {
		panic(err)
	}
	if p.Capacity() != LexicalKeyCapacity {
		panic("vecplan: lexical declaration exceeds the model layout")
	}
	return p
}()

// LexicalKeyPlan returns the shared immutable declaration. Start a reader
// with the committed field length to observe an existing stream.
func LexicalKeyPlan() *ragel.GramStridePlan { return lexicalKeyPlan }

// LexicalKeys retains only the ordered key sequence of one observation.
// Values after Count are scratch space. They are not part of the result.
type LexicalKeys struct {
	Index [LexicalKeyCapacity]uint16
	Count int
}

// Collect projects one complete, independent field. Training and serving
// use this same definition of case folding, sampling and short tails.
func (f *LexicalKeys) Collect(raw []byte) {
	n, status := lexicalKeyPlan.Project(raw, f.Index[:])
	if status != 0 {
		panic("vecplan: inconsistent lexical key capacity")
	}
	f.Count = n
}

// A field proven to use the unspaced transfer alphabet cannot contain
// a source space. If a form operand replaced pluses, every space in that
// operand therefore has a unique origin. This is never a general form map.
var unspacedLexicalKeys = lexicalKeyPlan.WithSubstitutions(map[byte]byte{' ': '+'})

func UnspacedLexicalKeys() *ragel.GramStridePlan { return unspacedLexicalKeys }
