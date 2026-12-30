package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
)

// The projection is specific to the island grammar. The compiled decoder
// owns transport, UTF-8 handling, lookahead and raw offsets.
const (
	utf8FoldedASCII   = ragel.ActivationASCII
	utf8NaturalWord   = ragel.ActivationNatural
	utf8NaturalSpace  = ragel.ActivationSpace
	utf8ElideJoiner   = ragel.ActivationElide
	utf8ConfusableID  = ragel.ActivationAlternate
	utf8InvalidOrCtrl = ragel.ActivationInvalid
)

const IslandWideTag byte = 1

func islandSymbolMap() *ragel.SymbolMap {
	var printable [94]byte
	for i := range printable {
		printable[i] = byte(i) + '!'
	}
	m, err := ragel.CompileSymbolMap(
		ragel.SymbolValue{Class: utf8NaturalWord, Byte: 'a'},
		ragel.SymbolValue{Class: utf8InvalidOrCtrl},
		[]ragel.SymbolRange{
			{First: 0x0080, Last: 0x0084, Class: utf8InvalidOrCtrl},
			{First: 0x0085, Last: 0x0085, Class: utf8FoldedASCII, Bytes: " "},
			{First: 0x0086, Last: 0x009f, Class: utf8InvalidOrCtrl},
			{First: 0x00a0, Last: 0x00a0, Class: utf8FoldedASCII, Bytes: " "},
			{First: 0x00ad, Last: 0x00ad, Class: utf8ElideJoiner},
			{First: 0x034f, Last: 0x034f, Class: utf8ElideJoiner},
			{First: 0x0370, Last: 0x052f, Class: utf8ConfusableID, Bytes: "a"},
			{First: 0x1680, Last: 0x1680, Class: utf8FoldedASCII, Bytes: " "},
			{First: 0x2000, Last: 0x200a, Class: utf8FoldedASCII, Bytes: " "},
			{First: 0x200b, Last: 0x200f, Class: utf8ElideJoiner},
			{First: 0x2010, Last: 0x2027, Class: utf8NaturalSpace, Bytes: " "},
			{First: 0x2028, Last: 0x2029, Class: utf8FoldedASCII, Bytes: " "},
			{First: 0x202f, Last: 0x202f, Class: utf8FoldedASCII, Bytes: " "},
			{First: 0x2044, Last: 0x2044, Class: utf8FoldedASCII, Bytes: "/"},
			{First: 0x205f, Last: 0x205f, Class: utf8FoldedASCII, Bytes: " "},
			{First: 0x2060, Last: 0x2060, Class: utf8ElideJoiner},
			{First: 0x2215, Last: 0x2215, Class: utf8FoldedASCII, Bytes: "/"},
			{First: 0x29f8, Last: 0x29f8, Class: utf8FoldedASCII, Bytes: "/"},
			{First: 0x3000, Last: 0x3000, Class: utf8FoldedASCII, Bytes: " "},
			{First: 0x3001, Last: 0x303f, Class: utf8NaturalSpace, Bytes: " "},
			{First: 0xfe10, Last: 0xfe4f, Class: utf8NaturalSpace, Bytes: " "},
			{First: 0xfe68, Last: 0xfe68, Class: utf8FoldedASCII, Bytes: "/"},
			{First: 0xfeff, Last: 0xfeff, Class: utf8ElideJoiner},
			{First: 0xff01, Last: 0xff5e, Class: utf8FoldedASCII, Tags: IslandWideTag, Bytes: string(printable[:])},
			{First: 0x1d400, Last: 0x1d7cd, Class: utf8FoldedASCII, Tags: IslandWideTag, Bytes: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"},
			{First: 0x1d7ce, Last: 0x1d7ff, Class: utf8FoldedASCII, Tags: IslandWideTag, Bytes: "0123456789"},
		})
	if err != nil {
		panic(err)
	}
	return m
}

// SymbolTransport identifies a lexical view, independent of its field role.
type SymbolTransport uint8

const (
	SymbolsPlain SymbolTransport = iota
	SymbolsForm
	SymbolsString
	SymbolsPayload
)

var islandSymbols = func() [4]*ragel.SymbolPlan {
	m := islandSymbolMap()
	plan := func(opts ragel.SymbolOptions) *ragel.SymbolPlan {
		opts.Names = []ragel.SymbolName{
			{Text: "&lt;", Value: '<'}, {Text: "&gt;", Value: '>'},
			{Text: "&quot;", Value: '"'}, {Text: "&apos;", Value: '\''},
		}
		p, err := ragel.CompileSymbolPlan(m, opts)
		if err != nil {
			panic(err)
		}
		return p
	}

	return [4]*ragel.SymbolPlan{
		SymbolsPlain:   plan(ragel.SymbolOptions{}),
		SymbolsForm:    plan(ragel.SymbolOptions{PercentUTF8: true, PlusAsSpace: true}),
		SymbolsString:  plan(ragel.SymbolOptions{JSONEscapes: true}),
		SymbolsPayload: plan(ragel.SymbolOptions{PercentUTF8: true, JSONEscapes: true}),
	}
}()

// IslandSymbols returns the shared view used by live and independent inputs.
func IslandSymbols(t SymbolTransport) *ragel.SymbolPlan {
	if int(t) >= len(islandSymbols) {
		return nil
	}
	return islandSymbols[t]
}

// DeclareIslandViews specializes symbol views by field role at compile time.
// A role with multiple allowed spellings shares their common lexer prefix.
func DeclareIslandViews(b *ragel.Builder, grammar *ragel.ActivationPlan, plain, form, quoted uint64) error {
	if err := b.ObserveActivation(grammar, plain|form|quoted); err != nil {
		return err
	}
	// The ASCII view contract excludes high bytes in both tracks.
	// A backslash requires the symbolic path except for quoted records.
	for _, role := range []struct {
		mask         uint64
		norm, quoted bool
	}{
		{plain &^ (form | quoted), false, false}, {form &^ quoted, true, false}, {quoted, true, true},
	} {
		if role.mask == 0 {
			continue
		}
		d := ragel.ActivationDemand{WithoutNormalized: !role.norm, RawUntilPercent: true,
			RawUntil: [4]uint64{0, 1 << ('\\' - 64), ^uint64(0), ^uint64(0)}}
		d.NormalizedUntil = d.RawUntil
		if role.quoted {
			d.NormalizedUntil[1] = 0
		}
		if err := b.RestrictActivation(grammar, role.mask, d); err != nil {
			return err
		}
	}
	for i, roles := range [...]uint64{plain, form, quoted} {
		if roles != 0 {
			if err := b.ObserveActivationSymbols(grammar, islandSymbols[i], roles); err != nil {
				return err
			}
		}
	}
	return nil
}
