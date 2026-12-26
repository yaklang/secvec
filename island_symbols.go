package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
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

const wideTag byte = 1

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
			{First: 0xff01, Last: 0xff5e, Class: utf8FoldedASCII, Tags: wideTag, Bytes: string(printable[:])},
			{First: 0x1d400, Last: 0x1d7cd, Class: utf8FoldedASCII, Tags: wideTag, Bytes: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"},
			{First: 0x1d7ce, Last: 0x1d7ff, Class: utf8FoldedASCII, Tags: wideTag, Bytes: "0123456789"},
		})
	if err != nil {
		panic(err)
	}
	return m
}

var islandSymbolPlan = func() func(morpheme.InputMode) *ragel.SymbolPlan {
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
	plain := plan(ragel.SymbolOptions{})
	form := plan(ragel.SymbolOptions{PercentUTF8: true, PlusAsSpace: true})
	json := plan(ragel.SymbolOptions{JSONEscapes: true})
	payload := plan(ragel.SymbolOptions{PercentUTF8: true, JSONEscapes: true})
	return func(mode morpheme.InputMode) *ragel.SymbolPlan {
		switch mode {
		case morpheme.ModeQuery, morpheme.ModeForm:
			return form
		case morpheme.ModeJSON:
			return json
		case morpheme.ModePayload:
			return payload
		default:
			return plain
		}
	}
}()
