package plans

import "github.com/yaklang/minirehs/ragel"

// Coding is evidence about the transfer format, independent of decoder success.
type Coding uint8

const (
	CodingGzip Coding = 1 << iota
	CodingDeflate
	CodingIdentity
	CodingOther
	CodingRestoredGzip
)

// Declaration and signature are deliberately separate. An undeclared
// encoding, a declared encoding and a conflicting prefix differ in policy.
type CodingFacts struct {
	Declared Coding
	Prefix   Coding
}

func compileCoding(terms []ragel.BytePattern) *ragel.BytePatternPlan {
	p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{Patterns: terms})
	if err != nil {
		panic(err)
	}
	return p
}

var codingPrefix = compileCoding([]ragel.BytePattern{
	{ID: 0, Text: "\x1f\x8b\x08"},
	{ID: 1, Text: "\x78\x01"}, {ID: 1, Text: "\x78\x5e"}, {ID: 1, Text: "\x78\x9c"}, {ID: 1, Text: "\x78\xda"},
	{ID: 4, Text: "\x1f\xc2\x8b\x08"},
})
var codingWords = func() *ragel.BytePatternPlan {
	var terms []ragel.BytePattern
	for id, group := range [][]string{
		{"gzip", "x-gzip", "identity, gzip", "gzip, identity"},
		{"deflate", "x-deflate", "identity, deflate", "deflate, identity"},
		{"identity"}, {"br", "zstd"},
	} {
		for _, word := range group {
			terms = append(terms, ragel.BytePattern{ID: id, Text: word, FoldASCII: true})
		}
	}
	return compileCoding(terms)
}()
var codingHints = compileCoding([]ragel.BytePattern{{ID: 0, Text: "gzip", FoldASCII: true}, {ID: 1, Text: "deflate", FoldASCII: true}})

// BodyPrefix inspects only the bounded prefix selected by the declaration.
func BodyPrefix(b []byte) Coding { return Coding(codingPrefix.MatchPrefix(b)) }

// BodyCoding supports two independent policies. Screening requires a
// complete declaration. A partial capture can retain both coding hints.
func BodyCoding(raw, encoding []byte, screen bool) CodingFacts {
	f := CodingFacts{Prefix: BodyPrefix(raw)}
	if len(encoding) == 0 {
		return f
	}
	if screen {
		f.Declared = Coding(codingWords.MatchExact(encoding))
	} else {
		f.Declared = Coding(codingHints.Scan(encoding))
	}
	return f
}

// Segment syntax and content coding share one coordinate authority.
// The decoder consumes only the declared extent. Flags are assigned by
// the corresponding physical control line, never by a payload token.
var messageExtent = func() *ragel.ExtentPlan {
	p, err := ragel.CompileExtent(ragel.ExtentSpec{MaxInput: 16 << 20, MaxOutput: 16 << 20, MaxSegments: 256, Segmented: Chunked, Plain: []ragel.PlainExtent{
		{Required: JSON, Start: "{"}, {Required: JSON, Start: "["},
		{Required: MarkupEntity, Start: "<?"}, {Required: MarkupEntity, Start: "<!"},
		{Required: Multipart, Start: "--"},
	}, Rules: []ragel.ExtentRule{
		{Mask: EncodingConflict, Value: EncodingConflict, Codec: ragel.ExtentConflict},
		{Mask: EncodingGzip, Value: EncodingGzip, Codec: ragel.ExtentGzip},
		{Mask: EncodingDeflate, Value: EncodingDeflate, Codec: ragel.ExtentDeflate},
		{Mask: EncodingIdentity, Value: EncodingIdentity, Codec: ragel.ExtentIdentity},
		{Mask: HasEncoding, Value: HasEncoding, Codec: ragel.ExtentUnknown},
	}})
	if err != nil {
		panic(err)
	}
	return p
}()
