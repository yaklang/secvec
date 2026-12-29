//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// secvecWireContainers declares all security/serialization container framing
// signatures (Java, .NET BinaryFormatter/ViewState, PHP serialize, Python
// Pickle, Ruby Marshal, Hessian, XML, YAML, and Base64/Hex embedded envelopes)
// outside Minirehs so package ragel remains 100% domain-pure.
var secvecWireContainers = ragel.WireContainerSpec{
	BinaryRules: []ragel.WireBinaryRule{
		{
			Format: ragel.WireFmtJava,
			MinLen: 4,
			Prefix: []byte{0xac, 0xed, 0x00, 0x05},
		},
		{
			Format: ragel.WireFmtDotNet,
			MinLen: 17,
			Prefix: []byte{0x00, 0x01, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff},
		},
		{
			Format: ragel.WireFmtDotNet,
			MinLen: 8,
			Prefix: []byte{0xff, 0x01},
		},
		{
			Format:  ragel.WireFmtPickle,
			MinLen:  4,
			Prefix:  []byte{0x80},
			ByteAt:  1,
			ByteMin: 0x02,
			ByteMax: 0x05,
		},
		{
			Format:  ragel.WireFmtRuby,
			MinLen:  4,
			Prefix:  []byte{0x04, 0x08},
			ByteAt:  2,
			ByteSet: ragel.BuildByteSetMask(`ouUc[{IeS:/Cl"`),
		},
		{
			Format:    ragel.WireFmtHessian,
			MinLen:    12,
			LeadSet:   ragel.BuildByteSetMask("HCc"),
			PrefixOff: 1,
			Prefix:    []byte{0x02, 0x00},
		},
	},
	HexRules: []ragel.WireHexRule{
		{
			Format:        ragel.WireFmtJava,
			MinLen:        8,
			LeadSet:       ragel.BuildByteSetMask(`aA\`),
			DecodedPrefix: []byte{0xac, 0xed, 0x00, 0x05},
		},
	},
	TextRules: []ragel.WireTextRule{
		{
			Kind:          ragel.WireTextColonLenQuoted,
			Format:        ragel.WireFmtPHP,
			CheckUnpacked: true,
			AllowPlus:     true,
			LeadSet:       ragel.BuildByteSetMask("OoCc"),
		},
		{
			Kind:          ragel.WireTextColonLenBraced,
			Format:        ragel.WireFmtPHPArray,
			SkipIfFormats: ragel.WireFmtPHP,
			CheckUnpacked: true,
			LeadSet:       ragel.BuildByteSetMask("a"),
		},
		{
			Kind:           ragel.WireTextEmbeddedColonLenQuoted,
			Format:         ragel.WireFmtPHP,
			SkipIfFormats:  ragel.WireFmtPHP | ragel.WireFmtPHPArray,
			AllowPlus:      true,
			NeedByte:       '{',
			LeadSet:        ragel.BuildByteSetMask("OoCc"),
			PreBoundarySet: ragel.BuildByteSetMask(`{;"' =`),
		},
		{
			Kind:         ragel.WireTextAngleMarkup,
			Format:       ragel.WireFmtXML,
			FoldPrefixes: []string{"<?xml", "<!doctype"},
		},
		{
			Kind:     ragel.WireTextMarkerSet,
			Format:   ragel.WireFmtYAML,
			NeedByte: '!',
			Markers:  []string{"!!", "!ruby/"},
		},
		{
			Kind:     ragel.WireTextLeadWithByte,
			Format:   ragel.WireFmtPickle,
			LeadSet:  ragel.BuildByteSetMask("c("),
			NeedByte: '\n',
		},
	},
	EncodedPrefixes:       []string{"rO0AB", "H4sI", "eJx", "Tzo", "YTo", "gASV", "BAh", "/wEP", "/wEY"},
	SkipPureBase64Formats: ragel.WireFmtXML | ragel.WireFmtYAML | ragel.WireFmtCompactJWS,
	EnableCompactJWS:      true,
}

func init() {
	httpWireFormatPlan = httpWireFormatPlan.WithContainers(secvecWireContainers)
}
