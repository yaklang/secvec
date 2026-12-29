package secvec

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"sync"
	"unicode/utf8"

	"github.com/klauspost/compress/flate"
	"github.com/klauspost/compress/gzip"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

const (
	deserHex0005 = iota
	deserHex05
)

const (
	deserURLDNSURL = iota
	deserURLDNSMap
)

const (
	deserProtoKeyDunder = iota
	deserProtoKeyCtor
	deserProtoKeyProto
)

const (
	deserPHPBraceS = iota
	deserPHPSemiS
	deserPHPIdStr
	deserPHPLsStr
)

var (
	deserHexMagicPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: deserHex0005, Text: "0005"},
				{ID: deserHex05, Text: "05"},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserURLDNSPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: deserURLDNSURL, Text: "java.net.URL"},
				{ID: deserURLDNSMap, Text: "HashMap"},
				{ID: deserURLDNSMap, Text: "Hashtable"},
				{ID: deserURLDNSMap, Text: "HashSet"},
				{ID: deserURLDNSMap, Text: "urlstreamhandler", FoldASCII: true},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserRubyPrefixPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: 0, Text: "Rack::"},
				{ID: 0, Text: "Sprockets::"},
				{ID: 0, Text: "ActionDispatch::"},
				{ID: 0, Text: "Nokogiri::"},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserJavaBinMagicPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Bytes: []byte{0xac, 0xed, 0x00, 0x05}}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserEllipsisPrefixPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: "..."}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserEscapedJavaHexPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: 0, Text: `\xac\xed`},
				{ID: 0, Text: `\xAC\xED`},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserJavaLatin1MagicPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Bytes: []byte{0xc2, 0xac, 0xc3, 0xad, 0x00, 0x05}}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserExplicitRO0ABPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: 0, Text: "rO0AB"},
				{ID: 1, Text: "@deserialize:", FoldASCII: true},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserProtoKeyPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: deserProtoKeyDunder, Text: `"__proto__"`},
				{ID: deserProtoKeyCtor, Text: `"constructor"`},
				{ID: deserProtoKeyProto, Text: `"prototype"`},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserPHPColonQuotePlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: `:"`}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserPHPStdClassPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: deserPHPBraceS, Text: "{S:"},
				{ID: deserPHPSemiS, Text: ";S:"},
				{ID: deserPHPIdStr, Text: `s:2:"id"`},
				{ID: deserPHPLsStr, Text: `s:2:"ls"`},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserDollarTypePlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: `"$type"`}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserDunderTypePlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: `"__type"`}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserAtTypePlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: `"@type"`}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserAtClassPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: `"@class"`}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserXMLStripPlan = func() *ragel.DelimitedBlockPlan {
		p, err := ragel.CompileDelimitedBlockPlan(ragel.DelimitedBlockSpec{
			RespectTagQuotes: true,
			Rules: []ragel.DelimitedBlockRule{
				{ID: 0, Open: []byte("<!--"), Close: []byte("-->"), Mode: ragel.DelimitedStrip, SpaceOnCut: true, BreakOnUnclosed: true},
				{ID: 1, Open: []byte("<![CDATA["), Close: []byte("]]>"), Mode: ragel.DelimitedPreserve},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserXMLCDATAPlan = func() *ragel.DelimitedBlockPlan {
		p, err := ragel.CompileDelimitedBlockPlan(ragel.DelimitedBlockSpec{
			Rules: []ragel.DelimitedBlockRule{
				{ID: 0, Open: []byte("<![CDATA["), Close: []byte("]]>"), Mode: ragel.DelimitedPreserve},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserHashBracePlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: "#{"}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserRubyYAMLPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: "!ruby/"}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserYAMLBangPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: "!!"}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserYAMLTagURIPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: "!<tag:yaml.org,2002:"}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserXMLCommentOpenPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: "<!--"}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserXMLClosePrefixPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: "</"}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserConcatExprPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: 0, Text: "'+"},
				{ID: 0, Text: "'~"},
				{ID: 0, Text: `"+`},
				{ID: 0, Text: `"~`},
				{ID: 0, Text: "' +"},
				{ID: 0, Text: "' ~"},
				{ID: 0, Text: `" +`},
				{ID: 0, Text: `" ~`},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserJWTLeadPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: "eyJ"}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserLDAPBreakoutPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: 0, Text: "*)("},
				{ID: 0, Text: ")(|("},
				{ID: 0, Text: ")(&("},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserXMLEntityBuiltinsPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: 0, Text: "lt", FoldASCII: true},
				{ID: 0, Text: "gt", FoldASCII: true},
				{ID: 0, Text: "amp", FoldASCII: true},
				{ID: 0, Text: "quot", FoldASCII: true},
				{ID: 0, Text: "apos", FoldASCII: true},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserSchemeSepPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: "://"}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	deserHashAtPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: "#@"}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
)

// SerializedContentFlags identifies format-verified serialized object or archive
// streams observed in a payload or HTTP request, independent of whether the stream
// carries a dangerous gadget chain (Alert = true) or only benign value/container types.
type SerializedContentFlags uint16

const (
	SerializedJavaNative   SerializedContentFlags = 1 << iota // Java ObjectInputStream 0xACED0005 (raw/Base64/Gzip/Zlib)
	SerializedJavaHessian                                     // Caucho Hessian / Hessian2 RPC object stream
	SerializedJavaJSONPoly                                    // Fastjson @type or Jackson @class / DefaultTyping polymorphic JSON
	SerializedJavaXML                                         // Java XMLDecoder / XStream / SnakeYAML polymorphic object graph
	SerializedPHPObject                                       // PHP O:N:"Class": / C:N:"Class": serialized object
	SerializedPharArchive                                     // PHP Phar polyglot archive (__HALT_COMPILER / GBMB manifest)
	SerializedPythonPickle                                    // Python Pickle protocol 0..5 opcode stream
	SerializedDotNet                                          // .NET BinaryFormatter / LosFormatter ViewState / Json.NET $type
	SerializedRubyMarshal                                     // Ruby Marshal 4.8 (0x04 0x08) object stream
)

// HasSerializedContent reports whether any format-verified serialized content was observed.
func (f SerializedContentFlags) HasSerializedContent() bool {
	return f != 0
}

// Formats returns stable snake_case names for every serialized format present in f.
// Returns nil when f == 0 so clean paths perform zero allocations.
func (f SerializedContentFlags) Formats() []string {
	if f == 0 {
		return nil
	}
	out := make([]string, 0, 4)
	if f&SerializedJavaNative != 0 {
		out = append(out, "java_native")
	}
	if f&SerializedJavaHessian != 0 {
		out = append(out, "java_hessian")
	}
	if f&SerializedJavaJSONPoly != 0 {
		out = append(out, "java_json_polymorphic")
	}
	if f&SerializedJavaXML != 0 {
		out = append(out, "java_xml_yaml")
	}
	if f&SerializedPHPObject != 0 {
		out = append(out, "php_serialize")
	}
	if f&SerializedPharArchive != 0 {
		out = append(out, "php_phar")
	}
	if f&SerializedPythonPickle != 0 {
		out = append(out, "python_pickle")
	}
	if f&SerializedDotNet != 0 {
		out = append(out, "dotnet_serialize")
	}
	if f&SerializedRubyMarshal != 0 {
		out = append(out, "ruby_marshal")
	}
	return out
}

type serializationState uint8

const (
	serialStateNone            serializationState = iota // 1. No serialized format recognized
	serialStateIncomplete                                // 2. Format magic recognized, but stream truncated/malformed
	serialStateUnknown                                   // 3. Structurally valid stream, but unknown class or embedded inside outer syntax
	serialStateVerifiedBenign                            // 4. Structurally complete, clean envelope, verified benign value/container type
	serialStateConfirmedThreat                           // 5. Confirmed dangerous gadget/polymorphic sink
)

func mergeSerializationState(a, b serializationState) serializationState {
	if a == serialStateConfirmedThreat || b == serialStateConfirmedThreat {
		return serialStateConfirmedThreat
	}
	if a == serialStateNone {
		return b
	}
	if b == serialStateNone {
		return a
	}
	if a == serialStateIncomplete || b == serialStateIncomplete {
		return serialStateIncomplete
	}
	if a == serialStateUnknown || b == serialStateUnknown {
		return serialStateUnknown
	}
	return serialStateVerifiedBenign
}

// classicalInspectMatch represents a five-state serialization observation and/or a
// format-verified classical exploit witness (dangerous gadget deserialization, Phar,
// SSRF URL differential, escaped SSTI/EL, XInclude XXE, SSI/XSLT, JWT tamper, LDAPi).
type classicalInspectMatch struct {
	family      string
	behavior    uint8
	chain       string
	serialized  SerializedContentFlags
	serialState serializationState
	isThreat    bool
}

const (
	clsBehCommand    = 2
	clsBehTemplate   = 3
	clsBehXXE        = 5
	clsBehDeser      = 10
	clsBehSSRF       = 11
	clsBehAuthTamper = 15 // HTTPBehaviorAuthTamper, distinct from wire trust violations.
)

// JWTObservations retains token properties independently of exploit evidence.
// A detector cannot establish an application's issuer or signing policy.
type JWTObservations uint8

const (
	JWTUnsigned JWTObservations = 1 << iota
	JWTRemoteKey
	JWTUnsafeKey
)

func (m classicalInspectMatch) jwtObservation() JWTObservations {
	switch m.chain {
	case "jwt_alg_none_bypass":
		return JWTUnsigned
	case "jwt_key_reference":
		return JWTRemoteKey
	case "jwt_remote_key_url_injection":
		return JWTRemoteKey | JWTUnsafeKey
	case "jwt_kid_header_injection":
		return JWTUnsafeKey
	}
	return 0
}

// Gate expensive recognizers using the scanner's exact byte sets. The
// mask is a negative filter only. It cannot establish a threat.
const (
	invokerCommonLetters = (uint64(1) << ('i' - 64)) | (uint64(1) << ('n' - 64)) | (uint64(1) << ('t' - 64)) |
		(uint64(1) << ('r' - 64)) | (uint64(1) << ('a' - 64)) | (uint64(1) << ('f' - 64)) | (uint64(1) << ('o' - 64)) | (uint64(1) << ('e' - 64))
	invokerVKM = (uint64(1) << ('v' - 64)) | (uint64(1) << ('k' - 64)) | (uint64(1) << ('m' - 64))
	instUCYS   = (uint64(1) << ('u' - 64)) | (uint64(1) << ('c' - 64)) | (uint64(1) << ('y' - 64)) | (uint64(1) << ('s' - 64))
	protoLower = (uint64(1) << ('p' - 64)) | (uint64(1) << ('r' - 64)) | (uint64(1) << ('o' - 64)) | (uint64(1) << ('t' - 64))
)

type classicalPlan uint8

const (
	checkBinary classicalPlan = 1 << iota
	checkPercentEncoded
	checkBase64Dynamic
	checkBase64Fixed
	checkStructure
	checkExpression
	checkMarkupAuth
	checkAuthority
	checkBase64Encoded = checkBase64Dynamic | checkBase64Fixed
	checkEncoded       = checkPercentEncoded | checkBase64Encoded
	checkAll           = checkBinary | checkEncoded | checkStructure | checkExpression | checkMarkupAuth | checkAuthority
)

const haltCompilerLettersMask = (uint64(1) << ('h' - 64)) | (uint64(1) << ('a' - 64)) | (uint64(1) << ('l' - 64)) |
	(uint64(1) << ('t' - 64)) | (uint64(1) << ('c' - 64)) | (uint64(1) << ('o' - 64)) | (uint64(1) << ('m' - 64)) |
	(uint64(1) << ('p' - 64)) | (uint64(1) << ('i' - 64)) | (uint64(1) << ('e' - 64)) | (uint64(1) << ('r' - 64))

func inspectMaskedClassical(raw []byte, mask [4]uint64, n int, allowSSRF bool) (classicalInspectMatch, bool) {
	return inspectMaskedClassicalKey(raw, "", mask, n, allowSSRF)
}

func mayHaveClassicalMask(raw []byte, mask [4]uint64, n int, allowSSRF bool, absent classicalPlan) (classicalPlan, uint32) {
	if n < 6 {
		return 0, 0
	}
	has := func(c byte) bool { return mask[c>>6]&(uint64(1)<<(c&63)) != 0 }
	foldedAlpha := mask[1] | ((mask[1] & (uint64(0x3ffffff) << 1)) << 32)
	var plan classicalPlan
	const digitBits = uint64(0x3ff) << '0'
	b0, b1 := raw[0], raw[1]
	if (b0 == 0xac && b1 == 0xed) || (b0 == 0x80 && b1 >= 1 && b1 <= 5) ||
		(b0 == 0x1f && b1 == 0x8b) || (b0 == 0x04 && b1 == 0x08) ||
		(b0 == 0x00 && b1 == 0x01) || (b0 == 0xff && b1 == 0x01) ||
		((b0 == 'H' || b0 == 'c') && (b1 == 0x01 || b1 == 0x02)) ||
		(b0 == 'M' && b1 == 't' && raw[2] == 0x00) ||
		hasRFC1950ZlibHeader(raw) ||
		(has('\n') && has('.') && (b0 == 'c' || b0 == '(' || b0 == 'i')) ||
		(n >= 28 && (((b0 == 'G' || has('G')) && has('B') && has('M') && hasPharFooterMarker(raw)) ||
			(has('_') && (n > 32768 || (has(':') && has('"') && mask[0]&digitBits != 0)) && (foldedAlpha&haltCompilerLettersMask) == haltCompilerLettersMask))) {
		plan |= checkBinary
	}
	// The version check is necessary only on an unspaced view.
	hex := streamMarkerPossible(mask)
	if hex && simpleMarkerWindow(mask) {
		hex = n >= 8 && deserHexMagicPlan.Scan(raw[4:min(n, 1024)])&(1<<deserHex0005) != 0
	}
	text, fixedBits := classicalFacts(mask, n, allowSSRF, absent, hex)
	return plan | text, fixedBits
}

// Shared by field observations and standalone documents. A missing
// positional confirmation leaves the whole lexical candidate active.
func streamMarkerPossible(mask [4]uint64) bool {
	has := func(c byte) bool { return maskHas(&mask, c) }
	return (has('a') || has('A')) && (has('c') || has('C')) && (has('e') || has('E')) &&
		(has('d') || has('D')) && has('0') && has('5')
}

func simpleMarkerWindow(mask [4]uint64) bool {
	return mask[0]&(1<<' '|1<<'\t'|1<<'!'|1<<'"'|1<<'<'|1<<':') == 0 &&
		!maskHas(&mask, '\\') && !maskHas(&mask, '{') && !maskHas(&mask, 0xc2)
}

func classicalFacts(mask [4]uint64, n int, allowSSRF bool, absent classicalPlan, hex bool) (classicalPlan, uint32) {
	has := func(c byte) bool { return maskHas(&mask, c) }
	foldedAlpha := mask[1] | ((mask[1] & (uint64(0x3ffffff) << 1)) << 32)
	const digitBits = uint64(0x3ff) << '0'
	var plan classicalPlan
	var fixedBits uint32
	if n >= 12 && absent&checkEncoded == 0 {
		var b64Plan classicalPlan
		if mask[1]&0x7fffffe != 0 {
			b64Plan, fixedBits = possibleEncodedPrefixMask(mask)
			plan |= b64Plan
		}
		if has('%') && (b64Plan != 0 || possiblePercentDirectDeser(mask, foldedAlpha)) {
			plan |= checkPercentEncoded
		}
	}
	// Only direct objects require the compiled prefixes. XML may join
	// tokens across comments, Jackson allows whitespace after '[', and
	// escape decoding may introduce an entirely new object or key.
	stream := hex || has('@') && has(':') && has('r') && has('O') && has('0')
	canStructure := absent&checkStructure == 0 || has('<') || has('[') || has('\\') || stream
	if canStructure && (stream || (has('<') && (has('.') || has('-') || has('j') || has('J'))) ||
		(has('!') && (has('.') || has('/'))) ||
		(has('\\') && (has('u') || has('U') || has('x') || has('X') || (has('n') && has('.')) || (has('"') && mayHaveQuoteEscapedStructure(mask)))) ||
		(has('"') && (has('@') || has('$') || (has('_') && has(':') && ((mask[1]&protoLower) == protoLower || (has('t') && has('y')))) || (has('[') && has('.') && has(',')) ||
			(has(':') && (mask[0]&digitBits != 0) && (has('O') || has('o') || has('C') || has('c'))) || (has('c') && has('p')))) ||
		(has('.') && (has('"') || has(':') || has('{') || has('<')) && (foldedAlpha&invokerCommonLetters) == invokerCommonLetters &&
			((foldedAlpha&invokerVKM) == invokerVKM || (foldedAlpha&instUCYS) == instUCYS))) {
		plan |= checkStructure
	}
	if absent&checkExpression == 0 && ((has('{') && (has('\\') || has('+') || has('~'))) ||
		(has('%') && has('7') && (has('5') || has('2') || has('+') || has('~')))) {
		plan |= checkExpression
	}
	if (absent&checkMarkupAuth == 0 || (has('<') && has('!')) || (has('c') && has('l') && has('.'))) &&
		(has('<') && (has(':') || has('!')) ||
			has(')') && has('(') && has('=') && (has('*') || has('|') || has('&')) ||
			has('J') && has('e') && has('y') && has('.') ||
			has('c') && has('l') && has('s') && has('.')) {
		plan |= checkMarkupAuth
	}
	if allowSSRF && absent&checkAuthority == 0 {
		const (
			ssrfM0Meta = digitBits | (uint64(1) << '#') | (uint64(1) << '%')
			ssrfM1Meta = (uint64(1) << ('@' - 64)) | (uint64(1) << ('[' - 64)) | (uint64(1) << ('\\' - 64))
			mMe        = (uint64(1) << ('m' - 64)) | (uint64(1) << ('e' - 64))
			mK8s       = (uint64(1) << ('k' - 64)) | (uint64(1) << ('v' - 64)) | (uint64(1) << ('s' - 64)) | (uint64(1) << ('c' - 64))
			mGcp       = (uint64(1) << ('m' - 64)) | (uint64(1) << ('g' - 64)) | (uint64(1) << ('l' - 64))
			mInst      = (uint64(1) << ('n' - 64)) | (uint64(1) << ('s' - 64)) | (uint64(1) << ('d' - 64)) | (uint64(1) << ('t' - 64))
		)
		hasSSRFHostSignal := mask[0]&ssrfM0Meta != 0 || mask[1]&ssrfM1Meta != 0 || (mask[2]|mask[3]) != 0 ||
			(has('.') && ((foldedAlpha&mMe) == mMe || (foldedAlpha&mK8s) == mK8s || (foldedAlpha&mGcp) == mGcp)) ||
			(has('-') && (foldedAlpha&mInst) == mInst)
		if hasSSRFHostSignal && ((has(':') && has('/')) || (has('%') && has('3') && has('2'))) {
			plan |= checkAuthority
		}
	}
	return plan, fixedBits
}

func inspectMaskedClassicalKey(raw []byte, keyName string, mask [4]uint64, n int, allowSSRF bool) (classicalInspectMatch, bool) {
	return inspectClassicalView(raw, keyName, mask, n, allowSSRF, 0)
}

// absent carries proofs for a complete, already scanned view. Keep the
// general path for different windows and for key-specific policies.
func inspectClassicalView(raw []byte, keyName string, mask [4]uint64, n int, allowSSRF bool, absent classicalPlan) (classicalInspectMatch, bool) {
	return literalEvidence{}.classicalView(raw, bindingOf(keyName), mask, n, allowSSRF, absent, nil)
}

func (facts literalEvidence) classicalView(raw []byte, key bindingRole, mask [4]uint64, n int, allowSSRF bool, absent classicalPlan, wire *fieldProjections) (classicalInspectMatch, bool) {
	if len(raw) != n {
		wire = nil
	}
	if key&bindingPrototype != 0 {
		return classicalInspectMatch{
			family: ClassDeserialization, behavior: clsBehDeser,
			chain: "prototype_pollution_path", isThreat: true,
		}, true
	}
	if key&bindingType != 0 {
		return facts.classicalPlanFixed(raw, key, allowSSRF, checkAll, allEncodedPrefixBits, mask, len(raw) == n, true, wire)
	}
	if len(raw) != n {
		return inspectDeserializationAndClassical(raw, "", allowSSRF)
	}
	return facts.projectClassical(raw, mask, allowSSRF, absent, wire)
}

func inspectClassicalField(raw []byte, mask [4]uint64, allowSSRF bool, absent classicalPlan) (classicalInspectMatch, bool) {
	return literalEvidence{}.classicalField(raw, mask, allowSSRF, absent)
}

func (facts literalEvidence) classicalField(raw []byte, mask [4]uint64, allowSSRF bool, absent classicalPlan) (classicalInspectMatch, bool) {
	return facts.projectClassical(raw, mask, allowSSRF, absent, nil)
}

func (facts literalEvidence) projectClassical(raw []byte, mask [4]uint64, allowSSRF bool, absent classicalPlan, views *fieldProjections) (classicalInspectMatch, bool) {
	n := len(raw)
	if n < 6 {
		return classicalInspectMatch{}, false
	}
	plan, fixedBits := mayHaveClassicalMask(raw, mask, n, allowSSRF, absent)
	if plan == 0 && !mayHaveRuntimeFactory(mask, n) {
		return classicalInspectMatch{}, false
	}
	return facts.classicalPlanFixed(raw, 0, allowSSRF, plan, fixedBits, mask, true, absent&checkStructure == 0, views)
}

var b64DynamicPrefixes = fieldplan.EncodedRanges()

// Prefix pairs are derived from the same table as the byte matcher.
var encodedPrefixes = func() (pairs [][2]byte) {
	for _, p := range b64FixedPrefixes {
		pair := [2]byte{p[0], p[1]}
		seen := false
		for _, a := range pairs {
			if pair == a {
				seen = true
				break
			}
		}
		if !seen {
			pairs = append(pairs, pair)
		}
	}
	for _, p := range b64DynamicPrefixes {
		pairs = append(pairs, [2]byte{p.First, p.Second})
	}
	return pairs
}()

const (
	dynPrefixShift              = len(b64FixedPrefixes)
	allFixedPrefixBits   uint32 = (1 << dynPrefixShift) - 1
	allDynPrefixBits     uint32 = 0x3f << dynPrefixShift
	allEncodedPrefixBits uint32 = allFixedPrefixBits | allDynPrefixBits
)

func possiblePercentDirectDeser(mask [4]uint64, foldedAlpha uint64) bool {
	// Percent-encoded binary magic (%00, %04, %1f, %78, %80, %ac, %ff), %2FwEP/%2FwEW,
	// or percent-encoded ASCII Base64 characters (%30..%39, %41..%5A, %61..%7A).
	m0 := mask[0]
	const b0, b1, b2, b3, b4, b5, b6, b7, b8 = uint64(1) << '0', uint64(1) << '1', uint64(1) << '2', uint64(1) << '3', uint64(1) << '4', uint64(1) << '5', uint64(1) << '6', uint64(1) << '7', uint64(1) << '8'
	const ba, bc, bf = uint64(1) << ('a' - 64), uint64(1) << ('c' - 64), uint64(1) << ('f' - 64)
	if (m0&b0 != 0) || (m0&(b3|b4|b5|b6|b7) != 0) ||
		(m0&b1 != 0 && foldedAlpha&bf != 0) ||
		(m0&b2 != 0 && foldedAlpha&bf != 0 && mask[1]&(uint64(1)<<('w'-64)) != 0 && mask[1]&(uint64(1)<<('E'-64)) != 0) ||
		(m0&(b7|b8) == (b7 | b8)) ||
		(foldedAlpha&(ba|bc) == (ba | bc)) || (foldedAlpha&bf != 0) {
		return true
	}
	return false
}

func possibleEncodedPrefixMask(mask [4]uint64) (classicalPlan, uint32) {
	m0, m1 := mask[0], mask[1]
	var plan classicalPlan
	var dynBits uint32
	// Dynamic 3-byte prefixes (only valid at offset <= 4096): gA[E-X], BA[g-j], eA[E-H], eF[4-7], eJ[w-z], eN[o-r]
	if m1&(uint64(1)<<('A'-64)) != 0 {
		if m1&(uint64(1)<<('g'-64)) != 0 && m1&(uint64(0xfffff)<<('E'-64)) != 0 {
			dynBits |= 1 << (dynPrefixShift + 0)
		}
		if m1&(uint64(1)<<('B'-64)) != 0 && m1&(uint64(0xf)<<('g'-64)) != 0 {
			dynBits |= 1 << (dynPrefixShift + 1)
		}
	}
	if m1&(uint64(1)<<('e'-64)) != 0 {
		if m1&(uint64(1)<<('A'-64)) != 0 && m1&(uint64(0xf)<<('E'-64)) != 0 {
			dynBits |= 1 << (dynPrefixShift + 2)
		}
		if m1&(uint64(1)<<('F'-64)) != 0 && m0&(uint64(0xf)<<'4') != 0 {
			dynBits |= 1 << (dynPrefixShift + 3)
		}
		if m1&(uint64(1)<<('J'-64)) != 0 && m1&(uint64(0xf)<<('w'-64)) != 0 {
			dynBits |= 1 << (dynPrefixShift + 4)
		}
		if m1&(uint64(1)<<('N'-64)) != 0 && m1&(uint64(0xf)<<('o'-64)) != 0 {
			dynBits |= 1 << (dynPrefixShift + 5)
		}
	}
	if dynBits != 0 {
		plan |= checkBase64Dynamic
	}
	const (
		mH4sI   = uint64(1)<<('H'-64) | uint64(1)<<('s'-64) | uint64(1)<<('I'-64)
		mrO0AB  = uint64(1)<<('r'-64) | uint64(1)<<('O'-64) | uint64(1)<<('A'-64) | uint64(1)<<('B'-64)
		mclO0AB = uint64(1)<<('c'-64) | uint64(1)<<('l'-64) | uint64(1)<<('O'-64) | uint64(1)<<('A'-64) | uint64(1)<<('B'-64)
		mAAED   = uint64(1)<<('A'-64) | uint64(1)<<('E'-64) | uint64(1)<<('D'-64)
		mwE     = uint64(1)<<('w'-64) | uint64(1)<<('E'-64)
		mPW     = uint64(1)<<('P'-64) | uint64(1)<<('W'-64)
		mKG     = uint64(1)<<('K'-64) | uint64(1)<<('G'-64)
		mlv     = uint64(1)<<('l'-64) | uint64(1)<<('v'-64)
		mHByb   = uint64(1)<<('H'-64) | uint64(1)<<('B'-64) | uint64(1)<<('y'-64) | uint64(1)<<('b'-64) | uint64(1)<<('R'-64) | uint64(1)<<('v'-64)
		maW520  = uint64(1)<<'5' | uint64(1)<<'2' | uint64(1)<<'9'
		maW521  = uint64(1)<<('a'-64) | uint64(1)<<('W'-64) | uint64(1)<<('b'-64) | uint64(1)<<('t'-64) | uint64(1)<<('l'-64) |
			uint64(1)<<('c'-64) | uint64(1)<<('n'-64) | uint64(1)<<('R'-64) | uint64(1)<<('y'-64) | uint64(1)<<('Y'-64) |
			uint64(1)<<('z'-64) | uint64(1)<<('Z'-64) | uint64(1)<<('m'-64) | uint64(1)<<('V'-64)
	)
	var fixedBits uint32
	if m0&(uint64(1)<<'4') != 0 && (m1&mH4sI) == mH4sI {
		fixedBits |= 1 << 0
	}
	if m0&(uint64(1)<<'0') != 0 && (m1&mrO0AB) == mrO0AB {
		fixedBits |= 1 << 1
		if (m1 & mclO0AB) == mclO0AB {
			fixedBits |= 1 << 2
		}
	}
	// .NET BinaryFormatter 00 01 00 00 00 FF FF FF FF 01 encodes byte 5 (0xFF) as '/', '_', or '%2F'.
	if (m1&mAAED) == mAAED && (m0&(uint64(1)<<'/'|uint64(1)<<'%') != 0 || m1&(uint64(1)<<('_'-64)) != 0) {
		fixedBits |= 1 << 3
	}
	if m0&(uint64(1)<<'/') != 0 && (m1&mwE) == mwE {
		if m1&(uint64(1)<<('P'-64)) != 0 {
			fixedBits |= 1 << 4
		}
		if m1&(uint64(1)<<('W'-64)) != 0 {
			fixedBits |= 1 << 5
		}
	}
	if m1&(uint64(1)<<('Y'-64)) != 0 {
		const b1, b2, b3, b9 = uint64(1) << '1', uint64(1) << '2', uint64(1) << '3', uint64(1) << '9'
		if (m0 & (b2 | b9)) == (b2 | b9) {
			if m1&(uint64(1)<<('z'-64)) != 0 {
				fixedBits |= 1 << 6
			}
			if m1&(uint64(1)<<('w'-64)) != 0 {
				fixedBits |= 1 << 11
			}
		}
		if m0&b3 != 0 {
			if (m1 & (uint64(1)<<('B'-64) | uint64(1)<<('v'-64))) == (uint64(1)<<('B'-64) | uint64(1)<<('v'-64)) {
				fixedBits |= 1 << 7
			}
			if m0&b1 != 0 && m1&(uint64(1)<<('N'-64)) != 0 {
				fixedBits |= 1 << 8
			}
			if (m1 & (uint64(1)<<('V'-64) | uint64(1)<<('y'-64))) == (uint64(1)<<('V'-64) | uint64(1)<<('y'-64)) {
				fixedBits |= 1 << 12
			}
		}
		if (m0&(b2|b1)) == (b2|b1) && m1&(uint64(1)<<('J'-64)) != 0 {
			fixedBits |= 1 << 9
		}
		if (m0&(b1|b9)) == (b1|b9) && m1&(uint64(1)<<('f'-64)) != 0 {
			fixedBits |= 1 << 10
		}
		if (m0&(b1|b9)) == (b1|b9) && m1&(uint64(1)<<('v'-64)) != 0 {
			fixedBits |= 1 << 18
		}
	}
	if (m1 & mKG) == mKG {
		if m1&(uint64(1)<<('w'-64)) != 0 {
			if m1&(uint64(1)<<('R'-64)) != 0 {
				fixedBits |= 1 << 13
			}
			if m1&(uint64(1)<<('x'-64)) != 0 {
				fixedBits |= 1 << 14
			}
		}
		if (m1 & mlv) == mlv {
			fixedBits |= 1 << 15
		}
	}
	if m0&(uint64(1)<<'3') != 0 && (m1&mHByb) == mHByb {
		fixedBits |= 1 << 16
	}
	if (m0&maW520) == maW520 && (m1&maW521) == maW521 {
		fixedBits |= 1 << 17
	}
	if fixedBits != 0 {
		plan |= checkBase64Fixed
	}
	return plan, fixedBits | dynBits
}

// inspectDeserializationAndClassical runs fast zero-false-positive structural state machines:
//   - Two-tier serialization classification: sets cm.serialized for ANY verified serialized stream,
//     and sets cm.isThreat = true ONLY when dangerous gadget/JNDI/JDBC/RMI/proxy/execution sinks exist;
//   - Multi-layer URL -> Base64/URL-Base64 -> Gzip/Zlib stream peeling (8 KiB bounded inflate);
//   - Polymorphic JSON/XML/YAML (@type, @class, ["pkg.Class", {...}], $type, XMLDecoder, XStream, !!yaml);
//   - PHP arbitrary-length O:N:"Class": / C:N:"Class": POP chains + Phar polyglot archives;
//   - Deep nested prototype pollution (__proto__ / constructor.prototype);
//   - Escaped & quote-concatenated SSTI / EL / OGNL / SpEL / Jinja2 / Twig expressions;
//   - XInclude XXE (<xi:include), Server-Side Includes (<!--#exec), XSLT runtime gadgets,
//     JWT header tampering (alg:none / jku / x5u / traversal kid), LDAP filter breakouts (*)(...);
//   - SSRF multi-parser URL authority differentials (@, #@, \@, all-base obfuscated IP, nip.io/k8s).
func inspectDeserializationAndClassical(raw []byte, keyName string, allowSSRF bool) (classicalInspectMatch, bool) {
	return inspectClassicalPlan(raw, keyName, allowSSRF, checkAll)
}

func inspectClassicalPlan(raw []byte, keyName string, allowSSRF bool, plan classicalPlan) (classicalInspectMatch, bool) {
	return inspectClassicalPlanMasked(raw, keyName, allowSSRF, plan, [4]uint64{}, false)
}

func inspectClassicalPlanMasked(raw []byte, keyName string, allowSSRF bool, plan classicalPlan, mask [4]uint64, hasMask bool) (classicalInspectMatch, bool) {
	var prefixBits uint32
	if plan&checkBase64Fixed != 0 {
		prefixBits |= allFixedPrefixBits
	}
	if plan&checkBase64Dynamic != 0 {
		prefixBits |= allDynPrefixBits
	}
	return inspectClassicalPlanMaskedFixed(raw, keyName, allowSSRF, plan, prefixBits, mask, hasMask, true)
}

func inspectClassicalPlanMaskedFixed(raw []byte, keyName string, allowSSRF bool, plan classicalPlan, fixedBits uint32, mask [4]uint64, hasMask, directObject bool) (classicalInspectMatch, bool) {
	return literalEvidence{}.classicalPlanFixed(raw, bindingOf(keyName), allowSSRF, plan, fixedBits, mask, hasMask, directObject, nil)
}

func (facts literalEvidence) classicalPlanFixed(raw []byte, key bindingRole, allowSSRF bool, plan classicalPlan, fixedBits uint32, mask [4]uint64, hasMask, directObject bool, views *fieldProjections) (classicalInspectMatch, bool) {
	if len(raw) == 0 {
		return classicalInspectMatch{}, false
	}
	has := func(c byte) bool { return !hasMask || mask[c>>6]&(uint64(1)<<(c&63)) != 0 }

	// 0. Check key name itself for deep bracket/dot prototype pollution
	if key&bindingPrototype != 0 {
		return classicalInspectMatch{
			family: ClassDeserialization, behavior: clsBehDeser,
			chain: "prototype_pollution_path", isThreat: true,
		}, true
	}

	sample := raw
	if len(sample) > 32768 {
		sample = sample[:32768]
		views = nil
	}

	var accSer SerializedContentFlags
	var accState serializationState

	// 0b. Dissected JSON leaf key "@type" / "@class" / "$type" where raw is the extracted class value
	if key&bindingType != 0 {
		val := trimASCIISpaceBytes(sample)
		if len(val) >= 2 && (val[0] == '"' || val[0] == '\'') && val[len(val)-1] == val[0] {
			val = val[1 : len(val)-1]
		}
		if key&bindingDollar != 0 && bytes.IndexByte(val, '.') > 0 && bytes.IndexByte(val, ',') > 0 {
			accSer |= SerializedDotNet
			if hasDangerousDotNetGadget(val) {
				return classicalInspectMatch{
					family: ClassDeserialization, behavior: clsBehDeser,
					chain: "dotnet_json_net_type_gadget", serialized: accSer,
					serialState: serialStateConfirmedThreat, isThreat: true,
				}, true
			}
			accState = mergeSerializationState(accState, classifyBenignDotNetTypeSpec(val))
		} else if isValidJavaFQCN(val) {
			accSer |= SerializedJavaJSONPoly
			if isDangerousJavaPolymorphicSink(val, val) {
				return classicalInspectMatch{
					family: ClassDeserialization, behavior: clsBehDeser,
					chain: "java_json_polymorphic_key_gadget", serialized: accSer,
					serialState: serialStateConfirmedThreat, isThreat: true,
				}, true
			}
			accState = mergeSerializationState(accState, classifyJavaClassBenignTrust(val))
		}
	}

	// A qualified transformer or factory used as a complete scalar
	// is different from a package name occurring in source or a log.
	if len(sample) >= 16 && len(sample) <= 128 && has('.') && (has('r') || has('R') || has('o') || has('O')) &&
		(!hasMask || bytes.IndexByte(sample, '.') > 0) && runtimeFactoryRef(sample) {
		return classicalInspectMatch{
			family: ClassDeserialization, behavior: clsBehDeser,
			chain: "runtime_factory_reference", serialState: serialStateConfirmedThreat, isThreat: true,
		}, true
	}
	// 1. Direct binary, compressed binary/text, & Phar polyglot deserialization check
	if plan&checkBinary != 0 {
		if ser, chain, st := facts.matchBinaryOrArchiveDeserState(sample, raw); ser != 0 || st == serialStateConfirmedThreat {
			accSer |= ser
			accState = mergeSerializationState(accState, st)
			if st == serialStateConfirmedThreat {
				return classicalInspectMatch{
					family: ClassDeserialization, behavior: clsBehDeser,
					chain: chain, serialized: accSer, serialState: serialStateConfirmedThreat, isThreat: true,
				}, true
			}
		}
	}
	// Only the archive consumer above queries the full track. No shorter
	// sample may inherit the other consumers' whole-field observations.
	if len(sample) != len(raw) {
		facts = literalEvidence{}
	}
	// 2. Peel URL -> Base64/URL-Base64 -> Gzip/Zlib head (Shiro/ViewState/Spring/Celery/Rails)
	if plan&checkEncoded != 0 {
		if ser, chain, st := views.encodedDeserialization(sample, plan, fixedBits); ser != 0 || st == serialStateConfirmedThreat {
			accSer |= ser
			accState = mergeSerializationState(accState, st)
			if st == serialStateConfirmedThreat {
				return classicalInspectMatch{
					family: ClassDeserialization, behavior: clsBehDeser,
					chain: chain, serialized: accSer, serialState: serialStateConfirmedThreat, isThreat: true,
				}, true
			}
		}
	}
	// 3. Text/Structured Deserialization: PHP POP, Jackson @class / 2-tuple, Fastjson @type,
	//    .NET $type, XMLDecoder / XStream / SnakeYAML, Prototype Pollution, Hex Java Stream
	if plan&checkStructure != 0 {
		if ser, chain, st := facts.octets.matchTextualTrack(sample, mask, hasMask, directObject); ser != 0 || st == serialStateConfirmedThreat {
			accSer |= ser
			accState = mergeSerializationState(accState, st)
			if st == serialStateConfirmedThreat {
				return classicalInspectMatch{
					family: ClassDeserialization, behavior: clsBehDeser,
					chain: chain, serialized: accSer, serialState: serialStateConfirmedThreat, isThreat: true,
				}, true
			}
		}
	}
	// 4. Escaped & Quote-Concatenated SSTI / EL / OGNL / SpEL / Jinja2 / Twig expressions
	if plan&checkExpression != 0 && (has('{') || (has('%') && has('7') && (has('b') || has('B')))) &&
		(hasMask || bytes.IndexByte(sample, '{') >= 0 || bytes.IndexByte(sample, '%') >= 0) {
		if chain, ok := matchEscapedExpressionInjection(sample); ok {
			return classicalInspectMatch{
				family: ClassSSTI, behavior: clsBehTemplate,
				chain: chain, serialized: accSer, serialState: accState, isThreat: true,
			}, true
		}
	}
	// 5. Classical XML/Markup/Auth/Directory Gaps: XInclude XXE, SSI, XSLT, JWT tamper, LDAPi
	var m classicalInspectMatch
	if plan&checkMarkupAuth != 0 {
		var ok bool
		m, ok = facts.classicalMarkup(sample, allowSSRF, mask, hasMask)
		if ok {
			m.serialized |= accSer
			m.serialState = mergeSerializationState(m.serialState, accState)
			return m, true
		}
	}
	// 6. SSRF Multi-Parser URL Authority Differential
	if allowSSRF && plan&checkAuthority != 0 {
		if chain, ok := matchSSRFDifferentialMasked(sample, mask, hasMask); ok {
			return classicalInspectMatch{
				family: ClassSSRF, behavior: clsBehSSRF,
				chain: chain, serialized: accSer, serialState: accState, isThreat: true,
			}, true
		}
	}

	m.serialized = accSer
	m.serialState = accState
	return m, false
}

// Both qualified prefixes contain u, t, r, e, n, m. Every accepted
// class ends with Transformer or Factory, which also requires f, o, a.
// The shortest form is runtime.CloneTransformer, even before trimming.
func mayHaveRuntimeFactory(mask [4]uint64, n int) bool {
	const common = 1<<('r'-64) | 1<<('e'-64) | 1<<('n'-64) | 1<<('m'-64) |
		1<<('u'-64) | 1<<('t'-64) | 1<<('f'-64) | 1<<('o'-64) | 1<<('a'-64)
	return n >= len("runtime.CloneTransformer") && n <= 128 && mask[0]&(1<<'.') != 0 && (mask[1]|(mask[1]<<32))&common == common
}

func runtimeFactoryRef(s []byte) bool {
	s = trimASCIISpaceBytes(s)
	if !hasPrefixFoldASCII(s, "runtime.") && !hasPrefixFoldASCII(s, "org.apache.commons.collections.functors.") && !hasPrefixFoldASCII(s, "org.apache.commons.collections4.functors.") {
		return false
	}
	_, cls, ok := bytes.Cut(s, []byte("."))
	if !ok {
		return false
	}
	if !hasPrefixFoldASCII(s, "runtime.") {
		cls = s[bytes.LastIndexByte(s, '.')+1:]
	}
	for _, name := range [...]string{"invokertransformer", "instantiatetransformer", "clonetransformer", "prototypetransformer", "prototypeclonefactory", "prototypeserializationfactory", "instantiatefactory", "chainedtransformer", "constanttransformer"} {
		if eqFoldASCII(cls, name) {
			return true
		}
	}
	return false
}

// The field projection and the archive verifier both require these
// exact four bytes at the end. A marker by itself is not an archive.
func hasPharFooterMarker(b []byte) bool {
	const marker = "GBMB"
	return len(b) >= len(marker) && string(b[len(b)-len(marker):]) == marker
}

// hasPharPolyglotArchive detects PHP Phar polyglot files (e.g. valid PNG/JPEG/GIF containing
// __HALT_COMPILER() stub or a valid Phar GBMB binary footer manifest + serialized PHP object).
func hasPharPolyglotArchive(full []byte) bool {
	return literalEvidence{}.hasPharPolyglotArchive(full)
}

func (facts literalEvidence) hasPharPolyglotArchive(full []byte) bool {
	if len(full) < 28 {
		return false
	}
	markers := facts.archiveMarkers(full)
	if len(full) >= 32 && hasPharFooterMarker(full) {
		flags := binary.LittleEndian.Uint32(full[len(full)-8 : len(full)-4])
		if flags >= 1 && flags <= 0x0010 {
			tail := full[max(0, len(full)-archiveFooterSpan):]
			if markers.footer || hasAnyPHPSerializedObject(tail) {
				return true
			}
		}
	}
	if markers.head && hasAnyPHPSerializedObject(full[:min(len(full), 32768)]) {
		return true
	}
	return markers.tail && hasAnyPHPSerializedObject(full[len(full)-archiveEdgeSpan:])
}

func hasRFC1950ZlibHeader(b []byte) bool {
	if len(b) < 2 {
		return false
	}
	// RFC 1950 CMF/FLG: CM == 8 (deflate), CINFO <= 7 (<=32K window), FDICT == 0, (CMF*256 + FLG) % 31 == 0.
	// If a 3rd byte is present, RFC 1951 deflate block type BTYPE (bits 1..2) cannot be 3 (reserved).
	// Also require at least 8 bytes when checking a standalone stream (2B header + >=2B block + 4B Adler32),
	// or if BTYPE == 0 (stored block) and 7 bytes exist, LEN ^ ^NLEN == 0xffff.
	cmf, flg := b[0], b[1]
	if (cmf&0x0f) != 8 || (cmf>>4) > 7 || cmf < 0x28 || flg&0x20 != 0 || ((uint16(cmf)<<8)|uint16(flg))%31 != 0 {
		return false
	}
	if len(b) >= 3 {
		btype := (b[2] >> 1) & 3
		if btype == 3 {
			return false
		}
		if btype == 0 && len(b) >= 7 {
			bLen := binary.LittleEndian.Uint16(b[3:5])
			nLen := binary.LittleEndian.Uint16(b[5:7])
			if bLen^nLen != 0xffff {
				return false
			}
		}
	}
	return true
}

type deserArchiveScratch struct {
	src   bytes.Reader
	gz    gzip.Reader
	fl    io.ReadCloser
	inBuf [16384]byte
	out   [8192]byte
}

var deserArchivePool = sync.Pool{New: func() any { return new(deserArchiveScratch) }}

func inspectCompressedDeser(sample []byte, isGzip bool) (SerializedContentFlags, string, serializationState) {
	if !isGzip && len(sample) < 3 {
		return 0, "", serialStateNone
	}
	sc := deserArchivePool.Get().(*deserArchiveScratch)
	inLen := copy(sc.inBuf[:], sample)
	if isGzip {
		sc.src.Reset(sc.inBuf[:inLen])
	} else {
		sc.src.Reset(sc.inBuf[2:inLen])
	}
	defer func() {
		sc.src.Reset(nil)
		deserArchivePool.Put(sc)
	}()

	var reader io.Reader
	prefix := "zlib_"
	if isGzip {
		prefix = "gzip_"
		if err := sc.gz.Reset(&sc.src); err != nil {
			return 0, "", serialStateNone
		}
		sc.gz.Multistream(false)
		reader = &sc.gz
	} else {
		if sc.fl == nil {
			sc.fl = flate.NewReader(&sc.src)
		} else if err := sc.fl.(flate.Resetter).Reset(&sc.src, nil); err != nil {
			return 0, "", serialStateNone
		}
		reader = sc.fl
	}

	total := 0
	var readErr error
	for total < len(sc.out) {
		n, err := reader.Read(sc.out[total:])
		total += n
		if err != nil || n == 0 {
			readErr = err
			break
		}
	}
	closeOK := true
	if isGzip {
		if err := sc.gz.Close(); err != nil {
			closeOK = false
		}
	} else if sc.fl != nil {
		if err := sc.fl.Close(); err != nil {
			closeOK = false
		}
	}
	if total < 6 {
		return 0, "", serialStateNone
	}
	streamComplete := closeOK && (readErr == io.EOF)
	dec := sc.out[:total]
	var ser SerializedContentFlags
	var st serializationState
	if s2, chain, st2 := matchUncompressedBinaryDeserState(dec); s2 != 0 || st2 == serialStateConfirmedThreat {
		ser |= s2
		if st2 == serialStateConfirmedThreat {
			return ser, prefix + chain, serialStateConfirmedThreat
		}
		if !streamComplete && st2 == serialStateVerifiedBenign {
			st2 = serialStateIncomplete
		}
		st = mergeSerializationState(st, st2)
	}
	if s2, chain, st2 := matchTextualDeserializationMaskedState(dec, [4]uint64{}, false); s2 != 0 || st2 == serialStateConfirmedThreat {
		ser |= s2
		if st2 == serialStateConfirmedThreat {
			return ser, prefix + chain, serialStateConfirmedThreat
		}
		if !streamComplete && st2 == serialStateVerifiedBenign {
			st2 = serialStateIncomplete
		}
		st = mergeSerializationState(st, st2)
	}
	return ser, "", st
}

func matchDecodedBinaryDeserState(decoded []byte) (SerializedContentFlags, string, serializationState) {
	if len(decoded) >= 8 && (hasGzipHeader(decoded) || hasRFC1950ZlibHeader(decoded)) {
		return matchBinaryOrArchiveDeserState(decoded, decoded)
	}
	ser, chain, st := matchUncompressedBinaryDeserState(decoded)
	if st != serialStateConfirmedThreat && hasPharPolyglotArchive(decoded) {
		return ser | SerializedPharArchive | SerializedPHPObject, "php_phar_polyglot", serialStateConfirmedThreat
	}
	return ser, chain, st
}

func matchBinaryOrArchiveDeserState(sample, full []byte) (SerializedContentFlags, string, serializationState) {
	return literalEvidence{}.matchBinaryOrArchiveDeserState(sample, full)
}

func (facts literalEvidence) matchBinaryOrArchiveDeserState(sample, full []byte) (SerializedContentFlags, string, serializationState) {
	var ser SerializedContentFlags
	var st serializationState
	if hasGzipHeader(sample) {
		if s2, chain, st2 := inspectCompressedDeser(sample, true); s2 != 0 || st2 == serialStateConfirmedThreat {
			ser |= s2
			st = mergeSerializationState(st, st2)
			if st2 == serialStateConfirmedThreat {
				return ser, chain, serialStateConfirmedThreat
			}
		}
	} else if hasRFC1950ZlibHeader(sample) {
		if s2, chain, st2 := inspectCompressedDeser(sample, false); s2 != 0 || st2 == serialStateConfirmedThreat {
			ser |= s2
			st = mergeSerializationState(st, st2)
			if st2 == serialStateConfirmedThreat {
				return ser, chain, serialStateConfirmedThreat
			}
		}
	}
	if s2, chain, st2 := matchUncompressedBinaryDeserState(sample); s2 != 0 || st2 == serialStateConfirmedThreat {
		ser |= s2
		st = mergeSerializationState(st, st2)
		if st2 == serialStateConfirmedThreat {
			return ser, chain, serialStateConfirmedThreat
		}
	}
	if facts.hasPharPolyglotArchive(full) {
		return ser | SerializedPharArchive | SerializedPHPObject, "php_phar_polyglot", serialStateConfirmedThreat
	}
	return ser, "", st
}

func matchUncompressedBinaryDeser(b []byte) (SerializedContentFlags, string, bool) {
	ser, chain, st := matchUncompressedBinaryDeserState(b)
	return ser, chain, st == serialStateConfirmedThreat
}

var (
	clrNamespacesTerms  = compileTerms("system.", "microsoft.", "pair", "triplet")
	javaNamespacesTerms = compileTerms("com.", "org.", "java.", "javax.", "jakarta.", "sun.")
	javaContainersTerms = compileTerms("java.util.hashmap", "java.util.hashtable", "java.util.hashset")
)

func matchUncompressedBinaryDeserState(b []byte) (SerializedContentFlags, string, serializationState) {
	if len(b) < 6 {
		return 0, "", serialStateNone
	}
	// 1. Java ObjectInputStream: 0xAC 0xED 0x00 0x05 + TC_* tag (0x70..0x7E)
	if b[0] == 0xac && b[1] == 0xed && b[2] == 0x00 && b[3] == 0x05 && b[4] >= 0x70 && b[4] <= 0x7e {
		if hasDangerousJavaStreamGadget(b) {
			return SerializedJavaNative, "java_gadget_serialization_stream", serialStateConfirmedThreat
		}
		return SerializedJavaNative, "", validateJavaNativeStream(b)
	}
	// 2. Python Pickle Protocol 1..5: 0x80 <1..5>
	if b[0] == 0x80 && b[1] >= 1 && b[1] <= 5 {
		if valid, dangerous, complete := classifyPickleBytecodeState(b[2:], false); valid {
			if dangerous {
				return SerializedPythonPickle, "python_pickle_gadget_bytecode", serialStateConfirmedThreat
			}
			if !complete {
				return SerializedPythonPickle, "", serialStateIncomplete
			}
			return SerializedPythonPickle, "", serialStateVerifiedBenign
		}
	}
	// 2b. Python Pickle Protocol 0 (ASCII opcodes: c<module>\n<callable>\n...R. or (dp0 / (i<mod>\n<cls>\n...)
	if (b[0] == 'c' || b[0] == '(' || b[0] == 'i') && len(b) >= 8 {
		if valid, dangerous, complete := classifyPickleBytecodeState(b, true); valid {
			if dangerous {
				return SerializedPythonPickle, "python_pickle_v0_gadget", serialStateConfirmedThreat
			}
			if !complete {
				return SerializedPythonPickle, "", serialStateIncomplete
			}
			return SerializedPythonPickle, "", serialStateVerifiedBenign
		}
	}
	// 3. Ruby Marshal 4.8: 0x04 0x08
	if b[0] == 0x04 && b[1] == 0x08 {
		if valid, dangerous, complete := classifyRubyMarshalStreamState(b[2:]); valid {
			if dangerous {
				return SerializedRubyMarshal, "ruby_marshal_gadget_stream", serialStateConfirmedThreat
			}
			if !complete {
				return SerializedRubyMarshal, "", serialStateIncomplete
			}
			return SerializedRubyMarshal, "", serialStateVerifiedBenign
		}
	}
	// 4. .NET BinaryFormatter SerializationHeaderRecord: 00 01 00 00 00 FF FF FF FF 01 (unconditionally unsafe CA2300 format)
	if len(b) >= 18 && b[0] == 0x00 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00 && b[4] == 0x00 &&
		b[5] == 0xff && b[6] == 0xff && b[7] == 0xff && b[8] == 0xff && b[9] == 0x01 {
		return SerializedDotNet, "dotnet_binary_formatter_gadget", serialStateConfirmedThreat
	}
	// 5. .NET LosFormatter (__VIEWSTATE): 0xFF 0x01
	if b[0] == 0xff && b[1] == 0x01 {
		if hasDangerousDotNetGadget(b) {
			return SerializedDotNet, "dotnet_viewstate_losformatter_gadget", serialStateConfirmedThreat
		}
		if clrNamespacesTerms.ContainsAny(b) {
			if len(b) < 12 {
				return SerializedDotNet, "", serialStateIncomplete
			}
			return SerializedDotNet, "", serialStateVerifiedBenign
		}
	}
	// 6. Caucho Hessian / Hessian 2 RPC & Map/Object Serialization
	if b[0] == 'c' && (b[1] == 0x00 || b[1] == 0x01 || b[1] == 0x02) && len(b) > 12 && (b[2] == 0x00 || b[2] == 0x0c) &&
		containsMIMEFoldASCII(b, "hessian") && containsMIMEFoldASCII(b, "gadget") {
		return SerializedJavaHessian, "java_hessian_gadget_rpc", serialStateConfirmedThreat
	}
	if ((b[0] == 'H' && b[1] == 0x02 && b[2] == 0x00) || (b[0] == 'c' && (b[1] == 0x00 || b[1] == 0x01 || b[1] == 0x02) && (len(b) > 2 && (b[2] == 0x00 || b[2] == 0x0c))) ||
		(b[0] == 'M' && b[1] == 't' && b[2] == 0x00 && b[3] >= 4)) &&
		javaNamespacesTerms.ContainsAny(b) {
		if hasDangerousJavaStreamGadget(b) || isDangerousJavaPolymorphicSink(b, b) ||
			javaContainersTerms.ContainsAny(b) {
			return SerializedJavaHessian, "java_hessian_gadget_rpc", serialStateConfirmedThreat
		}
		if len(b) < 16 || b[len(b)-1] != 'z' && b[len(b)-1] != 'Z' {
			return SerializedJavaHessian, "", serialStateIncomplete
		}
		return SerializedJavaHessian, "", serialStateUnknown
	}
	return 0, "", serialStateNone
}

// validateJavaNativeStream checks JVM ObjectInputStream structural completeness (class name length,
// 8-byte serialVersionUID, legal SC_* classDescFlags, every field descriptor, and TC_ENDBLOCKDATA 0x78
// + superClassDesc) before permitting verified-benign status.
func validateJavaNativeStream(b []byte) serializationState {
	if len(b) < 6 {
		return serialStateIncomplete
	}
	switch b[4] {
	case 0x70: // TC_NULL
		return serialStateVerifiedBenign
	case 0x74: // TC_STRING
		if len(b) < 7 {
			return serialStateIncomplete
		}
		sLen := int(binary.BigEndian.Uint16(b[5:7]))
		if 7+sLen > len(b) {
			return serialStateIncomplete
		}
		return serialStateVerifiedBenign
	case 0x7d: // TC_PROXYCLASSDESC
		return serialStateUnknown
	case 0x73, 0x75, 0x76, 0x7e: // TC_OBJECT, TC_ARRAY, TC_CLASS, TC_ENUM
	default:
		return serialStateUnknown
	}
	if len(b) < 22 {
		return serialStateIncomplete
	}
	if b[5] == 0x7d {
		return serialStateUnknown
	}
	if b[5] != 0x72 {
		return serialStateIncomplete
	}
	nameLen := int(binary.BigEndian.Uint16(b[6:8]))
	if nameLen < 3 || 8+nameLen+13 > len(b) {
		return serialStateIncomplete
	}
	clsName := b[8 : 8+nameLen]
	hasDot := false
	for i := 0; i < len(clsName); i++ {
		c := clsName[i]
		if c == '.' || c == '/' {
			hasDot = true
			continue
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$' || c == '[' || c == ';') {
			return serialStateIncomplete
		}
	}
	if b[4] == 0x73 && (!hasDot || clsName[0] == '[') {
		return serialStateIncomplete
	}
	pos := 8 + nameLen + 8 // skip 8-byte serialVersionUID
	flags := b[pos]
	pos++
	if flags == 0 || (flags&^0x1f) != 0 || (flags&0x06) == 0x06 {
		return serialStateIncomplete
	}
	fieldCount := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if fieldCount > 256 {
		return serialStateIncomplete
	}
	for f := 0; f < fieldCount; f++ {
		if pos+3 > len(b) {
			return serialStateIncomplete
		}
		tcode := b[pos]
		fLen := int(binary.BigEndian.Uint16(b[pos+1 : pos+3]))
		pos += 3
		if fLen == 0 || pos+fLen > len(b) {
			return serialStateIncomplete
		}
		pos += fLen
		switch tcode {
		case 'B', 'C', 'D', 'F', 'I', 'J', 'S', 'Z':
		case 'L', '[':
			if pos >= len(b) {
				return serialStateIncomplete
			}
			switch b[pos] {
			case 0x74: // TC_STRING
				if pos+3 > len(b) {
					return serialStateIncomplete
				}
				sLen := int(binary.BigEndian.Uint16(b[pos+1 : pos+3]))
				if pos+3+sLen > len(b) {
					return serialStateIncomplete
				}
				pos += 3 + sLen
			case 0x71: // TC_REFERENCE
				if pos+5 > len(b) {
					return serialStateIncomplete
				}
				pos += 5
			case 0x7c: // TC_LONGSTRING
				if pos+9 > len(b) {
					return serialStateIncomplete
				}
				sLen := binary.BigEndian.Uint64(b[pos+1 : pos+9])
				if sLen > uint64(len(b)-pos-9) {
					return serialStateIncomplete
				}
				pos += 9 + int(sLen)
			default:
				return serialStateIncomplete
			}
		default:
			return serialStateIncomplete
		}
	}
	// Walk optional classAnnotation items up to mandatory TC_ENDBLOCKDATA (0x78)
	for ann := 0; ann < 8 && pos < len(b) && b[pos] != 0x78; ann++ {
		switch b[pos] {
		case 0x77: // TC_BLOCKDATA
			if pos+2 > len(b) {
				return serialStateIncomplete
			}
			bl := int(b[pos+1])
			if pos+2+bl > len(b) {
				return serialStateIncomplete
			}
			pos += 2 + bl
		case 0x74: // TC_STRING
			if pos+3 > len(b) {
				return serialStateIncomplete
			}
			sl := int(binary.BigEndian.Uint16(b[pos+1 : pos+3]))
			if pos+3+sl > len(b) {
				return serialStateIncomplete
			}
			pos += 3 + sl
		default:
			return serialStateIncomplete
		}
	}
	if pos+1 >= len(b) || b[pos] != 0x78 || (b[pos+1] != 0x70 && b[pos+1] != 0x71 && b[pos+1] != 0x72) {
		return serialStateIncomplete
	}
	// JVM Serialization Spec §6.4: SC_WRITE_METHOD (0x01) or SC_EXTERNALIZABLE (0x04)
	// invokes custom readObject()/readExternal() on trailing TC_BLOCKDATA / nested TC_OBJECT
	// bytes after superClassDesc (e.g. HashSet/ArrayList/HashMap readObject).
	if flags&(0x01|0x04) != 0 && b[pos+1] == 0x70 && pos+2 < len(b) {
		return serialStateUnknown
	}
	return classifyJavaClassBenignTrust(clsName)
}

func classifyJavaClassBenignTrust(clsName []byte) serializationState {
	if eqFoldASCII(clsName, "java.util.PriorityQueue") ||
		eqFoldASCII(clsName, "java.lang.Class") ||
		eqFoldASCII(clsName, "java.lang.Thread") ||
		eqFoldASCII(clsName, "java.lang.System") {
		return serialStateUnknown
	}
	for _, pfx := range [...]string{
		"sun.", "com.sun.", "jdk.", "javax.management.", "javax.naming.", "javax.script.",
		"javax.xml.transform.", "java.rmi.", "java.security.", "java.lang.reflect.", "java.lang.invoke.",
		"org.apache.shiro.crypto.", "org.apache.shiro.auth", "org.springframework.aop.",
		"org.springframework.beans.", "org.springframework.context.", "org.springframework.expression.",
		"weblogic.", "jboss.", "org.jboss.", "bsh.", "ognl.", "freemarker.", "org.apache.velocity.",
	} {
		if hasPrefixFoldASCII(clsName, pfx) {
			return serialStateUnknown
		}
	}
	return serialStateVerifiedBenign
}

var clrSystemTypesTerms = compileTerms(
	"system.diagnostics.", "system.reflection.", "system.codedom.", "system.workflow.",
	"system.activities.", "system.configuration.", "system.management.", "microsoft.visualbasic.",
)

func classifyBenignDotNetTypeSpec(typeSpec []byte) serializationState {
	if clrSystemTypesTerms.ContainsAny(typeSpec) {
		return serialStateUnknown
	}
	return serialStateVerifiedBenign
}

var javaStreamGadgetsTerms = compileTerms(
	"functors", "transformer", "instantiatefactory", "prototypeclonefactory", "lazymap",
	"tiedmapentry", "defaultedmap", "dualbidimap", "transformedmap", "beancomparator",
	"transformingcomparator", "templatesimpl", "abstracttranslet", "translet",
	"annotationinvocationhandler", "invocationhandler", "jdkdynamicaopproxy", "advisedsupport",
	"hotswappabletargetsource", "targetsource", "objectfactorydelegating", "autowireutils",
	"jtatransactionmanager", "abstractplatformtransactionmanager", "usertransaction",
	"badattributevalueexpexception", "signedobject", "marshalledobject", "rmiconnector",
	"jmxserviceurl", "unicastref", "liveref", "remoteobject", "rowset", "jndi", "initialcontext",
	"javax.naming.", "c3p0", "mchange.v2", "poolbackeddatasource", "drivermanagerdatasource",
	"codehaus.groovy", "apache.groovy", "methodclosure", "convertedclosure", "expando", "bcel",
	"bsh.", "beanshell", "mozilla.javascript", "rhino", "javassist", "bytebuddy", "aspectj",
	"storeablecachingmap", "diskfileitem", "deferredfileoutputstream", "fileupload",
	"processbuilder", "java.lang.runtime", "eventlistenerlist", "undomanager", "uidefaults",
	"swinglazyvalue", "hibernate.engine", "hibernate.tuple", "typedvalue", "pojonode",
	"basejsonnode", "rome.", "syndfeed", "clojure.", "vaadin.", "wicket.", "myfaces.",
	"click.control", "jython", "python.core", "scala.sys.process", "ldap://", "ldaps://",
	"rmi://", "iiop://", "jdbc:",
)

// hasDangerousJavaStreamGadget checks a Java 0xACED0005 or Hessian stream for gadget,
// reflection, dynamic-proxy, JNDI, RMI, JDBC, scripting, bytecode, comparator, or file-sink descriptors.
// Pure benign containers (LinkedHashMap, ConcurrentHashMap, TreeMap, GregorianCalendar,
// SimplePrincipalCollection, LRUMap, JobDataMap, LoggerContextVO, MutablePropertyValues, Pair, Msg) return false.
func hasDangerousJavaStreamGadget(b []byte) bool {
	if javaStreamGadgetsTerms.ContainsAny(b) {
		return true
	}
	// URLDNS gadget chain: java.net.URL inside HashMap / Hashtable / HashSet (distinct from benign java.net.URI)
	if deserURLDNSPlan.Scan(b) == (1<<deserURLDNSURL)|(1<<deserURLDNSMap) {
		return true
	}
	return false
}

var clrGadgetsTerms = compileTerms(
	"objectdataprovider", "typeconfusedelegate", "activitysurrogateselector", "windowsidentity",
	"claimsprincipal", "windowsprincipal", "sessionsecuritytoken", "formattingrunproperties",
	"textformattingrunproperties", " assemblyinstaller", "system.configuration.install",
	"diagnostics.process", "cmd.exe", "powershell", "expandedwrapper", "filesystemutils",
	"gettersettingspropertyvalue", "psobject", "system.management.automation", "losformatter",
	"binaryformatter", "soapformatter", "objectstateformatter", "roleprincipal", " tempdata",
	"system.data.dataset", "system.io.fileinfo", "crossappdomaindelegate", "system.design.parser",
)

func hasDangerousDotNetGadget(b []byte) bool {
	return clrGadgetsTerms.ContainsAny(b)
}

func classifyPickleBytecodeState(ops []byte, isProto0 bool) (valid bool, dangerous bool, complete bool) {
	return classifyPickleStream(ops, isProto0, false)
}

var (
	pickleCallTargetsTerms   = compileTerms("os.system", "posix.system", "subprocess.popen", "builtins.eval", "builtins.exec")
	pickleGlobalModulesTerms = compileTerms(
		"os", "posix", "nt", "subprocess", "builtins", "__builtin__", "importlib", "commands", "pty",
		"marshal", "codecs",
	)
	pickleModuleCallsTerms = compileTerms("os\nsystem", "posix\nsystem", "subprocess\n", "builtins\n", "__builtin__\n")
	pickleProcessOpsTerms  = compileTerms("system", "popen", "eval", "exec", "subprocess")
	pickleGlobalRefsTerms  = compileTerms("os\nsystem", "posix\nsystem", "subprocess", "builtins", "__builtin__")
	pickleTargetNamesTerms = compileTerms(
		"os.system", "posix.system", "subprocess.popen", "builtins.eval", "builtins.exec",
		"__builtin__.eval",
	)
	pickleInlineNamesTerms = compileTerms("os.system", "posix.system", "subprocess.popen", "builtins.eval")
)

// Only an unframed token found inside text needs the extra lexical
// check. A complete stream may mix text GLOBAL with binary opcodes.
func classifyPickleStream(ops []byte, isProto0, embedded bool) (valid, dangerous, complete bool) {
	if isProto0 {
		// Protocol 0 must have valid ASCII pickle framing and either a '.' STOP or REDUCE/INST sequence
		hasStop := bytes.IndexByte(ops, '.') >= 0
		if !hasStop {
			return false, false, false
		}
		if ops[0] == '(' && len(ops) >= 4 && (ops[1] == 'd' || ops[1] == 'l' || ops[1] == 't') && bytes.IndexAny(ops, "ciR") < 0 {
			return true, false, true
		}
	}
	sawCallable := false
	sawInvoke := false
	sawStructOp := !isProto0
	unsafeCallable := false
	var memo [64][]byte
	memoIdx := 0
	var prevStr, lastStr []byte
	justPushedStr := false

	for i := 0; i < len(ops); i++ {
		op := ops[i]
		switch op {
		// Do not interpret bytes inside length-delimited values, frame
		// headers or numeric operands as opcodes. The view can end in
		// a truncated frame, so check sizes before advancing.
		case 0x95, 'G': // FRAME header or BINFLOAT
			if len(ops)-i < 9 {
				if !isProto0 && sawCallable && unsafeCallable {
					return true, true, false
				}
				return false, false, false
			}
			if op == 'G' {
				prevStr, lastStr, justPushedStr = lastStr, nil, false
			}
			i += 8
		case 'J', 'j', 'r', 0x84:
			if len(ops)-i < 5 {
				if !isProto0 && sawCallable && unsafeCallable {
					return true, true, false
				}
				return false, false, false
			}
			switch op {
			case 'r':
				idx := binary.LittleEndian.Uint32(ops[i+1:])
				if idx < uint32(len(memo)) && justPushedStr {
					memo[idx] = lastStr
				}
			case 'j':
				idx := binary.LittleEndian.Uint32(ops[i+1:])
				var s []byte
				if idx < uint32(len(memo)) {
					s = memo[idx]
				}
				prevStr, lastStr, justPushedStr = lastStr, s, len(s) > 0
			default:
				prevStr, lastStr, justPushedStr = lastStr, nil, false
			}
			i += 4
		case 'M', 0x83:
			prevStr, lastStr, justPushedStr = lastStr, nil, false
			i += 2
		case 'K', 'q', 'h', 0x82:
			if len(ops)-i < 2 {
				return false, false, false
			}
			switch op {
			case 'q':
				idx := int(ops[i+1])
				if idx < len(memo) && justPushedStr {
					memo[idx] = lastStr
				}
			case 'h':
				idx := int(ops[i+1])
				var s []byte
				if idx < len(memo) {
					s = memo[idx]
				}
				prevStr, lastStr, justPushedStr = lastStr, s, len(s) > 0
			default:
				prevStr, lastStr, justPushedStr = lastStr, nil, false
			}
			i++
		case 'U', 'C', 0x8c, 0x8a, 'X', 'T', 'B', 0x8b, 0x8d, 0x8e, 0x96:
			rest := ops[i+1:]
			var size uint64
			var width int
			switch op {
			case 'U', 'C', 0x8c, 0x8a:
				if len(rest) < 1 {
					if !isProto0 && sawCallable && unsafeCallable {
						return true, true, false
					}
					return false, false, false
				}
				width, size = 1, uint64(rest[0])
			case 0x8d, 0x8e, 0x96:
				if len(rest) < 8 {
					if !isProto0 && sawCallable && unsafeCallable {
						return true, true, false
					}
					return false, false, false
				}
				width, size = 8, binary.LittleEndian.Uint64(rest)
			default:
				if len(rest) < 4 {
					if !isProto0 && sawCallable && unsafeCallable {
						return true, true, false
					}
					return false, false, false
				}
				width, size = 4, uint64(binary.LittleEndian.Uint32(rest))
			}
			if size > uint64(len(rest)-width) {
				if !isProto0 && ((sawCallable && unsafeCallable) ||
					(op == 0x8c && len(rest) >= 10 && pickleCallTargetsTerms.ContainsAny(rest[width:]))) {
					return true, true, false
				}
				return false, false, false
			}
			if (op == 0x8c || op == 'U' || op == 'X' || op == 'T') && size > 0 && size <= 64 {
				val := rest[width : width+int(size)]
				prevStr, lastStr, justPushedStr = lastStr, val, true
			} else {
				prevStr, lastStr, justPushedStr = lastStr, nil, false
			}
			i += width + int(size)
		case 'c', 'i': // GLOBAL / INST: "<module>\n<attr>\n"
			if isProto0 && i > 0 && ops[i] == 'i' && ops[i-1] != '(' {
				continue
			}
			rem := ops[i+1 : min(len(ops), i+128)]
			nl1 := bytes.IndexByte(rem, '\n')
			if nl1 <= 0 {
				if !isProto0 {
					continue
				}
				return false, false, false
			}
			mod := bytes.TrimRight(rem[:nl1], "\r")
			afterMod := rem[nl1+1:]
			nl2 := bytes.IndexByte(afterMod, '\n')
			if nl2 <= 0 {
				if !isProto0 {
					continue
				}
				return false, false, false
			}
			attr := bytes.TrimRight(afterMod[:nl2], "\r")
			// Two adjacent lines in ordinary text can also look like a
			// GLOBAL. Require a valid operand boundary before treating a
			// letter from the next line as an invocation.
			if !isIdentifierModuleBytes(mod) || !isIdentifierModuleBytes(attr) ||
				embedded && isProto0 && i == 0 && op == 'c' && !pickleAfterGlobal(afterMod[nl2+1:]) {
				if isProto0 && i == 0 {
					return false, false, false
				}
				continue
			}
			sawCallable = true
			if ops[i] == 'i' {
				sawInvoke = true
			}
			if !isSafePickleCallable(mod, attr) {
				unsafeCallable = true
			}
			i += 1 + nl1 + 1 + nl2
		case 0x93: // STACK_GLOBAL (Pickle v4/v5): CPython _pickle.c requires two valid string identifiers on stack
			if !isProto0 {
				hasValidPair := len(prevStr) > 0 && len(lastStr) > 0 &&
					isIdentifierModuleBytes(prevStr) && isIdentifierModuleBytes(lastStr)
				hasExplicitDanger := !hasValidPair && pickleGlobalModulesTerms.ContainsAny(ops[:i])
				if hasValidPair {
					sawCallable = true
					if !isSafePickleCallable(prevStr, lastStr) {
						unsafeCallable = true
					}
				} else if hasExplicitDanger && !hasOnlySafeStackGlobalBefore(ops[:i]) {
					sawCallable = true
					unsafeCallable = true
				}
				prevStr, lastStr, justPushedStr = nil, nil, false
			}
		case 'R', 'o', 'b', 0x81, 0x92: // REDUCE, OBJ, BUILD, NEWOBJ, NEWOBJ_EX
			if !isProto0 && !sawCallable {
				if !hasOnlySafeStackGlobalBefore(ops[:i]) &&
					pickleModuleCallsTerms.ContainsAny(ops[:i]) {
					sawCallable, unsafeCallable = true, true
				} else if (bytes.IndexByte(ops[:i], 0x82) >= 0 || bytes.IndexByte(ops[:i], 0x83) >= 0 || bytes.IndexByte(ops[:i], 0x84) >= 0) &&
					pickleProcessOpsTerms.ContainsAny(ops) {
					sawCallable, unsafeCallable = true, true
				}
			}
			if sawCallable {
				sawInvoke = true
			}
			prevStr, lastStr, justPushedStr = nil, nil, false
		case 0x94: // MEMOIZE
			sawStructOp = true
			if memoIdx < len(memo) {
				if justPushedStr {
					memo[memoIdx] = lastStr
				}
				memoIdx++
			}
		case '}', ']', ')', 0x85, 0x86, 0x87:
			sawStructOp = true
			prevStr, lastStr, justPushedStr = nil, nil, false
		case '.': // STOP
			if sawCallable && sawInvoke {
				return true, unsafeCallable, true
			}
			if !isProto0 && sawStructOp && !sawCallable {
				if pickleGlobalRefsTerms.ContainsAny(ops[:i]) {
					return true, true, true
				}
				return true, false, true
			}
		}
	}
	if sawCallable && (sawInvoke || (!isProto0 && unsafeCallable)) {
		return true, unsafeCallable, false
	}
	if !isProto0 && ((len(lastStr) >= 7 && pickleTargetNamesTerms.ContainsAny(lastStr)) ||
		(bytes.IndexByte(ops, 0x8c) >= 0 && pickleInlineNamesTerms.ContainsAny(ops))) {
		return true, true, false
	}
	return false, false, false
}

func pickleAfterGlobal(rest []byte) bool {
	if len(rest) == 0 {
		return false
	}
	switch rest[0] {
	case 'p', 'g': // PUT / GET use decimal memo indices
		return len(rest) > 1 && rest[1] >= '0' && rest[1] <= '9'
	case 'q', 'h': // One-byte binary memo index.
		return len(rest) >= 2
	case 'r', 'j':
		return len(rest) >= 5
	case 'S':
		return len(rest) > 1 && (rest[1] == '\'' || rest[1] == '"')
	case '(', ')', 'V', 'I', 'L', 'F', 'N', 'c', 'R', 't', '0', '1', '2', '.', 'P':
		return true
	}
	return false
}

func isIdentifierModuleBytes(b []byte) bool {
	if len(b) == 0 || len(b) > 64 {
		return false
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func isSafePickleCallable(mod, attr []byte) bool {
	switch string(mod) {
	case "datetime":
		switch string(attr) {
		case "datetime", "date", "time", "timedelta", "timezone":
			return true
		}
	case "decimal":
		return string(attr) == "Decimal"
	case "uuid":
		return string(attr) == "UUID"
	case "collections":
		switch string(attr) {
		case "OrderedDict", "deque", "Counter", "defaultdict":
			return true
		}
	case "_codecs":
		return string(attr) == "encode"
	case "pathlib":
		switch string(attr) {
		case "PosixPath", "PurePosixPath", "WindowsPath", "PureWindowsPath", "Path", "PurePath":
			return true
		}
	}
	return false
}

func hasOnlySafeStackGlobalBefore(prefix []byte) bool {
	// Pickle v4/v5 pushes module & attr via SHORT_BINUNICODE (0x8c <len> <utf8>) before 0x93 STACK_GLOBAL.
	// Extract the two preceding short strings if clearly framed.
	window := prefix[max(0, len(prefix)-96):]
	var strs [4][]byte
	ns := 0
	for i := 0; i+2 <= len(window); i++ {
		if window[i] == 0x8c {
			l := int(window[i+1])
			if l > 0 && l <= 40 && i+2+l <= len(window) && isIdentifierModuleBytes(window[i+2:i+2+l]) {
				strs[ns%4] = window[i+2 : i+2+l]
				ns++
				i += 1 + l
			}
		}
	}
	if ns >= 2 {
		mod := strs[(ns-2)%4]
		attr := strs[(ns-1)%4]
		return isSafePickleCallable(mod, attr)
	}
	return false
}

var (
	rubyLoadClassesTerms = compileTerms(
		"gem::installer", "gem::specfetcher", "gem::requirement", "gem::package",
		"gem::stubspecification", "gem::source", "deprecatedinstancevariableproxy",
		"activesupport::deprecation", "activesupport::broadcastlogger", "net::writeadapter",
		"net::bufferedio", "net::protocol", "webrick", "drb::", "open3", "kernel", "tempfile",
		":system", ":exec", ":eval", ":spawn", ":popen", "/bin/sh", "/bin/bash",
	)
	rubyLoadKeysTerms = compileTerms("@command", "@method_id", "@delegate_dc_obj", "@socket", "@src")
)

func classifyRubyMarshalStreamState(b []byte) (valid bool, dangerous bool, complete bool) {
	if len(b) < 2 {
		return false, false, false
	}
	switch b[0] {
	case 'o', 'u', 'U', 'C', 'e', 'm', 'M', '{', '[', '"', 'i', ':', 'I', 'T', 'F', '0':
	default:
		return false, false, false
	}
	complete = len(b) >= 4
	if (b[0] == '"' || b[0] == ':') && len(b) >= 2 {
		sLen := int(int8(b[1])) - 5
		if sLen < 0 || 2+sLen > len(b) {
			complete = false
		}
	}
	hasSymOrObj := false
	limit := min(len(b), 256)
	for i := 0; i < limit; i++ {
		switch b[i] {
		case 'o', 'u', 'U', 'C', 'e':
			if i+4 < len(b) && (b[i+1] == ':' || b[i+1] == ';') {
				if b[i+1] == ';' {
					hasSymOrObj = true
					continue
				}
				sLen := int(int8(b[i+2])) - 5
				if sLen > 0 && sLen <= 128 && i+3+min(sLen, 8) <= len(b) {
					first := b[i+3]
					if first >= 'A' && first <= 'Z' {
						hasSymOrObj = true
						if i+3+sLen >= len(b) {
							complete = false
						}
					}
				}
			}
		case '{', '[', 'I', 'm', 'M':
			if i == 0 && len(b) >= 4 {
				hasSymOrObj = true
			}
		}
	}
	if !hasSymOrObj {
		return false, false, false
	}
	// Ruby Marshal TYPE_MODULE_OLD ('m', deprecated Ruby <=1.8 dynamic module loader frame):
	// must be a bounded frame carrying a valid ASCII Ruby constant path ([A-Z][A-Za-z0-9_:]+).
	if b[0] == 'm' && len(b) >= 4 && len(b) <= 128 {
		if validRubyModuleFrame(b[1:]) {
			return true, true, complete
		}
	}
	// Symbols in a session hash can contain arbitrary framework names.
	// Require an object/class binding or explicit shell executable target.
	if rubyLoadClassesTerms.ContainsAny(b) {
		return true, true, complete
	}
	for i := 0; i+4 < len(b); i++ {
		if b[i+1] != ':' || (b[i] != 'o' && b[i] != 'u' && b[i] != 'U' && b[i] != 'C' && b[i] != 'e') {
			continue
		}
		n := int(int8(b[i+2])) - 5
		if n < 1 || n > len(b)-i-3 {
			continue
		}
		cls := b[i+3 : i+3+n]
		if bytes.Equal(cls, []byte("ERB")) ||
			deserRubyPrefixPlan.MatchPrefix(cls) != 0 && rubyLoadKeysTerms.ContainsAny(b) {
			return true, true, complete
		}
	}
	return true, false, complete
}

func peelEncodedCompressedDeser(sample []byte) (SerializedContentFlags, string, bool) {
	return peelEncodedCompressedDeserPlanFixed(sample, checkEncoded, allEncodedPrefixBits)
}

func peelEncodedCompressedDeserPlanFixed(sample []byte, plan classicalPlan, fixedBits uint32) (SerializedContentFlags, string, bool) {
	ser, chain, st := peelEncodedCompressedDeserPlanFixedState(sample, plan, fixedBits)
	return ser, chain, st == serialStateConfirmedThreat
}

func peelEncodedCompressedDeserPlanFixedState(sample []byte, plan classicalPlan, fixedBits uint32) (SerializedContentFlags, string, serializationState) {
	return (*fieldProjections)(nil).encodedDeserialization(sample, plan, fixedBits)
}

func (views *fieldProjections) encodedDeserialization(sample []byte, plan classicalPlan, fixedBits uint32) (SerializedContentFlags, string, serializationState) {
	s := trimASCIISpaceBytes(sample)
	if len(s) < 12 {
		return 0, "", serialStateNone
	}
	if len(s) >= 14 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		s = s[1 : len(s)-1]
	}
	// Whitespace and matching quotes change the source extent.
	if len(sample) != len(s) {
		views = nil
	}
	allowDyn := plan&checkBase64Dynamic != 0
	if plan&checkPercentEncoded != 0 {
		head := s[:min(len(s), 160)]
		if bytes.IndexByte(head, '%') >= 0 {
			if hasActionablePercentDirect(s) {
				return views.percentDeserialization(s)
			}
			if plan&checkBase64Encoded != 0 {
				if idx := findBase64DeserCandidateIdxWithFixed(s, 0, len(s)-12, allowDyn, fixedBits); idx >= 0 {
					return views.percentDeserialization(s)
				}
			}
			return 0, "", serialStateNone
		}
	}
	if plan&checkBase64Encoded != 0 {
		return peelCleanBase64DeserWithFixedState(s, allowDyn, fixedBits)
	}
	return 0, "", serialStateNone
}

func directEncodedByte(b byte, atStart bool) bool {
	return isBase64AlphaNum(b) || (atStart && (b == 0 || b == 0x04 || b == 0x1f || b == 0x80 || b == 0xac || b == 0xff))
}

// hasActionablePercentDirect checks only the leading 256-byte percent window without scanning s for Base64 prefixes.
// Single-byte binary stream magics (%00, %04, %1f, %78, %80, %ff) only match at stream offset 0;
// %ac matches at offset 0 or anywhere when followed by %ed (Java 0xACED0005 after key=).
func hasActionablePercentDirect(s []byte) bool {
	scan := s[:min(len(s), 256)]
	for i := 0; i+2 < len(scan); {
		rel := bytes.IndexByte(scan[i:], '%')
		if rel < 0 || i+rel+2 >= len(scan) {
			break
		}
		p := i + rel
		hi, ok1 := hexNibble(scan[p+1])
		lo, ok2 := hexNibble(scan[p+2])
		if ok1 && ok2 {
			b := (hi << 4) | lo
			switch {
			case directEncodedByte(b, p == 0):
				return true
			case b == 0xac && p+5 < len(scan) && scan[p+3] == '%' && (scan[p+4]|0x20) == 'e' && (scan[p+5]|0x20) == 'd':
				return true
			case b == '/' && p+5 < len(scan) && scan[p+3] == 'w' && scan[p+4] == 'E' && (scan[p+5] == 'P' || scan[p+5] == 'W'):
				return true
			}
		}
		i = p + 3
	}
	return false
}

var urlDecodePool = sync.Pool{New: func() any { return new([5464]byte) }}

func (views *fieldProjections) percentDeserialization(s []byte) (SerializedContentFlags, string, serializationState) {
	var smallBuf [256]byte
	var dec []byte
	var umask [4]uint64
	var fullURL bool
	// Only a complete projection inside the original output budget may
	// replace the bounded decoder. Larger sources may have partial evidence.
	if views != nil && len(s) <= 5464 {
		dec, umask, fullURL = views.layer(s, nil, false, containerPlan)
	} else if len(s) <= len(smallBuf) {
		var n int
		n, umask, fullURL = decodePercentIntoMasked(s, smallBuf[:])
		dec = smallBuf[:n]
	} else {
		urlBuf := urlDecodePool.Get().(*[5464]byte)
		defer urlDecodePool.Put(urlBuf)
		var n int
		n, umask, fullURL = decodePercentIntoMasked(s, urlBuf[:])
		dec = urlBuf[:n]
	}
	var accSer SerializedContentFlags
	var accState serializationState
	if ser, chain, st := matchUncompressedBinaryDeserState(dec); ser != 0 || st == serialStateConfirmedThreat {
		accSer |= ser
		if st == serialStateConfirmedThreat {
			return accSer, "url_" + chain, serialStateConfirmedThreat
		}
		if !fullURL && st == serialStateVerifiedBenign {
			st = serialStateIncomplete
		}
		accState = mergeSerializationState(accState, st)
	} else if hasGzipHeader(dec) || hasRFC1950ZlibHeader(dec) {
		if ser, chain, st := matchBinaryOrArchiveDeserState(dec, dec); ser != 0 || st == serialStateConfirmedThreat {
			accSer |= ser
			if st == serialStateConfirmedThreat {
				return accSer, "url_" + chain, serialStateConfirmedThreat
			}
			if !fullURL && st == serialStateVerifiedBenign {
				st = serialStateIncomplete
			}
			accState = mergeSerializationState(accState, st)
		}
	}
	// Also scan past key= prefix inside form-urlencoded wire fields (e.g., payload=%AC%ED%00%05...) with zero allocations
	if len(dec) >= 7 && umask[2]&(uint64(1)<<(0xac-128)) != 0 && umask[3]&(uint64(1)<<(0xed-192)) != 0 {
		if rel, _ := deserJavaBinMagicPlan.FindFirst(dec[1 : len(dec)-2]); rel >= 0 {
			ser, chain, st := matchUncompressedBinaryDeserState(dec[rel+1:])
			accSer |= ser
			if st == serialStateConfirmedThreat {
				return accSer, "url_" + chain, serialStateConfirmedThreat
			}
			if !fullURL && st == serialStateVerifiedBenign {
				st = serialStateIncomplete
			} else if st == serialStateVerifiedBenign && !isCleanBase64OuterEnvelope(dec[:rel+1], nil) {
				st = serialStateUnknown
			}
			accState = mergeSerializationState(accState, st)
		}
	}
	b64Plan, fixedBits := possibleEncodedPrefixMask(umask)
	if b64Plan == 0 {
		return accSer, "", accState
	}
	ser2, chain2, st2 := peelCleanBase64DeserWithFixedState(dec, b64Plan&checkBase64Dynamic != 0, fixedBits)
	if st2 == serialStateConfirmedThreat {
		return accSer | ser2, chain2, serialStateConfirmedThreat
	}
	if !fullURL && st2 == serialStateVerifiedBenign {
		st2 = serialStateIncomplete
	}
	return accSer | ser2, chain2, mergeSerializationState(accState, st2)
}

func decodePercentIntoMasked(s, dst []byte) (int, [4]uint64, bool) {
	var m [4]uint64
	v, ok := containerPlan.Decode(dst[:0:len(dst)], s, &m)
	return len(v), m, ok
}

func peelCleanBase64Deser(s []byte) (SerializedContentFlags, string, bool) {
	return peelCleanBase64DeserWithFixed(s, true, allEncodedPrefixBits)
}

func peelCleanBase64DeserWithFixed(s []byte, allowDynamic bool, prefixBits uint32) (SerializedContentFlags, string, bool) {
	ser, chain, st := peelCleanBase64DeserWithFixedState(s, allowDynamic, prefixBits)
	return ser, chain, st == serialStateConfirmedThreat
}

func validRubyModuleFrame(rest []byte) bool {
	// Accept either Ruby Marshal fixnum length (b[0]-5) or 1/2-byte raw length prefix,
	// provided the module path is a valid UpperCamelCase Ruby constant occupying the frame.
	for _, cand := range [3][2]int{
		{1, int(int8(rest[0])) - 5},
		{1, int(rest[0])},
		{2, func() int {
			if len(rest) >= 3 && rest[0] <= 2 {
				return int(rest[1])
			}
			return -1
		}()},
	} {
		off, mLen := cand[0], cand[1]
		if mLen < 2 || mLen > 64 || off+mLen > len(rest) {
			continue
		}
		mod := rest[off : off+mLen]
		if mod[0] < 'A' || mod[0] > 'Z' {
			continue
		}
		allValid := true
		for _, c := range mod {
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == ':') {
				allValid = false
				break
			}
		}
		if !allValid {
			continue
		}
		tail := rest[off+mLen:]
		tailPrintable := true
		for _, c := range tail {
			if c > 0x7e || (c < 0x20 && c != '\n' && c != '\r' && c != '\t' && c != 0) {
				tailPrintable = false
				break
			}
		}
		if tailPrintable && len(tail) <= 32 {
			return true
		}
	}
	return false
}

func isCleanBase64OuterEnvelope(prefix, suffix []byte) bool {
	return bytes.IndexAny(prefix, "<>(") < 0 && bytes.IndexAny(suffix, "<>)") < 0
}

func peelCleanBase64DeserWithFixedState(s []byte, allowDynamic bool, prefixBits uint32) (SerializedContentFlags, string, serializationState) {
	var accSer SerializedContentFlags
	var accState serializationState
	fixedOnly := (prefixBits & allFixedPrefixBits) == 0
	searchFrom := 0
	for tries := 0; tries < 3 && searchFrom < len(s); tries++ {
		if fixedOnly && searchFrom > 4096 {
			break
		}
		off := findBase64DeserCandidateIdxWithFixed(s, searchFrom, len(s)-12, allowDynamic, prefixBits)
		if off < 0 {
			break
		}
		searchFrom = off + 4
		if len(s)-off < 12 {
			break
		}
		cand := s[off:]
		var ser SerializedContentFlags
		var chain string
		var st serializationState
		var consumed int
		var ok bool
		if len(cand) <= 252 {
			var b64Small [256]byte
			var rawSmall [192]byte
			ser, chain, st, consumed, ok = decodeBase64CandidateIntoState(cand, b64Small[:], rawSmall[:])
		} else {
			var b64Clean [5464]byte
			var rawDec [5464 / 4 * 3]byte
			ser, chain, st, consumed, ok = decodeBase64CandidateIntoState(cand, b64Clean[:], rawDec[:])
		}
		if ok {
			accSer |= ser
			if st == serialStateConfirmedThreat {
				return accSer, chain, serialStateConfirmedThreat
			}
			prefix := s[:off]
			suffix := cand[min(len(cand), consumed):]
			if deserEllipsisPrefixPlan.MatchPrefix(suffix) != 0 {
				st = serialStateIncomplete
			} else if st == serialStateVerifiedBenign {
				if !isCleanBase64OuterEnvelope(prefix, suffix) {
					st = serialStateUnknown
				} else if ts := trimASCIISpaceBytes(suffix); len(ts) > 0 &&
					((ts[0] >= 'a' && ts[0] <= 'z') || (ts[0] >= 'A' && ts[0] <= 'Z') || (ts[0] >= '0' && ts[0] <= '9')) {
					st = serialStateIncomplete
				}
			}
			accState = mergeSerializationState(accState, st)
		}
	}
	return accSer, "", accState
}

func decodeBase64CandidateIntoState(cand, b64Clean, rawDec []byte) (SerializedContentFlags, string, serializationState, int, bool) {
	ser, chain, st, consumed, ok, sawSpace := decodeBase64CandidateMode(cand, b64Clean, rawDec, false)
	if st == serialStateConfirmedThreat {
		return ser, chain, serialStateConfirmedThreat, consumed, true
	}
	if sawSpace {
		// In application/x-www-form-urlencoded, unescaped '+' in Base64 was normalized to ' ';
		// retry treating ' ' inside the Base64 token as '+' so compressed/binary streams stay quartet-aligned.
		if ser2, chain2, st2, consumed2, ok2, _ := decodeBase64CandidateMode(cand, b64Clean, rawDec, true); ok2 {
			if st2 == serialStateConfirmedThreat {
				return ser2, chain2, serialStateConfirmedThreat, consumed2, true
			}
			ser |= ser2
			st = mergeSerializationState(st, st2)
			if consumed2 > consumed {
				consumed = consumed2
			}
			ok = true
		}
	}
	return ser, chain, st, consumed, ok
}

func decodeBase64CandidateMode(cand, b64Clean, rawDec []byte, spaceAsPlus bool) (SerializedContentFlags, string, serializationState, int, bool, bool) {
	cn := 0
	consumed := 0
	sawSpace := false
	limit := len(b64Clean) - 2
	for i := 0; i < len(cand) && cn < limit; i++ {
		c := cand[i]
		if c == ' ' {
			if cn > 0 && b64Clean[cn-1] == '=' {
				break
			}
			if cn > 0 {
				sawSpace = true
			}
			if spaceAsPlus {
				if cn == 0 {
					consumed = i + 1
					continue
				}
				c = '+'
			} else {
				consumed = i + 1
				continue
			}
		} else if c == '\r' || c == '\n' || c == '\t' {
			if cn > 0 && b64Clean[cn-1] == '=' {
				break
			}
			consumed = i + 1
			continue
		}
		step := 1
		if c == '%' && i+2 < len(cand) {
			hi, ok1 := hexNibble(cand[i+1])
			lo, ok2 := hexNibble(cand[i+2])
			if ok1 && ok2 {
				switch (hi << 4) | lo {
				case '+', '/', '=':
					c = (hi << 4) | lo
					step = 3
				}
			}
		}
		if c == '-' {
			if i+1 < len(cand) && cand[i+1] == '-' {
				break // Rails MessageVerifier "<b64>--<digest>" boundary
			}
			c = '+'
		} else if c == '_' {
			c = '/'
		}
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' {
			b64Clean[cn] = c
			cn++
			consumed = i + step
			i += step - 1
		} else {
			break
		}
	}
	hitCap := cn >= limit && consumed < len(cand) && b64CharFlags[cand[consumed]]&4 != 0
	if cn%4 == 2 {
		b64Clean[cn], b64Clean[cn+1] = '=', '='
		cn += 2
	} else if cn%4 == 3 {
		b64Clean[cn] = '='
		cn++
	}
	qLen := (cn / 4) * 4
	if qLen < 12 {
		return 0, "", serialStateNone, consumed, false, sawSpace
	}
	dn, okB64 := decodeStdBase64ZeroAlloc(rawDec, b64Clean[:qLen])
	if dn < 6 && !okB64 {
		return 0, "", serialStateNone, consumed, false, sawSpace
	}
	decoded := rawDec[:dn]
	if ser, chain, st := matchDecodedBinaryDeserState(decoded); ser != 0 || st == serialStateConfirmedThreat {
		if st == serialStateConfirmedThreat {
			return ser, "b64_" + chain, serialStateConfirmedThreat, consumed, true, sawSpace
		}
		if hasBase64JavaGadgetMarker(decoded) {
			return ser | SerializedJavaNative, "b64_java_gadget_marker", serialStateConfirmedThreat, consumed, true, sawSpace
		}
		if (!okB64 || hitCap) && st == serialStateVerifiedBenign {
			st = serialStateIncomplete
		}
		return ser, "", st, consumed, true, sawSpace
	}
	if hasBase64JavaGadgetMarker(decoded) {
		return SerializedJavaNative, "b64_java_gadget_marker", serialStateConfirmedThreat, consumed, true, sawSpace
	}
	return 0, "", serialStateNone, consumed, false, sawSpace
}

var stdB64DecLUT = func() (t [256]uint8) {
	for i := range t {
		t[i] = 0xff
	}
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	for i := 0; i < len(alpha); i++ {
		t[alpha[i]] = uint8(i)
	}
	return
}()

// decodeStdBase64ZeroAlloc decodes standard 4-byte padded Base64 quartets without
// boxing base64.CorruptInputError onto the heap on trailing padding/garbage.
func decodeStdBase64ZeroAlloc(dst, src []byte) (int, bool) {
	dn := 0
	for si := 0; si+4 <= len(src) && dn+3 <= len(dst); si += 4 {
		a := stdB64DecLUT[src[si]]
		b := stdB64DecLUT[src[si+1]]
		if a == 0xff || b == 0xff {
			return dn, false
		}
		c2, c3 := src[si+2], src[si+3]
		if c2 == '=' {
			if c3 != '=' || si+4 != len(src) {
				return dn, false
			}
			dst[dn] = (a << 2) | (b >> 4)
			return dn + 1, true
		}
		c := stdB64DecLUT[c2]
		if c == 0xff {
			return dn, false
		}
		if c3 == '=' {
			if si+4 != len(src) {
				return dn, false
			}
			dst[dn] = (a << 2) | (b >> 4)
			dst[dn+1] = (b << 4) | (c >> 2)
			return dn + 2, true
		}
		d := stdB64DecLUT[c3]
		if d == 0xff {
			return dn, false
		}
		dst[dn] = (a << 2) | (b >> 4)
		dst[dn+1] = (b << 4) | (c >> 2)
		dst[dn+2] = (c << 6) | d
		dn += 3
	}
	return dn, true
}

var javaBase64FactoriesTerms = compileTerms(
	"prototypeclonefactory", "invokertransformer", "instantiatefactory", "chainedtransformer",
	"constanttransformer", "templatesimpl", "annotationinvocationhandler", "jdbcrowsetimpl",
	"jtatransactionmanager", "commons.collections.functors", "commons.collections4.functors",
	"java.lang.processbuilder", "java.lang.runtime",
)

func hasBase64JavaGadgetMarker(decoded []byte) bool {
	return javaBase64FactoriesTerms.ContainsAny(decoded)
}

var b64FixedPrefixes = fieldplan.EncodedPrefixes()

type b64FixedEntry struct {
	prefix []byte
	bit    uint32
}

// Index the fixed signatures once. Only inspect token boundaries and
// compare prefixes with the same first byte. Keep the dynamic families'
// original 4 KiB search budget and the full fixed-prefix search range.
var b64ByFirst = func() (out [256][]b64FixedEntry) {
	for idx, p := range b64FixedPrefixes {
		out[p[0]] = append(out[p[0]], b64FixedEntry{prefix: p, bit: 1 << uint(idx)})
	}
	return
}()

// Index possible prefix pairs once. A first-byte test alone has a high
// collision rate on large ASCII tokens and encoded request bodies.
var b64Second = func() (pairs [256]uint64) {
	for _, p := range encodedPrefixes {
		pairs[p[0]] |= 1 << (p[1] & 63)
	}
	return
}()

var b64CharFlags = func() (t [256]uint8) {
	for c := 0; c < 256; c++ {
		if isBase64AlphaNum(byte(c)) {
			t[c] |= 1 | 4
		} else if c == '+' || c == '/' || c == '=' || c == '_' || c == '-' || c == '\r' || c == '\n' || c == '%' {
			t[c] |= 4
		}
	}
	for _, p := range encodedPrefixes {
		t[p[0]] |= 2
	}
	return
}()

func has10Base64TokenChars(s []byte) bool {
	if len(s) < 10 {
		return false
	}
	return (b64CharFlags[s[0]] & b64CharFlags[s[1]] & b64CharFlags[s[2]] & b64CharFlags[s[3]] &
		b64CharFlags[s[4]] & b64CharFlags[s[5]] & b64CharFlags[s[6]] & b64CharFlags[s[7]] &
		b64CharFlags[s[8]] & b64CharFlags[s[9]] & 4) != 0
}

func findBase64DeserCandidateIdx(s []byte) int {
	return findBase64DeserCandidateIdxWithFixed(s, 0, len(s)-12, true, allEncodedPrefixBits)
}

func findBase64DeserCandidateIdxWithFixed(s []byte, startOff, limit int, allowDynamic bool, prefixBits uint32) int {
	if limit > len(s)-12 {
		limit = len(s) - 12
	}
	if limit < startOff {
		return -1
	}
	fixedBits := prefixBits & allFixedPrefixBits
	var dynBits uint32
	if allowDynamic && startOff <= 4096 {
		dynBits = (prefixBits >> dynPrefixShift) & 0x3f
		if dynBits == 0 {
			dynBits = 0x3f
		}
	}
	if fixedBits == 0 && dynBits == 0 {
		return -1
	}
	scanLim := limit
	if fixedBits == 0 && scanLim > 4096 {
		scanLim = 4096
	}
	for i := startOff; i <= scanLim; {
		if b64CharFlags[s[i+9]]&4 == 0 {
			i += 10
			continue
		}
		c0 := s[i]
		c1 := s[i+1]
		if b64Second[c0]&(uint64(1)<<(c1&63)) != 0 && has10Base64TokenChars(s[i:]) {
			if dynBits != 0 && i <= 4096 {
				c2 := s[i+2]
				for j, p := range b64DynamicPrefixes {
					if dynBits&(1<<j) != 0 && c0 == p.First && c1 == p.Second && c2 >= p.Lo && c2 <= p.Hi && !isMidBase64Stream(s, i) {
						return i
					}
				}
			}
			if fixedBits != 0 {
				tail := s[i:]
				for _, entry := range b64ByFirst[c0] {
					if fixedBits&entry.bit != 0 && ragel.HasPrefixBytes(tail, entry.prefix) {
						return i
					}
				}
			}
		}
		for i++; i <= scanLim && b64CharFlags[s[i-1]]&1 != 0 && !(i >= 3 && s[i-3] == '%'); i++ {
		}
	}
	return -1
}

func isMidBase64Stream(s []byte, i int) bool {
	if i < 24 {
		return false
	}
	switch s[i-1] {
	case '+', '/', '_', '-':
	default:
		return false
	}
	var slashes, kinds uint8
	for k := i - 24; k < i; k++ {
		ch := s[k]
		switch {
		case ch >= 'A' && ch <= 'Z':
			kinds |= 1
		case ch >= 'a' && ch <= 'z':
			kinds |= 2
		case ch >= '0' && ch <= '9':
			kinds |= 4
		case ch == '/':
			slashes++
			if slashes > 1 {
				return false
			}
		case ch == '+' || ch == '_' || ch == '-':
		default:
			return false
		}
	}
	return kinds == 7
}

func isBase64AlphaNum(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// An eligible quote and a hex/unicode lead request the same complete
// unescaped view. Stop on the first witness. Consume escape pairs even
// when they don't qualify so an escaped backslash can't start a lead.
func needsTextUnescape(sample []byte, quotes bool) bool {
	hasDot := bytes.IndexByte(sample, '.') > 0
	rem := sample
	for len(rem) >= 2 {
		idx := bytes.IndexByte(rem, '\\')
		if idx < 0 || idx+1 >= len(rem) {
			break
		}
		switch rem[idx+1] {
		case 'u', 'U', 'x', 'X':
			return true
		case 'n':
			if hasDot {
				return true
			}
		case '"':
			if quotes {
				return true
			}
		case '\\':
			// Double-escaped binary NUL (`\\x00`) or consecutive double-escaped hex stream (`\\xHH\\xHH`)
			if idx+4 < len(rem) && (rem[idx+2] == 'x' || rem[idx+2] == 'X') && isHexChar(rem[idx+3]) && isHexChar(rem[idx+4]) {
				if (rem[idx+3] == '0' && rem[idx+4] == '0') ||
					(idx+9 < len(rem) && rem[idx+5] == '\\' && rem[idx+6] == '\\' && (rem[idx+7] == 'x' || rem[idx+7] == 'X') && isHexChar(rem[idx+8]) && isHexChar(rem[idx+9])) {
					return true
				}
			}
		}
		rem = rem[idx+2:]
	}
	return false
}

func matchTextualDeserializationMaskedState(sample []byte, mask [4]uint64, hasMask bool) (SerializedContentFlags, string, serializationState) {
	return (*octetTrack)(nil).matchTextualTrack(sample, mask, hasMask, true)
}

// directObject can only be ruled out by the literal flags on this exact
// track. Arrays and XML need no such literal. Unescaping can create one,
// so the materialized view below always runs the full checks.
func (o *octetTrack) matchTextualTrack(sample []byte, mask [4]uint64, hasMask, directObject bool) (SerializedContentFlags, string, serializationState) {
	var ser SerializedContentFlags
	var st serializationState
	if s1, chain, st1 := matchTextualView(sample, mask, hasMask, directObject); s1 != 0 || st1 == serialStateConfirmedThreat {
		ser |= s1
		if st1 == serialStateConfirmedThreat {
			return ser, chain, serialStateConfirmedThreat
		}
		st = mergeSerializationState(st, st1)
	}
	const escFollow = (uint64(1) << ('u' - 64)) | (uint64(1) << ('U' - 64)) | (uint64(1) << ('x' - 64)) | (uint64(1) << ('X' - 64)) | (uint64(1) << ('n' - 64))
	if !hasMask || mask['\\'>>6]&(uint64(1)<<('\\'&63)) != 0 {
		quotes := !hasMask || mask[0]&(uint64(1)<<'"') != 0 && mayHaveQuoteEscapedStructure(mask)
		if (quotes || mask[1]&escFollow != 0) && needsTextUnescape(sample, quotes) {
			if s2, chain, st2 := o.matchTextualDeserializationEscapedState(sample); s2 != 0 || st2 == serialStateConfirmedThreat {
				ser |= s2
				if st2 == serialStateConfirmedThreat {
					return ser, chain, serialStateConfirmedThreat
				}
				st = mergeSerializationState(st, st2)
			}
		}
	}
	if sHex, chainHex, stHex := matchHexOrLatin1JavaStreamState(sample, mask, hasMask); sHex != 0 || stHex == serialStateConfirmedThreat {
		ser |= sHex
		if stHex == serialStateConfirmedThreat {
			return ser, chainHex, serialStateConfirmedThreat
		}
		st = mergeSerializationState(st, stHex)
	}
	return ser, "", st
}

func mayHaveQuoteEscapedStructure(mask [4]uint64) bool {
	// Unescaping \" \\ \/ \n \r \t (without \u or \x) cannot introduce new letters, digits, or @ $ _ : [ < ! .
	has := func(c byte) bool { return mask[c>>6]&(uint64(1)<<(c&63)) != 0 }
	const digitBits = uint64(0x3ff) << '0'
	const ctorProtoLowerMask = (uint64(1) << ('c' - 64)) | (uint64(1) << ('o' - 64)) | (uint64(1) << ('n' - 64)) |
		(uint64(1) << ('s' - 64)) | (uint64(1) << ('t' - 64)) | (uint64(1) << ('r' - 64)) | (uint64(1) << ('u' - 64)) |
		(uint64(1) << ('p' - 64)) | (uint64(1) << ('y' - 64)) | (uint64(1) << ('e' - 64))
	foldedAlpha := mask[1] | ((mask[1] & (uint64(0x3ffffff) << 1)) << 32)
	return has('@') || has('$') || has('<') || has('!') ||
		(has('[') && has('.') && has(',')) ||
		(has('_') && has(':')) ||
		((mask[1] & ctorProtoLowerMask) == ctorProtoLowerMask) ||
		(has(':') && mask[0]&digitBits != 0 && (has('O') || has('o') || has('C') || has('c'))) ||
		(has('.') && (foldedAlpha&invokerCommonLetters) == invokerCommonLetters)
}

func (o *octetTrack) matchTextualDeserializationEscapedState(sample []byte) (SerializedContentFlags, string, serializationState) {
	var buf [4096]byte
	view, umask := o.read(sample, buf[:], false)
	n := len(view)
	if n == 0 {
		return 0, "", serialStateNone
	}
	var buf2 [1024]byte
	doubleHexEsc := false
	if n < len(sample) && n <= len(buf2) && umask[1]&(1<<('\\'&63)) != 0 {
		if deserEscapedJavaHexPlan.HasAny(view) {
			doubleHexEsc = true
		}
		if next, mask := o.read(view, buf2[:], true); len(next) > 0 && len(next) < n {
			view, umask = next, mask
		}
	}
	ser, chain, st := matchTextualDeserializationViewMaskedState(view, umask, true)
	if st == serialStateConfirmedThreat {
		return ser, chain, st
	}
	if s2, chain2, st2 := matchEmbeddedBinaryOrPickleState(view); s2 != 0 || st2 == serialStateConfirmedThreat {
		ser |= s2
		if st2 == serialStateConfirmedThreat {
			return ser, chain2, serialStateConfirmedThreat
		}
		if doubleHexEsc && s2&SerializedJavaNative != 0 {
			return ser, "java_escaped_binary_stream", serialStateConfirmedThreat
		}
		st = mergeSerializationState(st, st2)
	}
	if s3, chain3, st3 := matchHexOrLatin1JavaStreamState(view, umask, true); s3 != 0 || st3 == serialStateConfirmedThreat {
		ser |= s3
		if st3 == serialStateConfirmedThreat {
			return ser, chain3, serialStateConfirmedThreat
		}
		st = mergeSerializationState(st, st3)
	}
	return ser, "", st
}

// Embedded binary tokens have no outer frame to establish their offset.
// A continuation byte inside a valid text rune cannot start an opcode.
// Decode only the candidate's enclosing rune, even in a clipped view.
func firstEmbeddedPickleString(view []byte) int {
	for off := 0; off < len(view); {
		n := bytes.IndexByte(view[off:], 0x8c)
		if n < 0 {
			break
		}
		i := off + n
		start := i
		for start > 0 && i-start < utf8.UTFMax-1 && !utf8.RuneStart(view[start]) {
			start--
		}
		_, size := utf8.DecodeRune(view[start:])
		if start == i || start+size <= i {
			return i
		}
		off = start + size
	}
	return -1
}

func matchEmbeddedBinaryOrPickleState(view []byte) (SerializedContentFlags, string, serializationState) {
	if len(view) < 6 {
		return 0, "", serialStateNone
	}
	if s, chain, st := matchUncompressedBinaryDeserState(view); s != 0 || st == serialStateConfirmedThreat {
		if st != serialStateConfirmedThreat && s == SerializedJavaHessian && containsMIMEFoldASCII(view, "hessian") && containsMIMEFoldASCII(view, "gadget") {
			return s, "java_hessian_gadget_rpc", serialStateConfirmedThreat
		}
		return s, chain, st
	}
	// Collapse UTF-8 encoded Latin-1 binary magic (e.g. 0xC2 0xAC 0xC3 0xAD 0x00 0x05 -> 0xAC 0xED 0x00 0x05, or 0xC2 0x80 <1..5> -> 0x80 <1..5>)
	if bytes.IndexByte(view, 0xc2) >= 0 {
		var rawBin [512]byte
		rn := collapseUTF8Latin1Bytes(view, rawBin[:])
		if rn >= 6 {
			for off := 0; off+6 <= rn; off++ {
				b := rawBin[off:rn]
				if (b[0] == 0xac && b[1] == 0xed && b[2] == 0x00 && b[3] == 0x05) ||
					(b[0] == 0x80 && b[1] >= 1 && b[1] <= 5) ||
					(b[0] == 0x04 && b[1] == 0x08) {
					if s, chain, st := matchUncompressedBinaryDeserState(b); s != 0 || st == serialStateConfirmedThreat {
						return s, chain, st
					}
					break
				}
			}
		}
	}
	// Embedded Pickle v4/v5 SHORT_BINUNICODE + STACK_GLOBAL stream (0x8c <len> <mod> 0x8c <len> <attr> 0x93 ... 'R' '.')
	if idx := firstEmbeddedPickleString(view); idx >= 0 && bytes.IndexByte(view[idx:], 0x93) > 0 {
		if valid, dangerous, _ := classifyPickleBytecodeState(view[idx:], false); valid && dangerous {
			return SerializedPythonPickle, "python_pickle_gadget_bytecode", serialStateConfirmedThreat
		}
	}
	// Embedded Pickle v0/v5 ASCII GLOBAL/INST stream (c<module>\n<attr>\n...R. or C<module>\n<attr>\n...b.)
	if bytes.IndexByte(view, '\n') > 0 && bytes.IndexByte(view, '.') > 0 {
		limit := min(len(view), 512)
		for i := 0; i+8 < limit; i++ {
			c := view[i]
			if c != 'c' && c != 'C' && c != '(' {
				continue
			}
			if i > 0 && ((view[i-1] >= 'a' && view[i-1] <= 'z') || (view[i-1] >= 'A' && view[i-1] <= 'Z') || (view[i-1] >= '0' && view[i-1] <= '9') || view[i-1] == '_') {
				continue
			}
			sub := view[i:]
			if c == 'C' {
				// Protocol 5 text notation C<mod>\n<attr>\n(...b. -> normalize leading 'C' to 'c' for v0 opcode validation
				var tmp [256]byte
				m := copy(tmp[:], sub)
				tmp[0] = 'c'
				sub = tmp[:m]
			}
			if valid, dangerous, _ := classifyPickleStream(sub, true, true); valid && dangerous {
				return SerializedPythonPickle, "python_pickle_v0_gadget", serialStateConfirmedThreat
			}
		}
	}
	return 0, "", serialStateNone
}

func collapseUTF8Latin1Bytes(src, dst []byte) int {
	n := 0
	for i := 0; i < len(src) && n < len(dst); i++ {
		if (src[i] == 0xc2 || src[i] == 0xc3) && i+1 < len(src) && src[i+1] >= 0x80 && src[i+1] <= 0xbf {
			dst[n] = ((src[i] & 0x03) << 6) | (src[i+1] & 0x3f)
			n++
			i++
			continue
		}
		dst[n] = src[i]
		n++
	}
	return n
}

// matchHexOrLatin1JavaStreamState validates hex-framed (aced0005... / AC ED 00 05 ...) and
// UTF-8 Latin-1-framed (0xC2 0xAC 0xC3 0xAD 0x00 0x05 ...) Java ObjectInputStream wire headers
// against JVM ObjectStreamConstants (STREAM_MAGIC 0xACED, STREAM_VERSION 0x0005, TC_* 0x70..0x7E).
func matchHexOrLatin1JavaStreamState(sample []byte, mask [4]uint64, hasMask bool) (SerializedContentFlags, string, serializationState) {
	if len(sample) < 8 {
		return 0, "", serialStateNone
	}
	has := func(c byte) bool { return !hasMask || mask[c>>6]&(uint64(1)<<(c&63)) != 0 }
	if has(0xc2) && has(0xc3) && has(0x05) {
		if idx, _ := deserJavaLatin1MagicPlan.FindFirst(sample); idx >= 0 {
			var rawBin [512]byte
			rn := collapseUTF8Latin1Bytes(sample[idx:], rawBin[:])
			if rn >= 6 {
				if s, chain, st := matchUncompressedBinaryDeserState(rawBin[:rn]); s != 0 {
					if st == serialStateConfirmedThreat || st == serialStateIncomplete {
						return SerializedJavaNative, firstNonEmptyChain(chain, "java_latin1_serialization_stream"), serialStateConfirmedThreat
					}
					return s, chain, st
				}
			}
		}
	}
	if has('@') && has(':') && has('r') && has('O') && has('0') && deserExplicitRO0ABPlan.Scan(sample) == (1<<0)|(1<<1) {
		return SerializedJavaNative, "java_explicit_deserialize_stream", serialStateConfirmedThreat
	}
	if !((has('a') || has('A')) && (has('c') || has('C')) && (has('e') || has('E')) && (has('d') || has('D')) && has('0') && has('5')) {
		return 0, "", serialStateNone
	}
	limit := min(len(sample), 1024)
	// Only spaces and tabs between byte pairs are permitted. The
	// final pair in the four-byte header is always contiguous.
	if limit < 8 || deserHexMagicPlan.Scan(sample[6:limit])&(1<<deserHex05) == 0 {
		return 0, "", serialStateNone
	}
	for i := 0; i+8 <= limit; i++ {
		if (sample[i]|0x20) != 'a' || (sample[i+1]|0x20) != 'c' {
			continue
		}
		if i > 0 && isHexChar(sample[i-1]) {
			continue
		}
		var decoded [256]byte
		dn, consumed, spaced := decodeHexJavaStreamPrefix(sample[i:], decoded[:])
		if dn < 4 || decoded[0] != 0xac || decoded[1] != 0xed || decoded[2] != 0x00 || decoded[3] != 0x05 {
			continue
		}
		if dn == 4 {
			// Hybrid hex magic + raw ASCII TC_OBJECT TC_CLASSDESC ("aced0005sr..." or bare magic token "aced0005" / "AC ED 00 05")
			tail := sample[i+consumed:]
			if len(tail) >= 6 && tail[0] == 's' && tail[1] == 'r' {
				return SerializedJavaNative, "java_hex_serialization_stream", serialStateConfirmedThreat
			}
			// Standalone exact STREAM_MAGIC + STREAM_VERSION probe ("aced0005" / "AC ED 00 05")
			trimmed := trimASCIISpaceBytes(sample)
			if len(trimmed) == consumed || (len(trimmed) <= consumed+2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"') {
				return SerializedJavaNative, "java_hex_magic_probe", serialStateConfirmedThreat
			}
			continue
		}
		tc := decoded[4]
		if tc < 0x70 || tc > 0x7e {
			continue
		}
		if hasDangerousJavaStreamGadget(decoded[:dn]) || hasDangerousJavaStreamGadget(sample[i:]) {
			return SerializedJavaNative, "java_hex_gadget_stream", serialStateConfirmedThreat
		}
		vst := validateJavaNativeStream(decoded[:dn])
		if spaced || vst != serialStateVerifiedBenign {
			return SerializedJavaNative, "java_hex_serialization_stream", serialStateConfirmedThreat
		}
		return SerializedJavaNative, "", serialStateVerifiedBenign
	}
	return 0, "", serialStateNone
}

func firstNonEmptyChain(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func decodeHexJavaStreamPrefix(src, dst []byte) (n int, consumed int, spaced bool) {
	i := 0
	for i+1 < len(src) && n < len(dst) {
		if (src[i] == ' ' || src[i] == '\t') && n > 0 {
			spaced = true
			i++
			continue
		}
		hi, ok1 := hexNibble(src[i])
		lo, ok2 := hexNibble(src[i+1])
		if !ok1 || !ok2 {
			break
		}
		dst[n] = (hi << 4) | lo
		n++
		i += 2
	}
	return n, i, spaced
}

func unescapeJSONIntoStackBufMasked(src, dst []byte) (int, [4]uint64) {
	var m [4]uint64
	// This byte-oriented view permits a bounded prefix and preserves
	// unknown escapes. Its caller has no UTF-8 or whole-field guarantee.
	out, _, _ := byteStringPlan.Decode(dst[:0:len(dst)], src, &m)
	return len(out), m
}

func matchTextualDeserializationView(s []byte) (SerializedContentFlags, string, bool) {
	return matchTextualDeserializationViewMasked(s, [4]uint64{}, false)
}

func matchTextualDeserializationViewMasked(s []byte, mask [4]uint64, hasMask bool) (SerializedContentFlags, string, bool) {
	ser, chain, st := matchTextualDeserializationViewMaskedState(s, mask, hasMask)
	return ser, chain, st == serialStateConfirmedThreat
}

func matchTextualDeserializationViewMaskedState(s []byte, mask [4]uint64, hasMask bool) (SerializedContentFlags, string, serializationState) {
	return matchTextualView(s, mask, hasMask, true)
}

func matchTextualView(s []byte, mask [4]uint64, hasMask, directObject bool) (SerializedContentFlags, string, serializationState) {
	has := func(c byte) bool { return !hasMask || mask[c>>6]&(uint64(1)<<(c&63)) != 0 }
	const digitBits = uint64(0x3ff) << '0'
	var ser SerializedContentFlags
	var st serializationState

	// 1. PHP Arbitrary-Length Serialized Object / Custom Serializable: O:+?<len>:"<ClassName>": or C:+?<len>:"<ClassName>":
	if directObject && has('"') && has(':') && (!hasMask || mask[0]&digitBits != 0) && (has('O') || has('o') || has('C') || has('c')) {
		if found, threat, complete := classifyPHPSerializedObjectState(s); found {
			ser |= SerializedPHPObject
			if threat {
				return ser, "php_serialized_pop_gadget", serialStateConfirmedThreat
			}
			if complete {
				st = mergeSerializationState(st, serialStateVerifiedBenign)
			} else {
				st = mergeSerializationState(st, serialStateIncomplete)
			}
		}
	}

	// 2. Jackson DefaultTyping 2-tuple polymorphic array: ["com.pkg.ClassName", { ... }]
	if has('[') && has('"') && has('.') && has(',') {
		if fqcn, ok := extractJacksonPolymorphicArrayFQCN(s); ok {
			ser |= SerializedJavaJSONPoly
			if isDangerousJavaPolymorphicSink(fqcn, s) {
				return ser, "jackson_polymorphic_gadget", serialStateConfirmedThreat
			}
			if bytes.LastIndexByte(s, ']') <= bytes.IndexByte(s, '[') {
				st = mergeSerializationState(st, serialStateIncomplete)
			} else {
				st = mergeSerializationState(st, classifyJavaClassBenignTrust(fqcn))
			}
		}
	}

	// 3. .NET Json.NET "$type" / ASP.NET "__type": "Namespace.Type, Assembly" OR Java "$type" polymorphic discriminator
	if directObject && (has('$') || has('_')) && has('"') && has(':') {
		if sDotNet, stDotNet := classifyDollarTypeFieldState(s); sDotNet != 0 {
			ser |= sDotNet
			if stDotNet == serialStateConfirmedThreat {
				return ser, "dotnet_or_java_dollar_type_gadget", serialStateConfirmedThreat
			}
			st = mergeSerializationState(st, stDotNet)
		}
	}

	// 4. Fastjson "@type" & Jackson "@class" polymorphic JSON discriminators (exempting schema.org JSON-LD)
	if directObject && has('@') && has('"') && has(':') {
		if sPoly, chain, stPoly := classifyJavaJSONTypeDiscriminatorState(s); sPoly != 0 {
			ser |= sPoly
			if stPoly == serialStateConfirmedThreat {
				return ser, chain, serialStateConfirmedThreat
			}
			st = mergeSerializationState(st, stPoly)
		}
	}

	// 5. Java XMLDecoder, XStream (<dynamic-proxy>, <pkg.ClassName>...), & SnakeYAML/PyYAML (!!pkg.Class)
	if has('!') || (has('<') && (has('.') || has('-') || has('j') || has('J'))) {
		if sXML, chain, stXML := classifyXMLAndYAMLDeserializationMaskedState(s, mask, hasMask); sXML != 0 || stXML == serialStateConfirmedThreat {
			ser |= sXML
			if stXML == serialStateConfirmedThreat {
				return ser, chain, serialStateConfirmedThreat
			}
			st = mergeSerializationState(st, stXML)
		}
	}

	if !directObject {
		return ser, "", st
	}
	// 6. Nested JSON / Query Prototype Pollution & CRS 944240 runtime gadget keys
	const ctorProtoLowerMask = (uint64(1) << ('c' - 64)) | (uint64(1) << ('o' - 64)) | (uint64(1) << ('n' - 64)) |
		(uint64(1) << ('s' - 64)) | (uint64(1) << ('t' - 64)) | (uint64(1) << ('r' - 64)) | (uint64(1) << ('u' - 64)) |
		(uint64(1) << ('p' - 64)) | (uint64(1) << ('y' - 64)) | (uint64(1) << ('e' - 64))
	if has('"') {
		canProto := has('_') && has(':') && (!hasMask || (mask[1]&protoLower) == protoLower)
		canCtor := !hasMask || (mask[1]&ctorProtoLowerMask) == ctorProtoLowerMask
		if canProto || canCtor {
			pk := deserProtoKeyPlan.Scan(s)
			if canProto && pk&(1<<deserProtoKeyDunder) != 0 && bytes.IndexByte(s, ':') >= 0 {
				return ser, "js_prototype_pollution", serialStateConfirmedThreat
			}
			if canCtor && pk&((1<<deserProtoKeyCtor)|(1<<deserProtoKeyProto)) == ((1<<deserProtoKeyCtor)|(1<<deserProtoKeyProto)) {
				return ser, "js_prototype_pollution", serialStateConfirmedThreat
			}
		}
	}
	foldedAlpha := mask[1] | ((mask[1] & (uint64(0x3ffffff) << 1)) << 32)
	if has('.') && (has('"') || has('{') || has(':') || has('<')) &&
		(!hasMask || (foldedAlpha&invokerCommonLetters) == invokerCommonLetters) &&
		((!hasMask || (foldedAlpha&invokerVKM) == invokerVKM) && containsMIMEFoldASCII(s, "invokertransformer") &&
			(containsMIMEFoldASCII(s, "runtime.invokertransformer") || containsMIMEFoldASCII(s, "functors.invokertransformer")) ||
			(!hasMask || (foldedAlpha&instUCYS) == instUCYS) && containsMIMEFoldASCII(s, "functors.instantiatefactory")) {
		return ser | SerializedJavaJSONPoly, "java_invokertransformer_gadget", serialStateConfirmedThreat
	}

	return ser, "", st
}

func hasAnyPHPSerializedObject(b []byte) bool {
	found, _ := classifyPHPSerializedObject(b)
	return found
}

func matchPHPSerializedObject(b []byte) bool {
	found, dangerous := classifyPHPSerializedObject(b)
	return found && dangerous
}

func isLikelyJavaGadgetFQCN(s []byte) bool {
	return isValidJavaFQCN(s)
}

// classifyPHPSerializedObject validates `O:+?<len>:"<ClassName>":` or `C:+?<len>:"<ClassName>":`
// verifying exact byte length of <ClassName>, and separates benign value objects (stdClass, DateTime)
// from POP/framework/magic-method/execution chains.
func classifyPHPSerializedObject(b []byte) (found bool, dangerous bool) {
	found, dangerous, _ = classifyPHPSerializedObjectState(b)
	return found, dangerous
}

func classifyPHPSerializedObjectState(b []byte) (found bool, dangerous bool, complete bool) {
	complete = true
	for pos := 0; pos+6 <= len(b); {
		rel, _ := deserPHPColonQuotePlan.FindFirst(b[pos:])
		if rel < 0 {
			break
		}
		j := pos + rel
		pos = j + 2
		if j < 3 || b[j-1] < '0' || b[j-1] > '9' {
			continue
		}
		dStart := j - 1
		for dStart > 0 && b[dStart-1] >= '0' && b[dStart-1] <= '9' && j-dStart < 5 {
			dStart--
		}
		if dStart > 0 && b[dStart-1] >= '0' && b[dStart-1] <= '9' {
			continue
		}
		hasPlus := false
		cPos := dStart - 1
		if cPos >= 0 && b[cPos] == '+' {
			hasPlus = true
			cPos--
		}
		if cPos < 1 || b[cPos] != ':' {
			continue
		}
		i := cPos - 1
		if b[i] != 'O' && b[i] != 'o' && b[i] != 'C' && b[i] != 'c' {
			continue
		}
		if i > 0 && isBase64AlphaNum(b[i-1]) {
			continue
		}
		clsLen := 0
		for k := dStart; k < j; k++ {
			clsLen = clsLen*10 + int(b[k]-'0')
		}
		if clsLen < 2 || clsLen > 256 || j+2+clsLen+2 > len(b) {
			continue
		}
		clsStart := j + 2
		clsEnd := clsStart + clsLen
		if b[clsEnd] != '"' || b[clsEnd+1] != ':' {
			continue
		}
		clsName := b[clsStart:clsEnd]
		if !isValidPHPClassName(clsName) {
			continue
		}
		found = true
		// O:+N:... length-sign bypass or C:N:... custom Serializable or non-stdClass POP class is dangerous
		if hasPlus || b[i] == 'C' || b[i] == 'c' || !isBenignPHPValueClass(clsName) {
			return true, true, true
		}
		rest := b[clsEnd+2:]
		pEnd := 0
		for pEnd < len(rest) && rest[pEnd] >= '0' && rest[pEnd] <= '9' {
			pEnd++
		}
		if pEnd == 0 || pEnd+2 >= len(rest) || rest[pEnd] != ':' || rest[pEnd+1] != '{' || bytes.LastIndexByte(rest[pEnd+2:], '}') < 0 {
			complete = false
			if hasPHPStdClassMaliciousBody(rest) {
				return true, true, false
			}
			continue
		}
		if threatBody, validBody := inspectPHPStdClassFields(rest[pEnd+2:]); threatBody {
			return true, true, true
		} else if !validBody {
			complete = false
		}
	}
	return found, false, complete
}

var (
	phpCommandKeysTerms   = compileTerms("\"cmd\"", "\"command\"", "\"exec\"", "\"shell\"")
	phpCommandValuesTerms = compileTerms("\"id\"", "\"whoami\"", "\"uname\"", "\"ls\"")
)

func hasPHPStdClassMaliciousBody(rest []byte) bool {
	m := deserPHPStdClassPlan.Scan(rest)
	return m&((1<<deserPHPBraceS)|(1<<deserPHPSemiS)) != 0 ||
		(phpCommandKeysTerms.ContainsAny(rest) && phpCommandValuesTerms.ContainsAny(rest)) ||
		m&((1<<deserPHPIdStr)|(1<<deserPHPLsStr)) == ((1<<deserPHPIdStr)|(1<<deserPHPLsStr))
}

func inspectPHPStdClassFields(body []byte) (threat bool, valid bool) {
	// Well-formed canonical stdClass maps are owned by morpheme_counted.go (countedDecision)
	// so contextual attribution & RequiresFieldContext are preserved. Only flag non-canonical
	// PHP 'S:' hex-string evasion or length-corrupted stdClass frames carrying shell commands.
	if len(body) >= 4 && (body[0] == 'S' && body[1] == ':' || deserPHPStdClassPlan.Scan(body)&(1<<deserPHPSemiS) != 0) {
		return true, true
	}
	valid = true
	for i := 0; i < len(body); {
		if body[i] == '}' {
			break
		}
		switch body[i] {
		case 's':
			if i+4 >= len(body) || body[i+1] != ':' {
				return false, false
			}
			k := i + 2
			sLen := 0
			for k < len(body) && body[k] >= '0' && body[k] <= '9' && k-(i+2) < 6 {
				sLen = sLen*10 + int(body[k]-'0')
				k++
			}
			if k == i+2 || k+1+sLen+2 > len(body) || body[k] != ':' || body[k+1] != '"' ||
				body[k+2+sLen] != '"' || body[k+2+sLen+1] != ';' {
				if hasPHPStdClassMaliciousBody(body) {
					return true, false
				}
				return false, false
			}
			i = k + 2 + sLen + 2
		default:
			return false, valid
		}
	}
	return false, valid
}

func isBenignPHPValueClass(cls []byte) bool {
	return eqFoldASCII(cls, "stdClass") || eqFoldASCII(cls, "DateTime") ||
		eqFoldASCII(cls, "DateTimeImmutable") || eqFoldASCII(cls, "DateTimeZone")
}

func isValidPHPClassName(cls []byte) bool {
	for i := 0; i < len(cls); i++ {
		c := cls[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '\\' {
			continue
		}
		return false
	}
	return (cls[0] >= 'a' && cls[0] <= 'z') || (cls[0] >= 'A' && cls[0] <= 'Z') || cls[0] == '_' || cls[0] == '\\'
}

func extractJacksonPolymorphicArrayFQCN(b []byte) ([]byte, bool) {
	for i := 0; i+12 < len(b); i++ {
		next := bytes.IndexByte(b[i:], '[')
		if next < 0 || next >= len(b)-i-12 {
			break
		}
		i += next
		j := i + 1
		for j < len(b) && b[j] <= ' ' {
			j++
		}
		if j >= len(b) || b[j] != '"' {
			continue
		}
		endQ := bytes.IndexByte(b[j+1:min(len(b), j+192)], '"')
		if endQ < 7 {
			continue
		}
		fqcn := b[j+1 : j+1+endQ]
		if !isValidJavaFQCN(fqcn) {
			continue
		}
		k := j + 1 + endQ + 1
		for k < len(b) && b[k] <= ' ' {
			k++
		}
		if k >= len(b) || b[k] != ',' {
			continue
		}
		k++
		for k < len(b) && b[k] <= ' ' {
			k++
		}
		if k < len(b) && (b[k] == '{' || b[k] == '[') {
			return fqcn, true
		}
	}
	return nil, false
}

func isValidJavaFQCN(s []byte) bool {
	if len(s) > 2 && s[0] == '[' {
		s = s[1:]
	}
	if len(s) > 3 && s[0] == 'L' && s[len(s)-1] == ';' {
		s = s[1 : len(s)-1]
	}
	dots := 0
	segStart := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '.' || c == '/' {
			if i == segStart {
				return false
			}
			dots++
			segStart = i + 1
			continue
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$') {
			return false
		}
	}
	if dots < 2 || segStart >= len(s) {
		return false
	}
	firstChar := s[0]
	lastFirst := s[segStart]
	if !(firstChar >= 'a' && firstChar <= 'z') {
		return false
	}
	if lastFirst >= 'A' && lastFirst <= 'Z' {
		return true
	}
	return hasCanonicalJavaRootPackage(s, s[segStart:])
}

func hasCanonicalJavaRootPackage(s, lastSeg []byte) bool {
	if eqFoldASCII(s, "java.lang.class") {
		return true
	}
	if len(lastSeg) < 3 {
		return false
	}
	switch string(lastSeg) {
	case "yaml", "yml", "json", "xml", "xsd", "wsdl", "html", "htm", "txt", "log",
		"properties", "conf", "cfg", "ini", "jar", "war", "class", "java", "jsp",
		"php", "sql", "csv", "png", "jpg", "svg", "pdf", "zip", "tar", "dtd":
		return false
	}
	for _, pfx := range [...]string{
		"java.", "javax.", "jakarta.", "jdk.", "sun.", "com.sun.",
		"org.apache.", "org.springframework.", "org.codehaus.", "org.hibernate.",
		"org.jboss.", "org.quartz.", "org.mozilla.", "org.aspectj.", "org.python.", "org.yaml.",
		"com.alibaba.", "com.fasterxml.", "com.mchange.", "com.mysql.", "com.zaxxer.",
		"com.caucho.", "com.thoughtworks.", "ch.qos.logback.",
		"ognl.", "bsh.", "groovy.", "clojure.", "scala.",
	} {
		if hasPrefixFoldASCII(s, pfx) {
			return true
		}
	}
	return false
}

var (
	javaTypeSinksTerms = compileTerms(
		"jndi", "rowset", "datasource", ".driver", "drivermanager", ".jdbc.",
		"java.lang.autocloseable", "java.lang.class", "transactionmanager", "usertransaction", "jta.",
		"rmi.", "rmiconnector", "corba", "iiop", "naming.", "referenceindirector", "referencemaker",
		"referenceable", "referencebean", "advisedsupport", "hotswappable", "targetsource",
		"invocationhandler", "aopproxy", "clientinterceptor", "serviceexporter", "remoting.",
		"functors", "transformer", "lazymap", "tiedmapentry", "beancomparator", "templatesimpl",
		"translet", "bcel", "xmldecoder", "processbuilder", "java.lang.runtime", "scriptengine",
		"groovy.runtime", "methodclosure", "convertedclosure", "bsh.", "beanshell",
		"mozilla.javascript", "rhino", "javassist", "bytebuddy", "aspectj.weaver",
		"storeablecachingmap", "diskfileitem", "deferredfileoutputstream", "c3p0", "mchange.v2",
		"hikari", "druid.pool.", "druiddatasource", "druidxadatasource", "druidabstractdatasource",
		"ibatis.datasource", "commons.dbcp", "catalina.realm", "catalina.users", "userdatabase",
		"shiro.realm", "logback.classic.sift", "logback.core.db", "commons.configuration", "xalan.",
		"unixprintservice", "nashorn.", "nativestring", "cipherinputstream",
		"xmlmessage$xmldatasource", "java.net.inet", "java.net.url", "classloader", " filewriter",
		"fileoutputstream",
	)
	javaEndpointTerms = compileTerms(
		"ldap://", "ldaps://", "rmi://", "iiop://", "corbaname:", "jdbc:", "$$bcel$$",
		"java.naming.provider.url", "java.naming.factory", "autodeserialize", "initsql",
		"runscript from", "shellexec",
	)
)

// isDangerousJavaPolymorphicSink distinguishes dangerous Fastjson / Jackson / XStream / Hessian
// gadget classes and remote lookup/JDBC/execution sinks from benign serialized value/config beans.
func isDangerousJavaPolymorphicSink(fqcn, fullView []byte) bool {
	// L...; or [com... JNI/array Fastjson autoType obfuscation is inherently an exploit bypass
	if len(fqcn) > 3 && (fqcn[0] == '[' || (fqcn[0] == 'L' && fqcn[len(fqcn)-1] == ';')) {
		return true
	}
	if javaTypeSinksTerms.ContainsAny(fqcn) {
		return true
	}
	if javaEndpointTerms.ContainsAny(fullView) {
		return true
	}
	return false
}

func classifyDollarTypeFieldState(b []byte) (SerializedContentFlags, serializationState) {
	idx, _ := deserDollarTypePlan.FindFirst(b)
	keyLen := 7
	if idx < 0 {
		idx, _ = deserDunderTypePlan.FindFirst(b)
		keyLen = 8
	}
	if idx < 0 {
		return 0, serialStateNone
	}
	typeSpec, ok := extractJSONStringValueAfterColon(b[idx+keyLen:])
	if !ok {
		return 0, serialStateNone
	}
	closed := bytes.LastIndexByte(b, '}') > idx
	// .NET Json.NET assembly-qualified type: "Namespace.TypeName, AssemblyName"
	if bytes.IndexByte(typeSpec, '.') > 0 && bytes.IndexByte(typeSpec, ',') > 0 {
		if hasDangerousDotNetGadget(typeSpec) || hasDangerousDotNetGadget(b) {
			return SerializedDotNet, serialStateConfirmedThreat
		}
		if !closed {
			return SerializedDotNet, serialStateIncomplete
		}
		return SerializedDotNet, classifyBenignDotNetTypeSpec(typeSpec)
	}
	// Fastjson2 / Jackson custom "$type": "org.pkg.Class"
	if isValidJavaFQCN(typeSpec) {
		if isDangerousJavaPolymorphicSink(typeSpec, b) {
			return SerializedJavaJSONPoly, serialStateConfirmedThreat
		}
		if !closed {
			return SerializedJavaJSONPoly, serialStateIncomplete
		}
		return SerializedJavaJSONPoly, classifyJavaClassBenignTrust(typeSpec)
	}
	return 0, serialStateNone
}

func classifyJavaJSONTypeDiscriminatorState(b []byte) (SerializedContentFlags, string, serializationState) {
	var ser SerializedContentFlags
	var st serializationState
	lastBrace := bytes.LastIndexByte(b, '}')
	// Check both Fastjson "@type" and Jackson "@class" (iterating over all occurrences in nested JSON)
	for _, entry := range [...]struct {
		key  string
		plan *ragel.BytePatternPlan
	}{
		{`"@type"`, deserAtTypePlan},
		{`"@class"`, deserAtClassPlan},
	} {
		key := entry.key
		baseOff := 0
		rem := b
		for len(rem) > len(key)+6 {
			idx, _ := entry.plan.FindFirst(rem)
			if idx < 0 {
				break
			}
			absIdx := baseOff + idx
			after := rem[idx+len(key):]
			baseOff += idx + len(key)
			rem = after
			typeVal, ok := extractJSONStringValueAfterColon(after)
			if !ok {
				continue
			}
			if !isValidJavaFQCN(typeVal) {
				// Simple JSON-LD noun (e.g. "@context":"https://schema.org", "@type":"NewsArticle") -> not Java serialization
				continue
			}
			ser |= SerializedJavaJSONPoly
			if isDangerousJavaPolymorphicSink(typeVal, b) {
				if key == `"@class"` {
					return ser, "jackson_at_class_gadget", serialStateConfirmedThreat
				}
				return ser, "fastjson_autotype_gadget", serialStateConfirmedThreat
			}
			if lastBrace <= absIdx {
				st = mergeSerializationState(st, serialStateIncomplete)
			} else {
				st = mergeSerializationState(st, classifyJavaClassBenignTrust(typeVal))
			}
		}
	}
	return ser, "", st
}

func extractJSONStringValueAfterColon(rest []byte) ([]byte, bool) {
	for len(rest) > 0 && rest[0] <= ' ' {
		rest = rest[1:]
	}
	if len(rest) == 0 || rest[0] != ':' {
		return nil, false
	}
	rest = rest[1:]
	for len(rest) > 0 && rest[0] <= ' ' {
		rest = rest[1:]
	}
	if len(rest) < 4 || rest[0] != '"' {
		return nil, false
	}
	endQ := bytes.IndexByte(rest[1:min(len(rest), 256)], '"')
	if endQ < 3 {
		return nil, false
	}
	return rest[1 : 1+endQ], true
}

func classifyXMLAndYAMLDeserialization(b []byte) (SerializedContentFlags, string, bool) {
	return classifyXMLAndYAMLDeserializationMasked(b, [4]uint64{}, false)
}

func classifyXMLAndYAMLDeserializationMasked(b []byte, mask [4]uint64, hasMask bool) (SerializedContentFlags, string, bool) {
	ser, chain, st := classifyXMLAndYAMLDeserializationMaskedState(b, mask, hasMask)
	return ser, chain, st == serialStateConfirmedThreat
}

// stripXMLCommentsInto removes XML comments (`<!-- ... -->`) outside quoted tag attributes
// while preserving `<![CDATA[ ... ]]>` and quote-protected attribute values.
func stripXMLCommentsInto(dst, src []byte) []byte {
	out, _ := deserXMLStripPlan.StripInto(dst, src)
	return out
}

func findXMLTagCloseQuoteAware(s []byte) int {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
		} else if c == '>' {
			return i
		}
	}
	return -1
}

func findSpringBeanBodyEnd(s []byte) (int, bool) {
	depth := 1
	for i := 0; i+5 < len(s); i++ {
		rel := bytes.IndexByte(s[i:], '<')
		if rel < 0 {
			break
		}
		i += rel
		if i+6 <= len(s) && s[i+1] == '/' && eqFoldASCII(s[i+2:i+6], "bean") && (i+6 < len(s) && (s[i+6] == '>' || s[i+6] <= ' ')) {
			depth--
			if depth == 0 {
				return i, true
			}
			i += 6
			continue
		}
		if i+5 < len(s) && eqFoldASCII(s[i+1:i+5], "bean") && (s[i+5] <= ' ' || s[i+5] == '>' || s[i+5] == '/') {
			closeIdx := findXMLTagCloseQuoteAware(s[i+5:])
			if closeIdx < 0 {
				break
			}
			if closeIdx == 0 || s[i+5+closeIdx-1] != '/' {
				depth++
			}
			i += 5 + closeIdx
		}
	}
	return len(s), false
}

func extractXMLClassAttr(attrSpan []byte) ([]byte, bool) {
	for i := 0; i+7 < len(attrSpan); i++ {
		if !eqFoldASCII(attrSpan[i:i+5], "class") {
			continue
		}
		if i > 0 {
			prev := attrSpan[i-1]
			if (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') || (prev >= '0' && prev <= '9') || prev == '-' || prev == '_' || prev == ':' {
				continue
			}
		}
		j := i + 5
		for j < len(attrSpan) && attrSpan[j] <= ' ' {
			j++
		}
		if j >= len(attrSpan) || attrSpan[j] != '=' {
			continue
		}
		j++
		for j < len(attrSpan) && attrSpan[j] <= ' ' {
			j++
		}
		if j >= len(attrSpan) || (attrSpan[j] != '"' && attrSpan[j] != '\'') {
			continue
		}
		q := attrSpan[j]
		after := attrSpan[j+1:]
		qEnd := bytes.IndexByte(after, q)
		if qEnd > 4 {
			return after[:qEnd], true
		}
	}
	return nil, false
}

var springExpressionsTerms = compileTerms(
	"t(", "new ", "getruntime", "processbuilder", ".exec(", ".forname(", ".getclass(",
	"classloader", "scriptengine", "initialcontext",
)

func hasActiveSpringSpELOrJNDI(span []byte) bool {
	if len(span) < 6 {
		return false
	}
	if containsMIMEFoldASCII(span, "${jndi:") {
		return true
	}
	rem := span
	for len(rem) >= 6 {
		idx, _ := deserHashBracePlan.FindFirst(rem)
		if idx < 0 {
			break
		}
		expr := rem[idx+2:]
		if end := bytes.IndexByte(expr, '}'); end >= 0 {
			expr = expr[:end]
		}
		if springExpressionsTerms.ContainsAny(expr) {
			return true
		}
		rem = rem[idx+2:]
	}
	return false
}

var (
	springFactoryOpsTerms = compileTerms(
		"factory-method=\"exec\"", "factory-method='exec'", "factory-method=\"getruntime\"",
		"factory-method='getruntime'", "factory-method=\"forname\"", "factory-method='forname'",
	)
	springContextClassesTerms = compileTerms(
		"classpathxmlapplicationcontext", "filesystemxmlapplicationcontext",
		"genericxmlapplicationcontext",
	)
	springBodyTargetsTerms = compileTerms(
		"getruntime", "processbuilder", "exec", "forname", "defineclass", "initialcontext",
		"scriptengine", "urlclassloader",
	)
	springAttributeTargetsTerms = compileTerms("getruntime", "processbuilder", "exec", "forname", "defineclass", "initialcontext")
)

func isDangerousSpringBeanNode(clsAttr, attrSpan, nodeBody []byte) bool {
	if hasActiveSpringSpELOrJNDI(attrSpan) || hasActiveSpringSpELOrJNDI(nodeBody) {
		return true
	}
	if springFactoryOpsTerms.ContainsAny(attrSpan) {
		return true
	}
	if len(clsAttr) == 0 {
		return false
	}
	if isDangerousJavaPolymorphicSink(clsAttr, nodeBody) || isDangerousJavaPolymorphicSink(clsAttr, attrSpan) {
		return true
	}
	if springContextClassesTerms.ContainsAny(clsAttr) {
		return true
	}
	if containsMIMEFoldASCII(clsAttr, "methodinvoking") &&
		(springBodyTargetsTerms.ContainsAny(nodeBody) ||
			springAttributeTargetsTerms.ContainsAny(attrSpan)) {
		return true
	}
	return false
}

const (
	xmlReadXmlExecution = iota
	xmlReadJavaRoot
	xmlReadObject
	xmlReadNew
	xmlReadDecoder
	xmlReadClass
	xmlReadVoid
	xmlReadDynamicProxy
	xmlReadHandler
	xmlReadSortedSet
	xmlReadIface
	xmlReadHandlerElement
	xmlReadBuilder
	xmlReadEvent
)

var xmlObjectTerms = compileTermGroups([][]string{
	xmlReadXmlExecution:   {"processbuilder", "runtime", "exec", "socket", "urlclassloader", "fileoutputstream", "jndi"},
	xmlReadJavaRoot:       {"<java"},
	xmlReadObject:         {"<object"},
	xmlReadNew:            {"<new"},
	xmlReadDecoder:        {"xmldecoder"},
	xmlReadClass:          {"class="},
	xmlReadVoid:           {"<void"},
	xmlReadDynamicProxy:   {"<dynamic-proxy"},
	xmlReadHandler:        {"<event-handler"},
	xmlReadSortedSet:      {"<sorted-set"},
	xmlReadIface:          {"<interface>"},
	xmlReadHandlerElement: {"<handler"},
	xmlReadBuilder:        {"processbuilder"},
	xmlReadEvent:          {"eventhandler"},
})

var (
	yamlObjectTagsTerms = compileTerms(
		"gem::", "erb", "deprecatedinstancevariableproxy", "activesupport::", "net::writeadapter",
		"net::bufferedio", "webrick", "drb::", "open3", "kernel", "tempfile", "rack::",
	)
	yamlInvocationsTerms = compileTerms("apply:", "new:", "os.", "posix.", "subprocess.", "builtins.", "eval", "exec")
	yamlProcessTerms     = compileTerms("os.system", "subprocess", "popen")
)

func classifyXMLAndYAMLDeserializationMaskedState(b []byte, mask [4]uint64, hasMask bool) (SerializedContentFlags, string, serializationState) {
	has := func(c byte) bool { return !hasMask || mask[c>>6]&(uint64(1)<<(c&63)) != 0 }
	if has('!') {
		// 0. Ruby Psych YAML `!ruby/object:` / `!ruby/hash:` / `!ruby/struct:` polymorphic tags
		if (has('r') || has('R')) && has('/') {
			if idx, _ := deserRubyYAMLPlan.FindFirst(b); idx >= 0 {
				rest := b[idx+6:]
				if yamlObjectTagsTerms.ContainsAny(rest) {
					return SerializedRubyMarshal, "ruby_yaml_psych_gadget", serialStateConfirmedThreat
				}
				return SerializedRubyMarshal, "", serialStateUnknown
			}
		}
		// 1. SnakeYAML / PyYAML / Symfony YAML polymorphic `!!pkg.Class` or `!<tag:yaml.org,2002:...>`
		var sawYAMLSer SerializedContentFlags
		var yamlState serializationState
		yRem := b
		for yamlTags := 0; len(yRem) > 4 && yamlTags < 8; yamlTags++ {
			var yamlRest []byte
			if idx, _ := deserYAMLBangPlan.FindFirst(yRem); idx >= 0 {
				yamlRest = yRem[idx+2:]
				yRem = yRem[idx+2:]
			} else if idx, _ := deserYAMLTagURIPlan.FindFirst(yRem); idx >= 0 {
				off := idx + len("!<tag:yaml.org,2002:")
				yamlRest = yRem[off:]
				yRem = yRem[off:]
			} else {
				break
			}
			if len(yamlRest) == 0 {
				break
			}
			end := 0
			for end < len(yamlRest) && end < 160 {
				c := yamlRest[end]
				if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '$' || c == '/' || c == ':' {
					end++
				} else {
					break
				}
			}
			tag := yamlRest[:end]
			if hasPrefixFoldASCII(tag, "php/object") {
				return SerializedPHPObject, "yaml_php_object_gadget", serialStateConfirmedThreat
			}
			if hasPrefixFoldASCII(tag, "python/object") || hasPrefixFoldASCII(tag, "python/name") || hasPrefixFoldASCII(tag, "python/module") {
				if yamlInvocationsTerms.ContainsAny(tag) ||
					yamlProcessTerms.ContainsAny(b) {
					return SerializedPythonPickle, "pyyaml_object_gadget", serialStateConfirmedThreat
				}
				sawYAMLSer |= SerializedPythonPickle
				yamlState = mergeSerializationState(yamlState, serialStateUnknown)
				continue
			}
			if isValidJavaFQCN(tag) {
				if isDangerousJavaPolymorphicSink(tag, b) || containsMIMEFoldASCII(tag, "scriptengine") {
					return SerializedJavaXML, "snakeyaml_constructor_gadget", serialStateConfirmedThreat
				}
				sawYAMLSer |= SerializedJavaXML
				yamlState = mergeSerializationState(yamlState, classifyJavaClassBenignTrust(tag))
			}
		}
		if sawYAMLSer != 0 && !has('<') {
			return sawYAMLSer, "", yamlState
		}
	}

	if !has('<') || (!hasMask && bytes.IndexByte(b, '<') < 0) {
		return 0, "", serialStateNone
	}

	rawScan := b[:min(len(b), 4096)]
	scan := rawScan
	var xmlCleanBuf [4096]byte
	if has('!') && has('-') && deserXMLCommentOpenPlan.HasAny(rawScan) {
		scan = stripXMLCommentsInto(xmlCleanBuf[:], rawScan)
		if len(scan) == 0 {
			return 0, "", serialStateNone
		}
	}

	nodes := xmlObjectTerms.read(scan)
	// 2. Java XMLDecoder (<java ...><object/new/void class=...>)
	if (has('j') || has('J')) && (has('v') || has('V')) && nodes.has(xmlReadJavaRoot) &&
		(nodes.has(xmlReadObject) || nodes.has(xmlReadNew) || nodes.has(xmlReadDecoder)) &&
		(nodes.has(xmlReadClass) || nodes.has(xmlReadVoid)) {
		if isDangerousJavaPolymorphicSink(scan, scan) || nodes.has(xmlReadXmlExecution) {
			return SerializedJavaXML, "java_xmldecoder_gadget", serialStateConfirmedThreat
		}
		return SerializedJavaXML, "", serialStateUnknown
	}

	// 3. XStream dynamic-proxy / event-handler / sorted-set (<handler class="..."> or <handler>)
	foldedAlpha := mask[1] | ((mask[1] & (uint64(0x3ffffff) << 1)) << 32)
	const (
		dynProxyAlpha = (uint64(1) << ('d' - 64)) | (uint64(1) << ('y' - 64)) | (uint64(1) << ('n' - 64)) | (uint64(1) << ('m' - 64)) | (uint64(1) << ('p' - 64)) | (uint64(1) << ('x' - 64))
		evtHdlrAlpha  = (uint64(1) << ('e' - 64)) | (uint64(1) << ('v' - 64)) | (uint64(1) << ('h' - 64)) | (uint64(1) << ('d' - 64)) | (uint64(1) << ('l' - 64))
		sortedAlpha   = (uint64(1) << ('s' - 64)) | (uint64(1) << ('o' - 64)) | (uint64(1) << ('r' - 64)) | (uint64(1) << ('t' - 64)) | (uint64(1) << ('d' - 64))
	)
	if has('-') && ((!hasMask || (foldedAlpha&dynProxyAlpha) == dynProxyAlpha) && nodes.has(xmlReadDynamicProxy) ||
		(!hasMask || (foldedAlpha&evtHdlrAlpha) == evtHdlrAlpha) && nodes.has(xmlReadHandler) ||
		(!hasMask || (foldedAlpha&sortedAlpha) == sortedAlpha) && nodes.has(xmlReadSortedSet)) &&
		(nodes.has(xmlReadIface) || nodes.has(xmlReadHandlerElement) || nodes.has(xmlReadBuilder) || nodes.has(xmlReadEvent)) {
		return SerializedJavaXML, "xstream_proxy_handler_gadget", serialStateConfirmedThreat
	}

	// 4. XStream arbitrary root/nested FQCN element (`<org.pkg.ClassName>`) & node-scoped Spring `<bean>`
	if !has('.') && !has('#') && !has('$') {
		return 0, "", serialStateNone
	}
	var serializedJavaXMLFlag bool
	var xmlState serializationState
	for i := 0; i+6 < len(scan); i++ {
		next := bytes.IndexByte(scan[i:], '<')
		if next < 0 || next >= len(scan)-i-6 {
			break
		}
		i += next
		if scan[i+1] == '/' || scan[i+1] == '?' || scan[i+1] == '!' {
			if sp, ok := deserXMLCDATAPlan.MatchAt(scan, i); ok {
				i = sp.CloseEnd - 1
				continue
			} else if sp.OpenStart == i {
				break
			}
			gt := bytes.IndexByte(scan[i+2:], '>')
			if gt < 0 {
				break
			}
			i += 2 + gt
			continue
		}
		end := i + 1
		hasDot := false
		for end < len(scan) && end-(i+1) < 160 {
			c := scan[end]
			if c == '>' || c == '/' || c <= ' ' {
				break
			}
			if c == '.' {
				hasDot = true
			}
			end++
		}
		if end >= len(scan) {
			break
		}
		tag := scan[i+1 : end]
		tagClose := findXMLTagCloseQuoteAware(scan[end:])
		if hasDot {
			if isValidJavaFQCN(tag) {
				serializedJavaXMLFlag = true
				elemView := scan[i:]
				if isDangerousJavaPolymorphicSink(tag, elemView) {
					return SerializedJavaXML, "xstream_fqcn_gadget", serialStateConfirmedThreat
				}
				if tagClose < 0 {
					xmlState = mergeSerializationState(xmlState, serialStateIncomplete)
				} else {
					selfClosed := tagClose > 0 && scan[end+tagClose-1] == '/'
					hasCloseTag := selfClosed || ragel.IndexBytes(scan[end+tagClose+1:], tag) >= 0 && deserXMLClosePrefixPlan.HasAny(scan[end+tagClose+1:])
					if !hasCloseTag {
						xmlState = mergeSerializationState(xmlState, serialStateIncomplete)
					} else {
						xmlState = mergeSerializationState(xmlState, classifyJavaClassBenignTrust(tag))
					}
				}
			}
			if tagClose >= 0 {
				i = end + tagClose
			} else {
				i = end
			}
			continue
		}
		if tagClose < 0 {
			break
		}
		attrSpan := scan[end : end+tagClose]
		selfClosed := tagClose > 0 && scan[end+tagClose-1] == '/'
		if eqFoldASCII(tag, "bean") {
			var nodeBody []byte
			if !selfClosed && end+tagClose+1 < len(scan) {
				afterStart := scan[end+tagClose+1:]
				bodyEnd, _ := findSpringBeanBodyEnd(afterStart)
				nodeBody = afterStart[:bodyEnd]
			}
			var clsAttr []byte
			if cls, ok := extractXMLClassAttr(attrSpan); ok && isValidJavaFQCN(cls) {
				clsAttr = cls
			}
			if isDangerousSpringBeanNode(clsAttr, attrSpan, nodeBody) {
				return SerializedJavaXML, "spring_xml_bean_gadget", serialStateConfirmedThreat
			}
			// Do not step past nested <bean> children; advance only past this <bean ...> start tag.
			i = end + tagClose
			continue
		}
		if len(attrSpan) >= 12 {
			if clsAttr, ok := extractXMLClassAttr(attrSpan); ok && isValidJavaFQCN(clsAttr) {
				serializedJavaXMLFlag = true
				elemView := scan[i:]
				if isDangerousJavaPolymorphicSink(clsAttr, elemView) {
					return SerializedJavaXML, "xstream_class_attr_gadget", serialStateConfirmedThreat
				}
				xmlState = mergeSerializationState(xmlState, classifyJavaClassBenignTrust(clsAttr))
			}
		}
		i = end + tagClose
	}
	if serializedJavaXMLFlag {
		return SerializedJavaXML, "", xmlState
	}
	return 0, "", serialStateNone
}

// Literal openers all contain a brace. At each brace inspect just
// its two neighbors, including at the ends of a truncated view.
func hasExpressionOpener(b []byte) bool {
	for start := 0; start < len(b); {
		j := bytes.IndexByte(b[start:], '{')
		if j < 0 {
			break
		}
		i := start + j
		if i+1 < len(b) && (b[i+1] == '{' || b[i+1] == '%') ||
			i > 0 && (b[i-1] == '$' || b[i-1] == '%' || b[i-1] == '#') {
			return true
		}
		start = i + 1
	}
	return false
}

// Each percent-escaped opener has %7B as one of two adjacent
// triplets. Search the 7 rather than revisiting every percent sign
// for each opener. A partial triplet never qualifies.
func hasEncodedExpressionOpener(b []byte) bool {
	for start := 1; start+1 < len(b); {
		j := bytes.IndexByte(b[start:len(b)-1], '7')
		if j < 0 {
			break
		}
		i := start + j
		start = i + 1
		if b[i-1] != '%' || b[i+1]|32 != 'b' {
			continue
		}
		if i+4 < len(b) && b[i+2] == '%' && ((b[i+3] == '7' && b[i+4]|32 == 'b') || (b[i+3] == '2' && b[i+4] == '5')) {
			return true
		}
		if i >= 4 && b[i-4] == '%' && b[i-3] == '2' && (b[i-2] == '3' || b[i-2] == '4' || b[i-2] == '5') {
			return true
		}
	}
	return false
}

// matchEscapedExpressionInjection folds octal (\137, \43), hex (\x5f, \u005f), and adjacent
// quote-concatenated ('__glo'~'bals__', '__in'+'it__') literals inside template/EL delimiters.
func matchEscapedExpressionInjection(b []byte) (string, bool) {
	var urlBuf [2048]byte
	hasDelim := hasExpressionOpener(b)
	if !hasDelim && hasEncodedExpressionOpener(b) {
		n := 0
		for i := 0; i < len(b) && n < len(urlBuf); i++ {
			if b[i] == '%' && i+2 < len(b) {
				hi, ok1 := hexNibble(b[i+1])
				lo, ok2 := hexNibble(b[i+2])
				if ok1 && ok2 {
					urlBuf[n] = (hi << 4) | lo
					n++
					i += 2
					continue
				}
			} else if b[i] == '+' {
				urlBuf[n] = ' '
				n++
				continue
			}
			urlBuf[n] = b[i]
			n++
		}
		b = urlBuf[:n]
		hasDelim = hasExpressionOpener(b)
	}
	if !hasDelim {
		return "", false
	}
	hasEsc := bytes.IndexByte(b, '\\') >= 0
	hasConcat := deserConcatExprPlan.HasAny(b)
	if !hasEsc && !hasConcat {
		return "", false
	}
	return foldEscapedExpressionIntoStack(b)
}

var escapedExpressionTerms = compileTerms(
	"__class__", "__mro__", "__subclasses__", "__globals__", "__builtins__", "__import__",
	"__init__", "_memberaccess", "allowstaticmethodaccess", "java.lang.runtime", "processbuilder",
	"getruntime()", "forname(", "getclassloader", "freemarker.template.utility.execute",
)

func foldEscapedExpressionIntoStack(b []byte) (string, bool) {
	var folded [2048]byte
	n := 0
	changed := false
	for i := 0; i < len(b) && n < len(folded); i++ {
		if b[i] == '\\' && i+1 < len(b) {
			// Collapse 1..4 consecutive escaping backslashes (e.g. JSON-wrapped "\\137", "\\x5f", "\\u005f")
			// when immediately followed by a hex, ASCII unicode, or octal character escape.
			esc := i + 1
			for esc < len(b) && esc-i < 4 && b[esc] == '\\' {
				esc++
			}
			if esc < len(b) {
				if b[esc] == '_' || b[esc] == '#' {
					folded[n] = b[esc]
					n++
					i = esc
					changed = true
					continue
				}
				if (b[esc] == 'x' || b[esc] == 'X') && esc+2 < len(b) {
					hi, ok1 := hexNibble(b[esc+1])
					lo, ok2 := hexNibble(b[esc+2])
					if ok1 && ok2 {
						folded[n] = (hi << 4) | lo
						n++
						i = esc + 2
						changed = true
						continue
					}
				}
				if (b[esc] == 'u' || b[esc] == 'U') && esc+4 < len(b) && b[esc+1] == '0' && b[esc+2] == '0' {
					hi, ok1 := hexNibble(b[esc+3])
					lo, ok2 := hexNibble(b[esc+4])
					if ok1 && ok2 {
						folded[n] = (hi << 4) | lo
						n++
						i = esc + 4
						changed = true
						continue
					}
				}
				if b[esc] >= '0' && b[esc] <= '7' {
					octVal := int(b[esc] - '0')
					consumed := 1
					for consumed < 3 && esc+consumed < len(b) && b[esc+consumed] >= '0' && b[esc+consumed] <= '7' {
						next := octVal*8 + int(b[esc+consumed]-'0')
						if next > 127 {
							break
						}
						octVal = next
						consumed++
					}
					if octVal >= 0x20 && octVal <= 0x7e {
						folded[n] = byte(octVal)
						n++
						i = esc + consumed - 1
						changed = true
						continue
					}
				}
			}
		}
		// Collapse adjacent single/double quote concatenation ('__cla'+'ss__' or '__glo' ~ 'bals__')
		if q := b[i]; q == '\'' || q == '"' {
			j := i + 1
			for j < len(b) && b[j] == ' ' {
				j++
			}
			if j < len(b) && (b[j] == '+' || b[j] == '~') {
				j++
				for j < len(b) && b[j] == ' ' {
					j++
				}
				if j < len(b) && b[j] == q {
					i = j
					changed = true
					continue
				}
			}
		}
		folded[n] = b[i]
		n++
	}
	if !changed {
		return "", false
	}
	view := folded[:n]
	if escapedExpressionTerms.ContainsAny(view) {
		return "escaped_expression_gadget", true
	}
	return "", false
}

const (
	markupRefScheme = iota
	markupXslExtension
	markupXslDocument
	markupSsiCommand
	markupSsiLocation
	markupSsiResource
	markupXinclude
	markupHref
	markupEsi
	markupSrc
	markupXslStyle
	markupXslTransform
	markupSsiExec
	markupSsiInclude
	markupDoctype
	markupEntity
)

var markupTerms = compileTermGroups([][]string{
	markupRefScheme: {
		"file:", "http://", "https://", "ftp://", "php:", "jar:", "netdoc:", "/etc/", "c:/",
		"web-inf",
	},
	markupXslExtension: {
		"java.lang.runtime", "processbuilder", "http://xml.apache.org/xalan/java", "php:function",
		"msxsl:script",
	},
	markupXslDocument:  {"document('", "document(\"", "document(&quot;", "document(&apos;"},
	markupSsiCommand:   {"cmd=", "cgi="},
	markupSsiLocation:  {"file=", "virtual="},
	markupSsiResource:  {"/etc/", "..", "web.xml", ".env", "passwd", "win.ini"},
	markupXinclude:     {"xi:include"},
	markupHref:         {"href="},
	markupEsi:          {"<esi:include"},
	markupSrc:          {"src="},
	markupXslStyle:     {"<xsl:stylesheet"},
	markupXslTransform: {"<xsl:transform"},
	markupSsiExec:      {"<!--#exec"},
	markupSsiInclude:   {"<!--#include"},
	markupDoctype:      {"<!doctype"},
	markupEntity:       {"<!entity"},
})

var directoryKeysTerms = compileTerms("uid=", "cn=", "mail=", "objectclass=", "userpassword", "samaccountname", "memberof=", "=*)")

func (facts literalEvidence) classicalMarkup(sample []byte, allowSSRF bool, mask [4]uint64, hasMask bool) (classicalInspectMatch, bool) {
	has := func(c byte) bool { return !hasMask || mask[c>>6]&(uint64(1)<<(c&63)) != 0 }
	foldedAlpha := mask[1] | ((mask[1] & (uint64(0x3ffffff) << 1)) << 32)
	var observed classicalInspectMatch
	if has('<') && (has(':') || has('!')) && (hasMask || bytes.IndexByte(sample, '<') >= 0) {
		tags := facts.terms(markupTerms, sample)
		if has(':') {
			const (
				includAlpha = (uint64(1) << ('i' - 64)) | (uint64(1) << ('n' - 64)) | (uint64(1) << ('c' - 64)) | (uint64(1) << ('l' - 64)) | (uint64(1) << ('u' - 64)) | (uint64(1) << ('d' - 64)) | (uint64(1) << ('e' - 64))
				xiAlpha     = includAlpha | (uint64(1) << ('x' - 64)) | (uint64(1) << ('h' - 64)) | (uint64(1) << ('r' - 64)) | (uint64(1) << ('f' - 64))
				esiAlpha    = includAlpha | (uint64(1) << ('s' - 64)) | (uint64(1) << ('r' - 64))
				xslAlpha    = (uint64(1) << ('x' - 64)) | (uint64(1) << ('s' - 64)) | (uint64(1) << ('l' - 64)) | (uint64(1) << ('t' - 64))
			)
			// 1. XInclude XXE
			if (!hasMask || (foldedAlpha&xiAlpha) == xiAlpha) && has('=') &&
				tags.has(markupXinclude) && tags.has(markupHref) &&
				tags.has(markupRefScheme) {
				return classicalInspectMatch{
					family: ClassXXE, behavior: clsBehXXE,
					chain: "xxe_xinclude_href", isThreat: true,
				}, true
			}
			// 3. Edge-Side Includes (ESI)
			if allowSSRF && (!hasMask || (foldedAlpha&esiAlpha) == esiAlpha) && has('=') &&
				tags.has(markupEsi) && tags.has(markupSrc) {
				return classicalInspectMatch{
					family: ClassSSRF, behavior: clsBehSSRF,
					chain: "esi_include_ssrf", isThreat: true,
				}, true
			}
			// 4. XSLT Runtime / Extension Gadget Execution & External document() XXE
			if (!hasMask || (foldedAlpha&xslAlpha) == xslAlpha) &&
				(tags.has(markupXslStyle) || tags.has(markupXslTransform)) {
				if tags.has(markupXslExtension) {
					return classicalInspectMatch{
						family: ClassSSTI, behavior: clsBehTemplate,
						chain: "xslt_extension_exec", isThreat: true,
					}, true
				}
				if tags.has(markupXslDocument) {
					return classicalInspectMatch{
						family: ClassXXE, behavior: clsBehXXE,
						chain: "xxe_xslt_document", isThreat: true,
					}, true
				}
			}
		}
		// 2. Server-Side Includes (SSI)
		if has('!') && has('-') && has('#') && has('=') &&
			((tags.has(markupSsiExec) && tags.has(markupSsiCommand)) ||
				(tags.has(markupSsiInclude) && tags.has(markupSsiLocation) &&
					tags.has(markupSsiResource))) {
			return classicalInspectMatch{
				family: ClassCMDi, behavior: clsBehCommand,
				chain: "ssi_directive_injection", isThreat: true,
			}, true
		}
		// 2b. XML DTD External Entity / Remote DTD / Internal Entity Expansion Bomb (Billion Laughs)
		if has('!') && (tags.has(markupDoctype) || tags.has(markupEntity)) {
			if chain := classifyClassicalDTDThreat(sample); chain != "" {
				return classicalInspectMatch{
					family: ClassXXE, behavior: clsBehXXE,
					chain: chain, isThreat: true,
				}, true
			}
		}
	}

	// 5. JWT Header Tampering: eyJ<b64url>.<b64url>.[sig] with alg:none / jku / x5u / traversal kid
	if has('e') && has('y') && has('J') && has('.') {
		if idx, _ := deserJWTLeadPlan.FindFirst(sample); idx >= 0 && (idx == 0 || !isBase64AlphaNum(sample[idx-1])) {
			if chain, ok := inspectJWTHdrTamperCold(sample[idx:]); ok {
				return classicalInspectMatch{family: ClassAuthTamper, behavior: clsBehAuthTamper,
					chain: chain, isThreat: true}, true
			} else if chain != "" {
				observed.chain = chain
			}
		}
	}

	// 6. LDAP Search Filter Breakout: `*)(uid=*`, `*)(|(`, `*)(&(`, `)(|(password=`
	if has(')') && has('(') && has('=') && (has('*') || has('|') || has('&')) &&
		deserLDAPBreakoutPlan.HasAny(sample) &&
		(!hasMask || bytes.IndexByte(sample, '=') > 0) &&
		directoryKeysTerms.ContainsAny(sample) {
		return classicalInspectMatch{
			family: ClassNoSQLiLDAPi, behavior: 0,
			chain: "ldap_filter_breakout", isThreat: true,
		}, true
	}

	// 7. Spring4Shell Java BeanWrapper ClassLoader property binding (`class.module.classLoader...`)
	if has('c') && has('l') && has('s') && has('.') && len(sample) <= 1024 && facts.classBinding(sample) {
		return classicalInspectMatch{
			family: ClassDeserialization, behavior: clsBehDeser,
			chain: "spring4shell_classloader_binding", isThreat: true,
		}, true
	}

	return observed, false
}

// classifyClassicalDTDThreat parses W3C XML 1.0 DTD & EntityDecl syntax (after XML comment stripping)
// to detect external SYSTEM/PUBLIC entity resolution, parameter-entity DTD injection, internal entity
// expansion amplification (Billion Laughs / Quadratic Blowup), and remote untrusted DTD loading.
func classifyClassicalDTDThreat(sample []byte) string {
	rawScan := sample[:min(len(sample), 4096)]
	scan := rawScan
	var xmlCleanBuf [4096]byte
	if deserXMLCommentOpenPlan.HasAny(rawScan) {
		scan = stripXMLCommentsInto(xmlCleanBuf[:], rawScan)
		if len(scan) == 0 {
			return ""
		}
	}
	entityDecls := 0
	entityRefsInValues := 0
	hasLargeEntityLiteral := false
	hasParamEntityDecl := false

	for i := 0; i+9 <= len(scan); i++ {
		if scan[i] != '<' || scan[i+1] != '!' {
			continue
		}
		if hasPrefixFoldASCII(scan[i:], "<!entity") && (scan[i+8] <= ' ' || scan[i+8] == '%') {
			entityDecls++
			j := i + 8
			for j < len(scan) && scan[j] <= ' ' {
				j++
			}
			isParam := false
			if j < len(scan) && scan[j] == '%' {
				isParam = true
				hasParamEntityDecl = true
				j++
				for j < len(scan) && scan[j] <= ' ' {
					j++
				}
			}
			// Consume entity Name
			for j < len(scan) && scan[j] > ' ' && scan[j] != '>' && scan[j] != '"' && scan[j] != '\'' {
				j++
			}
			for j < len(scan) && scan[j] <= ' ' {
				j++
			}
			if j >= len(scan) {
				break
			}
			if hasPrefixFoldASCII(scan[j:], "system") || hasPrefixFoldASCII(scan[j:], "public") {
				isPub := hasPrefixFoldASCII(scan[j:], "public")
				j += 6
				if isPub {
					// Skip PubidLiteral first, then inspect SystemLiteral
					_, next, ok := readDTDQuotedLiteral(scan, j)
					if ok {
						j = next
					}
				}
				sysLit, _, ok := readDTDQuotedLiteral(scan, j)
				if ok && isExternalOrSensitiveSystemURI(sysLit) {
					return "xxe_external_entity"
				}
				if isParam && ok && len(sysLit) > 0 {
					return "xxe_parameter_entity_dtd"
				}
				continue
			}
			val, next, ok := readDTDQuotedLiteral(scan, j)
			if !ok {
				continue
			}
			if containsMIMEFoldASCII(val, "<!entity") || containsMIMEFoldASCII(val, "&#x25;") || containsMIMEFoldASCII(val, "&#37;") {
				return "xxe_parameter_entity_expansion"
			}
			refs := countXMLReferencesInLiteral(val)
			entityRefsInValues += refs
			if refs >= 2 {
				return "xxe_entity_expansion"
			}
			if len(val) >= 128 {
				hasLargeEntityLiteral = true
			}
			i = next - 1
		}
	}
	if (entityDecls >= 2 && entityRefsInValues >= 1) || (hasLargeEntityLiteral && countXMLReferencesInLiteral(scan) >= 2) {
		return "xxe_entity_expansion"
	}
	if hasParamEntityDecl && hasParameterEntityInvocation(scan) {
		return "xxe_parameter_entity_expansion"
	}
	// Root <!DOCTYPE Name SYSTEM/PUBLIC ...> remote DTD load check when no benign public schema FPI matches.
	for i := 0; i+10 <= len(scan); i++ {
		if scan[i] != '<' || scan[i+1] != '!' || !hasPrefixFoldASCII(scan[i:], "<!doctype") || scan[i+9] > ' ' {
			continue
		}
		j := i + 9
		for j < len(scan) && scan[j] <= ' ' {
			j++
		}
		for j < len(scan) && scan[j] > ' ' && scan[j] != '[' && scan[j] != '>' {
			j++
		}
		for j < len(scan) && scan[j] <= ' ' {
			j++
		}
		if hasPrefixFoldASCII(scan[j:], "system") && (j+6 < len(scan) && (scan[j+6] <= ' ' || scan[j+6] == '"' || scan[j+6] == '\'')) {
			sysLit, _, ok := readDTDQuotedLiteral(scan, j+6)
			if ok && isRemoteOrFileDTDURI(sysLit) {
				return "xxe_remote_dtd"
			}
		} else if hasPrefixFoldASCII(scan[j:], "public") && (j+6 < len(scan) && (scan[j+6] <= ' ' || scan[j+6] == '"' || scan[j+6] == '\'')) {
			fpi, next, ok1 := readDTDQuotedLiteral(scan, j+6)
			sysLit, _, ok2 := readDTDQuotedLiteral(scan, next)
			if ok1 && ok2 && isRemoteOrFileDTDURI(sysLit) && !isStandardPublicSchemaCatalog(fpi, sysLit) {
				return "xxe_remote_dtd"
			}
		}
		break
	}
	return ""
}

func readDTDQuotedLiteral(b []byte, start int) (lit []byte, next int, ok bool) {
	j := start
	for j < len(b) && b[j] <= ' ' {
		j++
	}
	escaped := false
	if j+1 < len(b) && b[j] == '\\' && (b[j+1] == '"' || b[j+1] == '\'') {
		escaped = true
		j++
	}
	if j >= len(b) || (b[j] != '"' && b[j] != '\'') {
		return nil, start, false
	}
	q := b[j]
	j++
	if escaped {
		for k := j; k < len(b); k++ {
			if b[k] == '\\' && k+1 < len(b) && b[k+1] == q {
				return b[j:k], k + 2, true
			}
			if b[k] == q {
				return b[j:k], k + 1, true
			}
		}
		return nil, start, false
	}
	end := bytes.IndexByte(b[j:], q)
	if end < 0 {
		return nil, start, false
	}
	return b[j : j+end], j + end + 1, true
}

var externalRefsTerms = compileTerms(
	"file:", "http://", "https://", "ftp://", "php:", "expect:", "jar:", "netdoc:", "gopher:",
	"data:", "dict:", "ldap:", "ldaps:", "rmi:",
)

func isExternalOrSensitiveSystemURI(u []byte) bool {
	u = trimASCIISpaceBytes(u)
	if len(u) == 0 {
		return false
	}
	if u[0] == '/' || (len(u) >= 3 && u[1] == ':' && (u[2] == '/' || u[2] == '\\')) || (len(u) >= 2 && u[0] == '\\' && u[1] == '\\') {
		return true
	}
	return externalRefsTerms.ContainsAny(u)
}

var remoteDTDRefsTerms = compileTerms("http://", "https://", "ftp://", "file:", "php:", "expect:", "jar:", "netdoc:", "gopher:")

func isRemoteOrFileDTDURI(u []byte) bool {
	u = trimASCIISpaceBytes(u)
	return remoteDTDRefsTerms.ContainsAny(u)
}

var (
	catalogLocalTerms = compileTerms("file:", "ftp://", "php:", "expect:", "jar:", "netdoc:", "gopher:")
	catalogFPITerms   = compileTerms(
		"-//w3c//", "-//apple//", "-//sun microsystems//", "-//apache", "-//oasis//",
		"-//hibernate//", "-//mybatis.org//", "-//spring//", "-//jboss//", "-//ietf//",
		"-//wapforum//", "-//netscape//", "-//freedesktop//",
	)
	catalogDomainTerms = compileTerms(
		"w3.org/", "apple.com/", "java.sun.com/", "oracle.com/", "apache.org/", "oasis-open.org/",
		"hibernate.org/", "mybatis.org/", "springframework.org/", "jboss.org/", "freedesktop.org/",
	)
)

func isStandardPublicSchemaCatalog(fpi, uri []byte) bool {
	if catalogLocalTerms.ContainsAny(uri) {
		return false
	}
	return catalogFPITerms.ContainsAny(fpi) &&
		catalogDomainTerms.ContainsAny(uri)
}

func countXMLReferencesInLiteral(b []byte) int {
	cnt := 0
	for i := 0; i+2 < len(b); i++ {
		if b[i] != '&' && b[i] != '%' {
			continue
		}
		if b[i+1] == '#' {
			continue
		}
		j := i + 1
		for j < len(b) && j-i <= 48 && ((b[j] >= 'a' && b[j] <= 'z') || (b[j] >= 'A' && b[j] <= 'Z') || (b[j] >= '0' && b[j] <= '9') || b[j] == '_' || b[j] == '-' || b[j] == '.') {
			j++
		}
		if j > i+1 && j < len(b) && b[j] == ';' {
			ref := b[i+1 : j]
			if b[i] == '&' && deserXMLEntityBuiltinsPlan.MatchExact(ref) != 0 {
				i = j
				continue
			}
			cnt++
			i = j
		}
	}
	return cnt
}

func hasParameterEntityInvocation(b []byte) bool {
	for i := 0; i+2 < len(b); i++ {
		if b[i] != '%' {
			continue
		}
		j := i + 1
		if !((b[j] >= 'a' && b[j] <= 'z') || (b[j] >= 'A' && b[j] <= 'Z') || b[j] == '_') {
			continue
		}
		for j < len(b) && j-i <= 48 && ((b[j] >= 'a' && b[j] <= 'z') || (b[j] >= 'A' && b[j] <= 'Z') || (b[j] >= '0' && b[j] <= '9') || b[j] == '_' || b[j] == '-') {
			j++
		}
		if j < len(b) && b[j] == ';' {
			return true
		}
	}
	return false
}

// joseStrings borrows unescaped top-level strings from the validated
// header. Escaped strings take the cold JSON fallback.
type joseStrings struct{ alg, kid, jku, x5u []byte }

func skipValidJSONValue(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	switch b[0] {
	case '"':
		_, end := readJSONStringBytes(b, 0)
		return end
	case '{', '[':
		depth := 0
		for i := 0; i < len(b); i++ {
			switch b[i] {
			case '"':
				_, end := readJSONStringBytes(b[i:], 0)
				if end <= 0 {
					return len(b)
				}
				i += end - 1
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return i + 1
				}
			}
		}
		return len(b)
	default:
		i := 0
		for i < len(b) && b[i] != ',' && b[i] != '}' && b[i] != ']' && b[i] > ' ' {
			i++
		}
		return i
	}
}

func simpleJOSE(b []byte, unescBuf []byte) (h joseStrings, ok bool, badType bool) {
	if len(b) < 2 || b[0] != '{' {
		return h, false, false
	}
	uPos := 0
	decodeStr := func(raw []byte) ([]byte, int, bool) {
		val, end := readJSONStringBytes(raw, 0)
		if end < 2 || raw[end-1] != '"' {
			return nil, 0, false
		}
		if bytes.IndexByte(val, '\\') < 0 {
			return val, end, true
		}
		startU := uPos
		for i := 0; i < len(val); i++ {
			if val[i] < 0x20 {
				return nil, 0, false
			}
			if val[i] != '\\' {
				if uPos >= len(unescBuf) {
					return nil, 0, false
				}
				unescBuf[uPos] = val[i]
				uPos++
				continue
			}
			if i+1 >= len(val) {
				return nil, 0, false
			}
			i++
			var outB byte
			switch val[i] {
			case '"', '\\', '/':
				outB = val[i]
			case 'b':
				outB = '\b'
			case 'f':
				outB = '\f'
			case 'n':
				outB = '\n'
			case 'r':
				outB = '\r'
			case 't':
				outB = '\t'
			case 'u':
				if i+4 >= len(val) {
					return nil, 0, false
				}
				u16, okHex := parseHex16Bytes(val[i+1 : i+5])
				if !okHex || u16 >= 0x80 {
					return nil, 0, false // Fall back to encoding/json on non-ASCII \uXXXX
				}
				outB = byte(u16)
				i += 4
			default:
				return nil, 0, false
			}
			if uPos >= len(unescBuf) {
				return nil, 0, false
			}
			unescBuf[uPos] = outB
			uPos++
		}
		return unescBuf[startU:uPos], end, true
	}

	b = trimASCIISpaceBytes(b[1:])
	if len(b) == 1 && b[0] == '}' {
		return h, true, false
	}
	for len(b) > 0 && b[0] == '"' {
		k, n, okK := decodeStr(b)
		if !okK {
			return h, false, false
		}
		b = trimASCIISpaceBytes(b[n:])
		if len(b) < 2 || b[0] != ':' {
			return h, false, false
		}
		b = trimASCIISpaceBytes(b[1:])
		if len(b) == 0 {
			return h, false, false
		}
		isAlg := eqFoldASCII(k, "alg")
		isKid := !isAlg && eqFoldASCII(k, "kid")
		isJku := !isAlg && !isKid && eqFoldASCII(k, "jku")
		isX5u := !isAlg && !isKid && !isJku && eqFoldASCII(k, "x5u")
		if b[0] == '"' {
			value, end, okV := decodeStr(b)
			if !okV {
				return h, false, false
			}
			switch {
			case isAlg:
				h.alg = value
			case isKid:
				h.kid = value
			case isJku:
				h.jku = value
			case isX5u:
				h.x5u = value
			}
			b = trimASCIISpaceBytes(b[end:])
		} else {
			end := skipValidJSONValue(b)
			if end == 0 {
				return h, false, false
			}
			tok := b[:end]
			if tok[0] != '{' && tok[0] != '[' && !isValidJSONPrimitiveLiteral(tok) {
				return h, false, false
			}
			if (isAlg || isKid || isJku || isX5u) && !bytes.Equal(tok, []byte("null")) {
				return h, true, true
			}
			b = trimASCIISpaceBytes(b[end:])
		}
		if len(b) > 0 && b[0] == ',' {
			b = trimASCIISpaceBytes(b[1:])
			if len(b) == 0 || b[0] != '"' {
				return h, false, false
			}
		} else {
			break
		}
	}
	return h, len(b) == 1 && b[0] == '}', false
}

func isValidJSONPrimitiveLiteral(tok []byte) bool {
	if bytes.Equal(tok, []byte("true")) || bytes.Equal(tok, []byte("false")) || bytes.Equal(tok, []byte("null")) {
		return true
	}
	// JSON number check (digits with optional -, ., e/E, +/-)
	hasDigit := false
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if c >= '0' && c <= '9' {
			hasDigit = true
		} else if c != '-' && c != '+' && c != '.' && c != 'e' && c != 'E' {
			return false
		}
	}
	return hasDigit
}

func inspectJWTHdrTamperCold(tok []byte) (string, bool) {
	dot1 := bytes.IndexByte(tok, '.')
	if dot1 < 8 || dot1 > 512 || dot1+2 >= len(tok) {
		return "", false
	}
	dot2Rel := bytes.IndexByte(tok[dot1+1:], '.')
	if dot2Rel < 4 {
		return "", false
	}
	hdrB64 := tok[:dot1]
	for i := 0; i < len(hdrB64); i++ {
		c := hdrB64[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return "", false
		}
	}
	var hdrDec [384]byte
	dn, err := base64.RawURLEncoding.Decode(hdrDec[:], hdrB64)
	if err != nil || dn < 10 || hdrDec[0] != '{' {
		return "", false
	}
	// Only bind top-level JOSE parameters. A URL elsewhere in the
	// header or an unrelated string "none" proves nothing about the key.
	var unescScratch [384]byte
	h, flat, badType := simpleJOSE(hdrDec[:dn], unescScratch[:])
	if badType {
		return "", false
	}
	if !flat {
		var v struct{ Alg, Kid, Jku, X5u string }
		if json.Unmarshal(append([]byte(nil), hdrDec[:dn]...), &v) != nil {
			return "", false
		}
		h = joseStrings{[]byte(v.Alg), []byte(v.Kid), []byte(v.Jku), []byte(v.X5u)}
	}
	if len(h.kid) != 0 && hasKidInjectionToken(h.kid) {
		return "jwt_kid_header_injection", true
	}
	remote := false
	for _, u := range [...][]byte{h.jku, h.x5u} {
		if hasPrefixFoldASCII(u, "http://") {
			return "jwt_remote_key_url_injection", true
		}
		if !hasPrefixFoldASCII(u, "https://") {
			continue
		}
		remote = true
		if _, bad := matchSSRFDifferential(u); bad {
			return "jwt_remote_key_url_injection", true
		}
	}
	sig := tok[dot1+1+dot2Rel+1:]
	algTrim := trimASCIISpaceBytes(h.alg)
	if eqFoldASCII(algTrim, "none") && validJWTTokenTail(sig) {
		return "jwt_alg_none_bypass", true
	}
	if isJWSSigningAlgName(algTrim) && isEmptyJWTSigTail(sig) && privilegedClaimSpan(tok, dot1, dot1+1+dot2Rel) {
		return "jwt_alg_none_bypass", true
	}
	if remote {
		return "jwt_key_reference", false
	}
	return "", false
}

func validJWTTokenTail(sig []byte) bool {
	for i := 0; i < len(sig); i++ {
		if isB64URLByte(sig[i]) {
			continue
		}
		return isJWTBoundaryAfter(sig[i])
	}
	return true
}

func isEmptyJWTSigTail(sig []byte) bool {
	return len(sig) == 0 || isJWTBoundaryAfter(sig[0])
}

func privilegedClaimSpan(tok []byte, first, second int) bool {
	if first < 8 || second-first-1 < 4 || second-first-1 > 1024 || second >= len(tok) {
		return false
	}
	var claims [768]byte
	n, err := base64.RawURLEncoding.Decode(claims[:], tok[first+1:second])
	return (err == nil || n > 0) && hasPrivilegedClaimsSlice(claims[:n])
}

// matchSSRFDifferential detects multi-parser URL authority differentials (RFC 3986 vs WHATWG vs Java URL vs curl)
// and obfuscated/rebinding internal SSRF targets without disturbing plain open-redirect backslash URLs.
func matchSSRFDifferential(sample []byte) (string, bool) {
	return matchSSRFDifferentialMasked(sample, [4]uint64{}, false)
}

func matchSSRFDifferentialMasked(sample []byte, mask [4]uint64, hasMask bool) (string, bool) {
	if !hasMask || (mask[0]&((uint64(1)<<':')|(uint64(1)<<'/')) == ((uint64(1) << ':') | (uint64(1) << '/'))) {
		if idx, _ := deserSchemeSepPlan.FindFirst(sample); idx >= 0 {
			if chain, ok := matchSSRFDifferentialAt(sample, idx); ok {
				return chain, true
			}
			if idx+3 < len(sample) {
				if chain, ok := matchSSRFDifferentialAllInView(sample[idx+3:]); ok {
					return chain, true
				}
			}
		}
	}
	const pct32Mask = (uint64(1) << '%') | (uint64(1) << '3') | (uint64(1) << '2')
	const afAlpha = (uint64(1) << ('a' - 64)) | (uint64(1) << ('f' - 64))
	foldedAlpha := mask[1] | ((mask[1] & (uint64(0x3ffffff) << 1)) << 32)
	if (!hasMask || ((mask[0]&pct32Mask) == pct32Mask && (foldedAlpha&afAlpha) == afAlpha)) &&
		bytes.IndexByte(sample, '%') >= 0 && containsMIMEFoldASCII(sample, "%3a%2f%2f") {
		return matchSSRFDifferentialPercentEncoded(sample)
	}
	return "", false
}

func matchSSRFDifferentialAllInView(s []byte) (string, bool) {
	rem := s
	for tries := 0; tries < 4 && len(rem) >= 10; tries++ {
		idx, _ := deserSchemeSepPlan.FindFirst(rem)
		if idx < 0 {
			break
		}
		if chain, ok := matchSSRFDifferentialAt(rem, idx); ok {
			return chain, true
		}
		rem = rem[idx+3:]
	}
	return "", false
}

func matchSSRFDifferentialPercentEncoded(sample []byte) (string, bool) {
	var decBuf [1024]byte
	n := 0
	for i := 0; i < len(sample) && n < len(decBuf); i++ {
		if sample[i] == '%' && i+2 < len(sample) {
			hi, ok1 := hexNibble(sample[i+1])
			lo, ok2 := hexNibble(sample[i+2])
			if ok1 && ok2 {
				decBuf[n] = (hi << 4) | lo
				n++
				i += 2
				continue
			}
		}
		decBuf[n] = sample[i]
		n++
	}
	return matchSSRFDifferentialAllInView(decBuf[:n])
}

func isAllowedSSRFScheme(sc []byte) bool {
	return eqFoldASCII(sc, "http") || eqFoldASCII(sc, "https") ||
		eqFoldASCII(sc, "gopher") || eqFoldASCII(sc, "dict") ||
		eqFoldASCII(sc, "ldap") || eqFoldASCII(sc, "ldaps") ||
		eqFoldASCII(sc, "rmi") || eqFoldASCII(sc, "tftp") || eqFoldASCII(sc, "netdoc")
}

func matchSSRFDifferentialAt(s []byte, idx int) (string, bool) {
	if idx <= 0 {
		return "", false
	}
	scStart := idx
	for scStart > 0 && ((s[scStart-1] >= 'a' && s[scStart-1] <= 'z') || (s[scStart-1] >= 'A' && s[scStart-1] <= 'Z') || s[scStart-1] == '+') {
		scStart--
	}
	if idx-scStart == 0 || idx-scStart > 16 {
		return "", false
	}
	// Do not fire inside inline Markdown backtick documentation examples (`http://...`)
	if scStart > 0 && s[scStart-1] == '`' {
		return "", false
	}
	if !isAllowedSSRFScheme(s[scStart:idx]) {
		return "", false
	}

	rest := s[idx+3:]
	authEnd := len(rest)
	var authFlags uint8
	colons := 0
	const (
		afDigit          = 1 << 0
		afHash           = 1 << 1
		afBS             = 1 << 2
		afAt             = 1 << 3
		afPctHighBracket = 1 << 4
	)
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if c == '/' || c == '?' || c <= ' ' || c == '"' || c == '\'' || c == '>' {
			authEnd = i
			break
		}
		switch {
		case c >= '0' && c <= '9':
			authFlags |= afDigit
		case c == ':':
			colons++
		case c == '@':
			authFlags |= afAt
		case c == '#':
			authFlags |= afHash
		case c == '\\':
			authFlags |= afBS
		case c == '%' || c == '[' || c >= 0x80:
			authFlags |= afPctHighBracket
		}
	}
	if authEnd == 0 {
		return "", false
	}
	rawAuth := rest[:authEnd]
	if authFlags == 0 && colons == 0 {
		if isSSRFRebindingOrInternalServiceHost(rawAuth) {
			return "ssrf_rebinding_or_internal_service", true
		}
		return "", false
	}

	// Differential 1: Fragment #@ authority confusion (`http://169.254.169.254#@safe.example.com`)
	if authFlags&afHash != 0 {
		if authFlags&afAt != 0 {
			if hashAt, _ := deserHashAtPlan.FindFirst(rawAuth); hashAt > 0 {
				leftHost := rawAuth[:hashAt]
				if isInternalOrObfuscatedSSRFHost(leftHost) {
					return "ssrf_fragment_authority_differential", true
				}
			}
		}
		if h := bytes.IndexByte(rawAuth, '#'); h >= 0 {
			rawAuth = rawAuth[:h]
			if len(rawAuth) == 0 {
				return "", false
			}
		}
	}

	// Differential 2: Backslash \@ or \ authority confusion (`http://safe.example.com\@127.0.0.1:8080`)
	if authFlags&afBS != 0 {
		if bs := bytes.IndexByte(rawAuth, '\\'); bs > 0 {
			rightHost := bytes.TrimLeft(rawAuth[bs+1:], "@")
			if isInternalOrObfuscatedSSRFHost(rightHost) || isInternalOrObfuscatedSSRFHost(rawAuth[:bs]) {
				return "ssrf_backslash_authority_differential", true
			}
		}
	}

	// Differential 3: Userinfo @ authority confusion (`http://safe.example.com@169.254.169.254` or `http://127.0.0.1@safe.example.com`)
	if authFlags&afAt != 0 {
		if at := bytes.LastIndexByte(rawAuth, '@'); at > 0 {
			tailHost := rawAuth[at+1:]
			headUser := rawAuth[:at]
			if colon := bytes.IndexByte(headUser, ':'); colon > 0 {
				headUser = headUser[:colon]
			}
			if isInternalOrObfuscatedSSRFHost(tailHost) || isInternalOrObfuscatedSSRFHost(headUser) {
				return "ssrf_userinfo_authority_differential", true
			}
		}
	}

	// Differential 4: Direct obfuscated IP (octal/hex/decimal-int/short-v4/hex-4in6/fullwidth), cloud metadata, or DNS rebinding domain
	c0 := rawAuth[0]
	cl := c0 | 0x20
	if (c0 >= '0' && c0 <= '9') || c0 == ':' || authFlags&afPctHighBracket != 0 || cl == 'l' || cl == 'm' || cl == 'i' || (cl >= 'a' && cl <= 'f' && colons >= 2) {
		p := parseTrustIPToken(rawAuth, false, false)
		if p.valid {
			if p.scope == ipScopeMetadata {
				return "ssrf_cloud_metadata_target", true
			}
			if p.obfuscated && !p.literalLoopback && (p.scope == ipScopeLoopback || p.scope == ipScopePrivate || p.scope == ipScopeMetadata) {
				return "ssrf_obfuscated_ip_authority", true
			}
		}
	}
	if isSSRFRebindingOrInternalServiceHost(rawAuth) {
		return "ssrf_rebinding_or_internal_service", true
	}

	return "", false
}

func mayBeTrustIPAuthority(rawAuth []byte) bool {
	if len(rawAuth) == 0 {
		return false
	}
	c0 := rawAuth[0]
	if (c0 >= '0' && c0 <= '9') || c0 == '[' || c0 == ':' || c0 == '%' || c0 >= 0x80 {
		return true
	}
	cl := c0 | 0x20
	if cl == 'l' || cl == 'm' || cl == 'i' {
		return true
	}
	// Bare IPv6 can start with hex 'a'..'f' when >= 2 colons exist; any other ASCII letter host requires '%' or high bytes.
	colons := 0
	for i := 0; i < len(rawAuth); i++ {
		b := rawAuth[i]
		if b == '%' || b >= 0x80 {
			return true
		}
		if b == ':' {
			colons++
		}
	}
	return cl >= 'a' && cl <= 'f' && colons >= 2
}

func isInternalOrObfuscatedSSRFHost(hostPort []byte) bool {
	if len(hostPort) == 0 {
		return false
	}
	p := parseTrustIPToken(hostPort, false, false)
	if p.valid && (p.scope == ipScopeLoopback || p.scope == ipScopePrivate || p.scope == ipScopeMetadata || p.obfuscated) {
		return true
	}
	return isSSRFRebindingOrInternalServiceHost(hostPort)
}

func parseHex16Bytes(b []byte) (uint16, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var out uint16
	for i := 0; i < 4; i++ {
		nib, ok := hexNibble(b[i])
		if !ok {
			return 0, false
		}
		out = (out << 4) | uint16(nib)
	}
	return out, true
}

func eqFoldASCII[T string | []byte](b []byte, s T) bool {
	if len(b) != len(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		cb, cs := b[i], s[i]
		if cb != cs && (cb^cs != 0x20 || cb|0x20 < 'a' || cb|0x20 > 'z') {
			return false
		}
	}
	return true
}

func hasSuffixFoldASCII(b []byte, suffix string) bool {
	return len(b) >= len(suffix) && eqFoldASCII(b[len(b)-len(suffix):], suffix)
}

func hasPrefixFoldASCII(b []byte, prefix string) bool {
	return len(b) >= len(prefix) && eqFoldASCII(b[:len(prefix)], prefix)
}

func isSSRFRebindingOrInternalServiceHost(hostPort []byte) bool {
	h := hostPort
	if c := bytes.LastIndexByte(h, ':'); c > 0 && bytes.IndexByte(h, ']') < 0 {
		h = h[:c]
	}
	if len(h) < 6 {
		return false
	}
	switch h[len(h)-1] | 0x20 {
	case 'e', 'c', 'l', 'a', 'o':
	default:
		return hasPrefixFoldASCII(h, "kubernetes.default.svc.")
	}
	switch {
	case eqFoldASCII(h, "localtest.me") || hasSuffixFoldASCII(h, ".localtest.me"),
		eqFoldASCII(h, "lvh.me") || hasSuffixFoldASCII(h, ".lvh.me"),
		eqFoldASCII(h, "vcap.me") || hasSuffixFoldASCII(h, ".vcap.me"),
		eqFoldASCII(h, "kubernetes.default.svc") || hasPrefixFoldASCII(h, "kubernetes.default.svc."),
		eqFoldASCII(h, "metadata.google.internal") || eqFoldASCII(h, "instance-data"):
		return true
	case hasSuffixFoldASCII(h, ".nip.io") || hasSuffixFoldASCII(h, ".xip.io") || hasSuffixFoldASCII(h, ".sslip.io"):
		for _, sfx := range [...]string{".nip.io", ".xip.io", ".sslip.io"} {
			if hasSuffixFoldASCII(h, sfx) {
				var ipBuf [64]byte
				base := h[:len(h)-len(sfx)]
				if len(base) > len(ipBuf) {
					break
				}
				n := copy(ipBuf[:], base)
				for i := 0; i < n; i++ {
					if ipBuf[i] == '-' {
						ipBuf[i] = '.'
					}
				}
				dots := 0
				start := 0
				for i := n - 1; i >= 0; i-- {
					if ipBuf[i] == '.' {
						dots++
						if dots == 4 {
							start = i + 1
							break
						}
					}
				}
				if dots >= 3 {
					p := parseTrustIPToken(ipBuf[start:n], false, false)
					if p.valid && (p.scope == ipScopeLoopback || p.scope == ipScopePrivate || p.scope == ipScopeMetadata) {
						return true
					}
				}
			}
		}
	}
	return false
}
