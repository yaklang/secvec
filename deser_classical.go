package secvec

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"strings"
	"sync"

	"github.com/klauspost/compress/flate"
	"github.com/klauspost/compress/gzip"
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

// classicalInspectMatch represents a two-tier serialization observation and/or a
// format-verified classical exploit witness (dangerous gadget deserialization, Phar,
// SSRF URL differential, escaped SSTI/EL, XInclude XXE, SSI/XSLT, JWT tamper, LDAPi).
type classicalInspectMatch struct {
	family     string
	behavior   uint8
	chain      string
	serialized SerializedContentFlags
	isThreat   bool
}

const (
	clsBehCommand    = 2
	clsBehTemplate   = 3
	clsBehXXE        = 5
	clsBehDeser      = 10
	clsBehSSRF       = 11
	clsBehAuthTamper = 15 // HTTPBehaviorAuthTamper, distinct from wire trust violations.
)

func isPolymorphicTypeKeyName(keyName string) (isJavaKey, isDollarKey bool) {
	if len(keyName) < 5 {
		return false, false
	}
	k := keyName
	if dot := strings.LastIndexByte(keyName, '.'); dot >= 0 {
		k = keyName[dot+1:]
	}
	switch k {
	case "@type", "@class":
		return true, false
	case "$type", "__type":
		return false, true
	}
	return false, false
}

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

func mayHaveClassicalMask(raw []byte, mask [4]uint64, n int, allowSSRF bool) (classicalPlan, uint32) {
	if n < 6 {
		return 0, 0
	}
	has := func(c byte) bool { return mask[c>>6]&(uint64(1)<<(c&63)) != 0 }
	foldedAlpha := mask[1] | ((mask[1] & (uint64(0x3ffffff) << 1)) << 32)
	var plan classicalPlan
	var fixedBits uint32
	const digitBits = uint64(0x3ff) << '0'
	b0, b1 := raw[0], raw[1]
	if (b0 == 0xac && b1 == 0xed) || (b0 == 0x80 && b1 >= 1 && b1 <= 5) ||
		(b0 == 0x1f && b1 == 0x8b) || (b0 == 0x04 && b1 == 0x08) ||
		(b0 == 0x00 && b1 == 0x01) || (b0 == 0xff && b1 == 0x01) ||
		((b0 == 'H' || b0 == 'c') && (b1 == 0x01 || b1 == 0x02)) ||
		(b0 == 'M' && b1 == 't' && raw[2] == 0x00) ||
		hasRFC1950ZlibHeader(raw) ||
		(has('\n') && has('.') && (b0 == 'c' || b0 == '(' || b0 == 'i')) ||
		(n >= 28 && (((b0 == 'G' || has('G')) && has('B') && has('M') && bytes.HasSuffix(raw, []byte("GBMB"))) ||
			(has('_') && (n > 32768 || (has(':') && has('"') && mask[0]&digitBits != 0)) && (foldedAlpha&haltCompilerLettersMask) == haltCompilerLettersMask))) {
		plan |= checkBinary
	}
	if n >= 12 {
		var b64Plan classicalPlan
		if mask[1]&0x7fffffe != 0 {
			b64Plan, fixedBits = possibleEncodedPrefixMask(mask)
			plan |= b64Plan
		}
		if has('%') && (b64Plan != 0 || possiblePercentDirectDeser(mask, foldedAlpha)) {
			plan |= checkPercentEncoded
		}
	}
	if (has('<') && (has('.') || has('-') || has('j') || has('J'))) ||
		(has('!') && (has('.') || has('/'))) ||
		(has('\\') && (has('u') || has('U') || has('x') || has('X') || (has('"') && mayHaveQuoteEscapedStructure(mask)))) ||
		(has('"') && (has('@') || has('$') || (has('_') && has(':') && ((mask[1]&protoLower) == protoLower || (has('t') && has('y')))) || (has('[') && has('.') && has(',')) ||
			(has(':') && (mask[0]&digitBits != 0) && (has('O') || has('o') || has('C') || has('c'))) || (has('c') && has('p')))) ||
		(has('.') && (has('"') || has(':') || has('{') || has('<')) && (foldedAlpha&invokerCommonLetters) == invokerCommonLetters &&
			((foldedAlpha&invokerVKM) == invokerVKM || (foldedAlpha&instUCYS) == instUCYS)) {
		plan |= checkStructure
	}
	if has('{') && (has('\\') || has('+') || has('~')) {
		plan |= checkExpression
	}
	if has('<') && (has(':') || has('!')) || has(')') && has('(') && has('=') && (has('*') || has('|') || has('&')) ||
		has('J') && has('e') && has('y') && has('.') {
		plan |= checkMarkupAuth
	}
	if allowSSRF {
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
	if len(keyName) >= 9 && hasPrototypePollutionPath(keyName) {
		return classicalInspectMatch{
			family: ClassDeserialization, behavior: clsBehDeser,
			chain: "prototype_pollution_path", isThreat: true,
		}, true
	}
	if isJavaKey, isDollarKey := isPolymorphicTypeKeyName(keyName); isJavaKey || isDollarKey {
		return inspectClassicalPlanMaskedFixed(raw, keyName, allowSSRF, checkAll, allEncodedPrefixBits, mask, len(raw) == n)
	}
	if len(raw) != n {
		return inspectDeserializationAndClassical(raw, keyName, allowSSRF)
	}
	if n < 6 {
		return classicalInspectMatch{}, false
	}
	plan, fixedBits := mayHaveClassicalMask(raw, mask, n, allowSSRF)
	has := func(c byte) bool { return mask[c>>6]&(uint64(1)<<(c&63)) != 0 }
	if plan == 0 && !(n >= 16 && n <= 128 && has('.') && (has('R') || has('r') || has('O') || has('o'))) {
		return classicalInspectMatch{}, false
	}
	return inspectClassicalPlanMaskedFixed(raw, "", allowSSRF, plan, fixedBits, mask, true)
}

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
	return append(pairs, [2]byte{'g', 'A'}, [2]byte{'B', 'A'}, [2]byte{'e', 'A'}, [2]byte{'e', 'F'}, [2]byte{'e', 'J'}, [2]byte{'e', 'N'})
}()

type prefixMask2 struct{ m0, m1 uint64 }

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
		(m0&(b7|b8) == (b7|b8)) ||
		(foldedAlpha&(ba|bc) == (ba|bc)) || (foldedAlpha&bf != 0) {
		return true
	}
	return false
}

func possibleEncodedPrefix(mask [4]uint64) bool {
	return possibleEncodedPrefixPlan(mask) != 0
}

func possibleEncodedPrefixPlan(mask [4]uint64) classicalPlan {
	plan, _ := possibleEncodedPrefixMask(mask)
	return plan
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
	return inspectClassicalPlanMaskedFixed(raw, keyName, allowSSRF, plan, prefixBits, mask, hasMask)
}

func inspectClassicalPlanMaskedFixed(raw []byte, keyName string, allowSSRF bool, plan classicalPlan, fixedBits uint32, mask [4]uint64, hasMask bool) (classicalInspectMatch, bool) {
	if len(raw) == 0 {
		return classicalInspectMatch{}, false
	}
	has := func(c byte) bool { return !hasMask || mask[c>>6]&(uint64(1)<<(c&63)) != 0 }

	// 0. Check key name itself for deep bracket/dot prototype pollution
	if len(keyName) >= 9 && hasPrototypePollutionPath(keyName) {
		return classicalInspectMatch{
			family: ClassDeserialization, behavior: clsBehDeser,
			chain: "prototype_pollution_path", isThreat: true,
		}, true
	}

	sample := raw
	if len(sample) > 32768 {
		sample = sample[:32768]
	}

	var accSer SerializedContentFlags

	// 0b. Dissected JSON leaf key "@type" / "@class" / "$type" where raw is the extracted class value
	if isJavaKey, isDollarKey := isPolymorphicTypeKeyName(keyName); isJavaKey || isDollarKey {
		val := trimASCIISpaceBytes(sample)
		if len(val) >= 2 && (val[0] == '"' || val[0] == '\'') && val[len(val)-1] == val[0] {
			val = val[1 : len(val)-1]
		}
		if isDollarKey && bytes.IndexByte(val, '.') > 0 && bytes.IndexByte(val, ',') > 0 {
			accSer |= SerializedDotNet
			if hasDangerousDotNetGadget(val) {
				return classicalInspectMatch{
					family: ClassDeserialization, behavior: clsBehDeser,
					chain: "dotnet_json_net_type_gadget", serialized: accSer, isThreat: true,
				}, true
			}
		} else if isValidJavaFQCN(val) {
			accSer |= SerializedJavaJSONPoly
			if isDangerousJavaPolymorphicSink(val, val) {
				return classicalInspectMatch{
					family: ClassDeserialization, behavior: clsBehDeser,
					chain: "java_json_polymorphic_key_gadget", serialized: accSer, isThreat: true,
				}, true
			}
		}
	}

	// A qualified transformer or factory used as a complete scalar
	// is different from a package name occurring in source or a log.
	if len(sample) >= 16 && len(sample) <= 128 && has('.') && (has('r') || has('R') || has('o') || has('O')) &&
		(!hasMask || bytes.IndexByte(sample, '.') > 0) && runtimeFactoryRef(sample) {
		return classicalInspectMatch{family: ClassDeserialization, behavior: clsBehDeser, chain: "runtime_factory_reference", isThreat: true}, true
	}
	// 1. Direct binary, compressed binary/text, & Phar polyglot deserialization check
	if plan&checkBinary != 0 {
		if ser, chain, threat := matchBinaryOrArchiveDeser(sample, raw); ser != 0 || threat {
			accSer |= ser
			if threat {
				return classicalInspectMatch{
					family: ClassDeserialization, behavior: clsBehDeser,
					chain: chain, serialized: accSer, isThreat: true,
				}, true
			}
		}
	}
	// 2. Peel URL -> Base64/URL-Base64 -> Gzip/Zlib head (Shiro/ViewState/Spring/Celery/Rails)
	if plan&checkEncoded != 0 {
		if ser, chain, threat := peelEncodedCompressedDeserPlanFixed(sample, plan, fixedBits); ser != 0 || threat {
			accSer |= ser
			if threat {
				return classicalInspectMatch{
					family: ClassDeserialization, behavior: clsBehDeser,
					chain: chain, serialized: accSer, isThreat: true,
				}, true
			}
		}
	}
	// 3. Text/Structured Deserialization: PHP POP, Jackson @class / 2-tuple, Fastjson @type,
	//    .NET $type, XMLDecoder / XStream / SnakeYAML, Prototype Pollution
	if plan&checkStructure != 0 && (hasMask || bytes.IndexAny(sample, `{[<:"!\@$`) >= 0) {
		if ser, chain, threat := matchTextualDeserializationMasked(sample, mask, hasMask); ser != 0 || threat {
			accSer |= ser
			if threat {
				return classicalInspectMatch{
					family: ClassDeserialization, behavior: clsBehDeser,
					chain: chain, serialized: accSer, isThreat: true,
				}, true
			}
		}
	}
	// 4. Escaped & Quote-Concatenated SSTI / EL / OGNL / SpEL / Jinja2 / Twig expressions
	if plan&checkExpression != 0 && has('{') && (hasMask || bytes.IndexByte(sample, '{') >= 0) {
		if chain, ok := matchEscapedExpressionInjection(sample); ok {
			return classicalInspectMatch{
				family: ClassSSTI, behavior: clsBehTemplate,
				chain: chain, serialized: accSer, isThreat: true,
			}, true
		}
	}
	// 5. Classical XML/Markup/Auth/Directory Gaps: XInclude XXE, SSI, XSLT, JWT tamper, LDAPi
	var m classicalInspectMatch
	if plan&checkMarkupAuth != 0 {
		var ok bool
		m, ok = matchFoundationalClassicalGapsMasked(sample, allowSSRF, mask, hasMask)
		if ok {
			m.serialized |= accSer
			return m, true
		}
	}
	// 6. SSRF Multi-Parser URL Authority Differential
	if allowSSRF && plan&checkAuthority != 0 {
		if chain, ok := matchSSRFDifferentialMasked(sample, mask, hasMask); ok {
			return classicalInspectMatch{
				family: ClassSSRF, behavior: clsBehSSRF,
				chain: chain, serialized: accSer, isThreat: true,
			}, true
		}
	}

	m.serialized = accSer
	return m, false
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

func hasPrototypePollutionPath(key string) bool {
	// Most keys can be ruled out by length and punctuation without
	// materialising a mutable copy in the HTTP field loop.
	if len(key) < 9 {
		return false
	}
	if strings.IndexByte(key, '_') >= 0 && containsScalarFold(key, "__proto__") {
		return len(key) == 9 || strings.IndexAny(key, "[].:\"'%") >= 0
	}
	return len(key) >= len("constructorprototype") &&
		containsScalarFold(key, "constructor") && containsScalarFold(key, "prototype")
}

var pharDoubleUnderscore = []byte("__")

// hasPharPolyglotArchive detects PHP Phar polyglot files (e.g. valid PNG/JPEG/GIF containing
// __HALT_COMPILER() stub or a valid Phar GBMB binary footer manifest + serialized PHP object).
func hasPharPolyglotArchive(full []byte) bool {
	if len(full) < 28 {
		return false
	}
	if bytes.HasSuffix(full, []byte("GBMB")) && len(full) >= 32 {
		flags := binary.LittleEndian.Uint32(full[len(full)-8 : len(full)-4])
		if flags >= 1 && flags <= 0x0010 {
			tail := full[max(0, len(full)-8192):]
			if bytes.Contains(tail, []byte("__HALT_COMPILER")) || hasAnyPHPSerializedObject(tail) {
				return true
			}
		}
	}
	head := full[:min(len(full), 16384)]
	if containsMIMEFoldASCII(head, "__halt_compiler") && hasAnyPHPSerializedObject(full[:min(len(full), 32768)]) {
		return true
	}
	if len(full) > 16384 {
		tail := full[len(full)-16384:]
		if containsMIMEFoldASCII(tail, "__halt_compiler") && hasAnyPHPSerializedObject(tail) {
			return true
		}
	}
	return false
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

func inspectCompressedDeser(sample []byte, isGzip bool) (SerializedContentFlags, string, bool) {
	if !isGzip && len(sample) < 3 {
		return 0, "", false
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
			return 0, "", false
		}
		sc.gz.Multistream(false)
		reader = &sc.gz
	} else {
		if sc.fl == nil {
			sc.fl = flate.NewReader(&sc.src)
		} else if err := sc.fl.(flate.Resetter).Reset(&sc.src, nil); err != nil {
			return 0, "", false
		}
		reader = sc.fl
	}

	total := 0
	for total < len(sc.out) {
		n, err := reader.Read(sc.out[total:])
		total += n
		if err != nil || n == 0 {
			break
		}
	}
	if isGzip {
		_ = sc.gz.Close()
	} else if sc.fl != nil {
		_ = sc.fl.Close()
	}
	if total < 6 {
		return 0, "", false
	}
	dec := sc.out[:total]
	var ser SerializedContentFlags
	if s2, chain, threat := matchUncompressedBinaryDeser(dec); s2 != 0 || threat {
		ser |= s2
		if threat {
			return ser, prefix + chain, true
		}
	}
	if s2, chain, threat := matchTextualDeserialization(dec); s2 != 0 || threat {
		ser |= s2
		if threat {
			return ser, prefix + chain, true
		}
	}
	return ser, "", false
}

// The pooled decompressor copies into its own fixed buffer, so the
// decode scratch stays on the stack with zero heap allocations.
func matchDecodedBinaryDeser(decoded []byte) (SerializedContentFlags, string, bool) {
	if len(decoded) >= 8 && (hasGzipHeader(decoded) || hasRFC1950ZlibHeader(decoded)) {
		return matchBinaryOrArchiveDeser(decoded, decoded)
	}
	ser, chain, threat := matchUncompressedBinaryDeser(decoded)
	if !threat && hasPharPolyglotArchive(decoded) {
		return ser | SerializedPharArchive | SerializedPHPObject, "php_phar_polyglot", true
	}
	return ser, chain, threat
}

func matchBinaryOrArchiveDeser(sample, full []byte) (SerializedContentFlags, string, bool) {
	var ser SerializedContentFlags
	if hasGzipHeader(sample) {
		if s2, chain, threat := inspectCompressedDeser(sample, true); s2 != 0 || threat {
			ser |= s2
			if threat {
				return ser, chain, true
			}
		}
	} else if hasRFC1950ZlibHeader(sample) {
		if s2, chain, threat := inspectCompressedDeser(sample, false); s2 != 0 || threat {
			ser |= s2
			if threat {
				return ser, chain, true
			}
		}
	}
	if s2, chain, threat := matchUncompressedBinaryDeser(sample); s2 != 0 || threat {
		ser |= s2
		if threat {
			return ser, chain, true
		}
	}
	if hasPharPolyglotArchive(full) {
		return ser | SerializedPharArchive | SerializedPHPObject, "php_phar_polyglot", true
	}
	return ser, "", false
}

func matchUncompressedBinaryDeser(b []byte) (SerializedContentFlags, string, bool) {
	if len(b) < 6 {
		return 0, "", false
	}
	// 1. Java ObjectInputStream: 0xAC 0xED 0x00 0x05 + TC_* tag (0x70..0x7E)
	if b[0] == 0xac && b[1] == 0xed && b[2] == 0x00 && b[3] == 0x05 && b[4] >= 0x70 && b[4] <= 0x7e {
		if hasDangerousJavaStreamGadget(b) {
			return SerializedJavaNative, "java_gadget_serialization_stream", true
		}
		return SerializedJavaNative, "", false
	}
	// 2. Python Pickle Protocol 1..5: 0x80 <1..5>
	if b[0] == 0x80 && b[1] >= 1 && b[1] <= 5 {
		if valid, dangerous := classifyPickleBytecode(b[2:], false); valid {
			if dangerous {
				return SerializedPythonPickle, "python_pickle_gadget_bytecode", true
			}
			return SerializedPythonPickle, "", false
		}
	}
	// 2b. Python Pickle Protocol 0 (ASCII opcodes: c<module>\n<callable>\n...R. or (dp0 / (i<mod>\n<cls>\n...)
	if (b[0] == 'c' || b[0] == '(' || b[0] == 'i') && len(b) >= 8 {
		if valid, dangerous := classifyPickleBytecode(b, true); valid {
			if dangerous {
				return SerializedPythonPickle, "python_pickle_v0_gadget", true
			}
			return SerializedPythonPickle, "", false
		}
	}
	// 3. Ruby Marshal 4.8: 0x04 0x08
	if b[0] == 0x04 && b[1] == 0x08 {
		if valid, dangerous := classifyRubyMarshalStream(b[2:]); valid {
			if dangerous {
				return SerializedRubyMarshal, "ruby_marshal_gadget_stream", true
			}
			return SerializedRubyMarshal, "", false
		}
	}
	// 4. .NET BinaryFormatter SerializationHeaderRecord: 00 01 00 00 00 FF FF FF FF 01 (unconditionally unsafe CA2300 format)
	if len(b) >= 18 && b[0] == 0x00 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00 && b[4] == 0x00 &&
		b[5] == 0xff && b[6] == 0xff && b[7] == 0xff && b[8] == 0xff && b[9] == 0x01 {
		return SerializedDotNet, "dotnet_binary_formatter_gadget", true
	}
	// 5. .NET LosFormatter (__VIEWSTATE): 0xFF 0x01
	if b[0] == 0xff && b[1] == 0x01 {
		if hasDangerousDotNetGadget(b) {
			return SerializedDotNet, "dotnet_viewstate_losformatter_gadget", true
		}
		if containsAnyFold(b, "system.", "microsoft.", "pair", "triplet") {
			return SerializedDotNet, "", false
		}
	}
	// 6. Caucho Hessian / Hessian 2 RPC & Map/Object Serialization
	if ((b[0] == 'H' && b[1] == 0x02 && b[2] == 0x00) || (b[0] == 'c' && (b[1] == 0x01 || b[1] == 0x02) && b[2] == 0x00) ||
		(b[0] == 'M' && b[1] == 't' && b[2] == 0x00 && b[3] >= 4)) &&
		containsAnyFold(b, "com.", "org.", "java.", "javax.", "jakarta.", "sun.") {
		if hasDangerousJavaStreamGadget(b) || isDangerousJavaPolymorphicSink(b, b) {
			return SerializedJavaHessian, "java_hessian_gadget_rpc", true
		}
		return SerializedJavaHessian, "", false
	}
	return 0, "", false
}

// hasDangerousJavaStreamGadget checks a Java 0xACED0005 or Hessian stream for gadget,
// reflection, dynamic-proxy, JNDI, RMI, JDBC, scripting, bytecode, comparator, or file-sink descriptors.
// Pure benign containers (LinkedHashMap, ConcurrentHashMap, TreeMap, GregorianCalendar,
// SimplePrincipalCollection, LRUMap, JobDataMap, LoggerContextVO, MutablePropertyValues, Pair, Msg) return false.
func hasDangerousJavaStreamGadget(b []byte) bool {
	if containsAnyFold(b,
		"functors", "transformer", "instantiatefactory", "prototypeclonefactory",
		"lazymap", "tiedmapentry", "defaultedmap", "dualbidimap", "transformedmap",
		"beancomparator", "transformingcomparator", "templatesimpl", "abstracttranslet", "translet",
		"annotationinvocationhandler", "invocationhandler", "jdkdynamicaopproxy", "advisedsupport",
		"hotswappabletargetsource", "targetsource", "objectfactorydelegating", "autowireutils",
		"jtatransactionmanager", "abstractplatformtransactionmanager", "usertransaction",
		"badattributevalueexpexception", "signedobject", "marshalledobject", "rmiconnector",
		"jmxserviceurl", "unicastref", "liveref", "remoteobject", "rowset", "jndi", "initialcontext",
		"javax.naming.", "c3p0", "mchange.v2", "poolbackeddatasource", "drivermanagerdatasource",
		"codehaus.groovy", "apache.groovy", "methodclosure", "convertedclosure", "expando",
		"bcel", "bsh.", "beanshell", "mozilla.javascript", "rhino", "javassist", "bytebuddy",
		"aspectj", "storeablecachingmap", "diskfileitem", "deferredfileoutputstream", "fileupload",
		"processbuilder", "java.lang.runtime", "eventlistenerlist", "undomanager", "uidefaults",
		"swinglazyvalue", "hibernate.engine", "hibernate.tuple", "typedvalue",
		"pojonode", "basejsonnode", "rome.", "syndfeed", "clojure.", "vaadin.", "wicket.",
		"myfaces.", "click.control", "jython", "python.core", "scala.sys.process",
		"ldap://", "ldaps://", "rmi://", "iiop://", "jdbc:") {
		return true
	}
	// URLDNS gadget chain: java.net.URL inside HashMap / Hashtable (distinct from benign java.net.URI)
	if bytes.Contains(b, []byte("java.net.URL")) &&
		(bytes.Contains(b, []byte("HashMap")) || bytes.Contains(b, []byte("Hashtable")) || containsMIMEFoldASCII(b, "urlstreamhandler")) {
		return true
	}
	return false
}

func hasDangerousDotNetGadget(b []byte) bool {
	return containsAnyFold(b,
		"objectdataprovider", "typeconfusedelegate", "activitysurrogateselector",
		"windowsidentity", "claimsprincipal", "windowsprincipal", "sessionsecuritytoken",
		"formattingrunproperties", "textformattingrunproperties", " assemblyinstaller",
		"system.configuration.install", "diagnostics.process", "cmd.exe", "powershell",
		"expandedwrapper", "filesystemutils", "gettersettingspropertyvalue", "psobject",
		"system.management.automation", "losformatter", "binaryformatter", "soapformatter",
		"objectstateformatter", "roleprincipal", " tempdata")
}

// classifyPickleBytecode validates Python Pickle Protocol 0..5 opcode syntax and separates
// benign data/value pickles (pure dicts/lists/primitives, datetime, decimal, uuid, collections)
// from dangerous callable-invocation pickles (os, posix, subprocess, builtins, operator, urllib, etc.).
func classifyPickleBytecode(ops []byte, isProto0 bool) (valid bool, dangerous bool) {
	if isProto0 {
		// Protocol 0 must have valid ASCII pickle framing and either a '.' STOP or REDUCE/INST sequence
		hasStop := bytes.IndexByte(ops, '.') >= 0
		if !hasStop {
			return false, false
		}
		if ops[0] == '(' && len(ops) >= 4 && (ops[1] == 'd' || ops[1] == 'l' || ops[1] == 't') && bytes.IndexAny(ops, "ciR") < 0 {
			return true, false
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
				return false, false
			}
			if op == 'G' {
				prevStr, lastStr, justPushedStr = lastStr, nil, false
			}
			i += 8
		case 'J', 'j', 'r', 0x84:
			if len(ops)-i < 5 {
				return false, false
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
				return false, false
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
					return false, false
				}
				width, size = 1, uint64(rest[0])
			case 0x8d, 0x8e, 0x96:
				if len(rest) < 8 {
					return false, false
				}
				width, size = 8, binary.LittleEndian.Uint64(rest)
			default:
				if len(rest) < 4 {
					return false, false
				}
				width, size = 4, uint64(binary.LittleEndian.Uint32(rest))
			}
			if size > uint64(len(rest)-width) {
				return false, false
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
				return false, false
			}
			mod := bytes.TrimRight(rem[:nl1], "\r")
			afterMod := rem[nl1+1:]
			nl2 := bytes.IndexByte(afterMod, '\n')
			if nl2 <= 0 {
				if !isProto0 {
					continue
				}
				return false, false
			}
			attr := bytes.TrimRight(afterMod[:nl2], "\r")
			if !isIdentifierModuleBytes(mod) || !isIdentifierModuleBytes(attr) {
				if isProto0 && i == 0 {
					return false, false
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
		case 0x93: // STACK_GLOBAL (Pickle v4/v5)
			if !isProto0 {
				sawCallable = true
				safe := len(prevStr) > 0 && len(lastStr) > 0 &&
					isIdentifierModuleBytes(prevStr) && isIdentifierModuleBytes(lastStr) &&
					isSafePickleCallable(prevStr, lastStr)
				if !safe && !hasOnlySafeStackGlobalBefore(ops[:i]) {
					unsafeCallable = true
				}
				prevStr, lastStr, justPushedStr = nil, nil, false
			}
		case 'R', 'o', 0x81, 0x92: // REDUCE, OBJ, NEWOBJ, NEWOBJ_EX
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
				return true, unsafeCallable
			}
			if !isProto0 && sawStructOp && !sawCallable {
				return true, false
			}
		}
	}
	if sawCallable && sawInvoke {
		return true, unsafeCallable
	}
	return false, false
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

func classifyRubyMarshalStream(b []byte) (valid bool, dangerous bool) {
	if len(b) < 2 {
		return false, false
	}
	switch b[0] {
	case 'o', 'u', 'U', 'C', 'e', '{', '[', '"', 'i', ':', 'I', 'T', 'F', '0':
	default:
		return false, false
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
					}
				}
			}
		case '{', '[':
			if i == 0 && len(b) >= 4 {
				hasSymOrObj = true
			}
		}
	}
	if !hasSymOrObj {
		return false, false
	}
	// Symbols in a session hash can contain arbitrary framework names.
	// Require an object/class binding for broad namespace indicators.
	if containsAnyFold(b,
		"gem::installer", "gem::specfetcher", "gem::requirement", "gem::package",
		"gem::stubspecification", "gem::source", "deprecatedinstancevariableproxy",
		"activesupport::deprecation", "activesupport::broadcastlogger",
		"net::writeadapter", "net::bufferedio", "net::protocol",
		"webrick", "drb::", "open3", "kernel", "tempfile") {
		return true, true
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
			(bytes.HasPrefix(cls, []byte("Rack::")) || bytes.HasPrefix(cls, []byte("Sprockets::")) || bytes.HasPrefix(cls, []byte("ActionDispatch::")) || bytes.HasPrefix(cls, []byte("Nokogiri::"))) && containsAnyFold(b, "@command", "@method_id", "@delegate_dc_obj", "@socket", "@src") {
			return true, true
		}
	}
	return true, false
}

func peelEncodedCompressedDeser(sample []byte) (SerializedContentFlags, string, bool) {
	return peelEncodedCompressedDeserPlanFixed(sample, checkEncoded, allEncodedPrefixBits)
}

func peelEncodedCompressedDeserPlan(sample []byte, plan classicalPlan) (SerializedContentFlags, string, bool) {
	var fb uint32
	if plan&checkBase64Fixed != 0 {
		fb |= allFixedPrefixBits
	}
	if plan&checkBase64Dynamic != 0 {
		fb |= allDynPrefixBits
	}
	return peelEncodedCompressedDeserPlanFixed(sample, plan, fb)
}

func peelEncodedCompressedDeserPlanFixed(sample []byte, plan classicalPlan, fixedBits uint32) (SerializedContentFlags, string, bool) {
	s := trimASCIISpaceBytes(sample)
	if len(s) < 12 {
		return 0, "", false
	}
	if len(s) >= 14 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		s = s[1 : len(s)-1]
	}
	allowDyn := plan&checkBase64Dynamic != 0
	if plan&checkPercentEncoded != 0 {
		head := s[:min(len(s), 160)]
		if bytes.IndexByte(head, '%') >= 0 {
			if hasActionablePercentDirect(s) {
				return peelURLDecodedDeser(s)
			}
			if plan&checkBase64Encoded != 0 {
				if idx := findBase64DeserCandidateIdxWithFixed(s, 0, len(s)-12, allowDyn, fixedBits); idx >= 0 {
					return peelURLDecodedDeser(s)
				}
			}
			return 0, "", false
		}
	}
	if plan&checkBase64Encoded != 0 {
		return peelCleanBase64DeserWithFixed(s, allowDyn, fixedBits)
	}
	return 0, "", false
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
			case p == 0 && (b == 0x00 || b == 0x04 || b == 0x1f || b == 0x78 || b == 0x80 || b == 0xac || b == 0xff):
				return true
			case b == 0xac && p+5 < len(scan) && scan[p+3] == '%' && (scan[p+4]|0x20) == 'e' && (scan[p+5]|0x20) == 'd':
				return true
			case (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9'):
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

func peelURLDecodedDeser(s []byte) (SerializedContentFlags, string, bool) {
	var smallBuf [256]byte
	var dec []byte
	var umask [4]uint64
	if len(s) <= len(smallBuf) {
		var n int
		n, umask = decodePercentIntoMasked(s, smallBuf[:])
		dec = smallBuf[:n]
	} else {
		urlBuf := urlDecodePool.Get().(*[5464]byte)
		defer urlDecodePool.Put(urlBuf)
		var n int
		n, umask = decodePercentIntoMasked(s, urlBuf[:])
		dec = urlBuf[:n]
	}
	var accSer SerializedContentFlags
	if ser, chain, threat := matchUncompressedBinaryDeser(dec); ser != 0 || threat {
		accSer |= ser
		if threat {
			return accSer, "url_" + chain, true
		}
	} else if hasGzipHeader(dec) || hasRFC1950ZlibHeader(dec) {
		if ser, chain, threat := matchBinaryOrArchiveDeser(dec, dec); ser != 0 || threat {
			accSer |= ser
			if threat {
				return accSer, "url_" + chain, true
			}
		}
	}
	// Also scan past key= prefix inside form-urlencoded wire fields (e.g., payload=%AC%ED%00%05...) with zero allocations
	if len(dec) >= 7 && umask[2]&(uint64(1)<<(0xac-128)) != 0 && umask[3]&(uint64(1)<<(0xed-192)) != 0 {
		if rel := bytes.Index(dec[1:len(dec)-2], []byte{0xac, 0xed, 0, 5}); rel >= 0 {
			ser, chain, threat := matchUncompressedBinaryDeser(dec[rel+1:])
			accSer |= ser
			if threat {
				return accSer, "url_" + chain, true
			}
		}
	}
	b64Plan, fixedBits := possibleEncodedPrefixMask(umask)
	if b64Plan == 0 {
		return accSer, "", false
	}
	ser2, chain2, threat2 := peelCleanBase64DeserWithFixed(dec, b64Plan&checkBase64Dynamic != 0, fixedBits)
	return accSer | ser2, chain2, threat2
}

func decodePercentIntoMasked(s, dst []byte) (int, [4]uint64) {
	var m [4]uint64
	n := 0
	for len(s) > 0 && n < len(dst) {
		span := min(len(s), len(dst)-n)
		i := bytes.IndexByte(s[:span], '%')
		if i < 0 {
			chunk := s[:span]
			copy(dst[n:], chunk)
			for _, b := range chunk {
				m[b>>6] |= uint64(1) << (b & 63)
			}
			n += len(chunk)
			break
		}
		if i > 0 {
			chunk := s[:i]
			copy(dst[n:], chunk)
			for _, b := range chunk {
				m[b>>6] |= uint64(1) << (b & 63)
			}
			n += i
		}
		s = s[i:]
		if len(s) >= 3 {
			hi, ok1 := hexNibble(s[1])
			lo, ok2 := hexNibble(s[2])
			if ok1 && ok2 {
				b := hi<<4 | lo
				dst[n] = b
				m[b>>6] |= uint64(1) << (b & 63)
				n++
				s = s[3:]
				continue
			}
		}
		dst[n] = '%'
		m[0] |= uint64(1) << '%'
		n++
		s = s[1:]
	}
	return n, m
}

func peelCleanBase64Deser(s []byte) (SerializedContentFlags, string, bool) {
	return peelCleanBase64DeserWithFixed(s, true, allEncodedPrefixBits)
}

func peelCleanBase64DeserWithFixed(s []byte, allowDynamic bool, prefixBits uint32) (SerializedContentFlags, string, bool) {
	var accSer SerializedContentFlags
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
		if len(cand) <= 252 {
			var b64Small [256]byte
			var rawSmall [192]byte
			if ser, chain, threat, ok := decodeBase64CandidateInto(cand, b64Small[:], rawSmall[:]); ok {
				accSer |= ser
				if threat {
					return accSer, chain, true
				}
			}
			continue
		}
		var b64Clean [5464]byte
		var rawDec [5464 / 4 * 3]byte
		if ser, chain, threat, ok := decodeBase64CandidateInto(cand, b64Clean[:], rawDec[:]); ok {
			accSer |= ser
			if threat {
				return accSer, chain, true
			}
		}
	}
	return accSer, "", false
}

func decodeBase64CandidateInto(cand, b64Clean, rawDec []byte) (SerializedContentFlags, string, bool, bool) {
	ser, chain, threat, ok, sawSpace := decodeBase64CandidateMode(cand, b64Clean, rawDec, false)
	if threat {
		return ser, chain, true, true
	}
	if sawSpace {
		// In application/x-www-form-urlencoded, unescaped '+' in Base64 was normalized to ' ';
		// retry treating ' ' inside the Base64 token as '+' so compressed/binary streams stay quartet-aligned.
		if ser2, chain2, threat2, ok2, _ := decodeBase64CandidateMode(cand, b64Clean, rawDec, true); ok2 {
			if threat2 {
				return ser2, chain2, true, true
			}
			ser |= ser2
			ok = true
		}
	}
	return ser, chain, threat, ok
}

func decodeBase64CandidateMode(cand, b64Clean, rawDec []byte, spaceAsPlus bool) (SerializedContentFlags, string, bool, bool, bool) {
	cn := 0
	sawSpace := false
	limit := len(b64Clean) - 2
	for i := 0; i < len(cand) && cn < limit; i++ {
		c := cand[i]
		if c == ' ' {
			if cn > 0 {
				sawSpace = true
			}
			if spaceAsPlus {
				if cn == 0 {
					continue
				}
				c = '+'
			} else {
				continue
			}
		} else if c == '\r' || c == '\n' || c == '\t' {
			continue
		}
		if c == '%' && i+2 < len(cand) {
			hi, ok1 := hexNibble(cand[i+1])
			lo, ok2 := hexNibble(cand[i+2])
			if ok1 && ok2 {
				switch (hi << 4) | lo {
				case '+', '/', '=':
					c = (hi << 4) | lo
					i += 2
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
		} else {
			break
		}
	}
	if cn%4 == 2 {
		b64Clean[cn], b64Clean[cn+1] = '=', '='
		cn += 2
	} else if cn%4 == 3 {
		b64Clean[cn] = '='
		cn++
	}
	qLen := (cn / 4) * 4
	if qLen < 12 {
		return 0, "", false, false, sawSpace
	}
	dn, okB64 := decodeStdBase64ZeroAlloc(rawDec, b64Clean[:qLen])
	if dn < 6 && !okB64 {
		return 0, "", false, false, sawSpace
	}
	decoded := rawDec[:dn]
	if ser, chain, threat := matchDecodedBinaryDeser(decoded); ser != 0 || threat {
		if threat {
			return ser, "b64_" + chain, true, true, sawSpace
		}
		if hasBase64JavaGadgetMarker(decoded) {
			return ser | SerializedJavaNative, "b64_java_gadget_marker", true, true, sawSpace
		}
		return ser, "", false, true, sawSpace
	}
	if hasBase64JavaGadgetMarker(decoded) {
		return SerializedJavaNative, "b64_java_gadget_marker", true, true, sawSpace
	}
	return 0, "", false, false, sawSpace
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

func hasBase64JavaGadgetMarker(decoded []byte) bool {
	return containsAnyFold(decoded,
		"prototypeclonefactory", "invokertransformer", "instantiatefactory", "chainedtransformer",
		"constanttransformer", "templatesimpl", "annotationinvocationhandler", "jdbcrowsetimpl",
		"jtatransactionmanager", "commons.collections.functors", "commons.collections4.functors",
		"java.lang.processbuilder", "java.lang.runtime")
}

var b64FixedPrefixes = [...][]byte{
	[]byte("H4sI"),    // Gzip 0x1f 0x8b 0x08 (all FLG/MTIME/XFL variants)
	[]byte("rO0AB"),   // Java 0xac 0xed 0x00 0x05
	[]byte("clO0AB"),  // Prefixed Java stream
	[]byte("AAEAAAD"), // .NET BinaryFormatter
	[]byte("/wEP"),    // .NET ViewState LosFormatter
	[]byte("/wEW"),    // .NET ViewState variant
	[]byte("Y29z"),    // Pickle v0 "cos"
	[]byte("Y3Bv"),    // Pickle v0 "cposix"
	[]byte("Y3N1"),    // Pickle v0 "csubprocess"
	[]byte("Y2J1"),    // Pickle v0 "cbuiltins"
	[]byte("Y19f"),    // Pickle v0 "c__builtin__"
	[]byte("Y29w"),    // Pickle v0 "coperator"
	[]byte("Y3Vy"),    // Pickle v0 "curllib"
	[]byte("KGRw"),    // Pickle v0 "(dp"
	[]byte("KGxw"),    // Pickle v0 "(lp"
	[]byte("KGlv"),    // Pickle v0 "(io..."
	[]byte("HByb3Rv"), // CRS 944300 raw classdesc fragment ("...\x1cprototypeclonefactory")
	[]byte("aW52b2tlcnRyYW5zZm9ybWVy"),
	[]byte("Y19v"), // Pickle v0 "c_o..." ("c_operator", "c_os")
}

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
				switch c0 {
				case 'g':
					if dynBits&(1<<0) != 0 && c1 == 'A' && c2 >= 'E' && c2 <= 'X' && !isMidBase64Stream(s, i) {
						return i
					}
				case 'B':
					if dynBits&(1<<1) != 0 && c1 == 'A' && c2 >= 'g' && c2 <= 'j' && !isMidBase64Stream(s, i) {
						return i
					}
				case 'e':
					if ((dynBits&(1<<2) != 0 && c1 == 'A' && c2 >= 'E' && c2 <= 'H') ||
						(dynBits&(1<<3) != 0 && c1 == 'F' && c2 >= '4' && c2 <= '7') ||
						(dynBits&(1<<4) != 0 && c1 == 'J' && c2 >= 'w' && c2 <= 'z') ||
						(dynBits&(1<<5) != 0 && c1 == 'N' && c2 >= 'o' && c2 <= 'r')) && !isMidBase64Stream(s, i) {
						return i
					}
				}
			}
			if fixedBits != 0 {
				tail := s[i:]
				for _, entry := range b64ByFirst[c0] {
					if fixedBits&entry.bit != 0 && bytes.HasPrefix(tail, entry.prefix) {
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

func matchTextualDeserialization(sample []byte) (SerializedContentFlags, string, bool) {
	return matchTextualDeserializationMasked(sample, [4]uint64{}, false)
}

func hasDeserBackslashEscapeKind(sample []byte) (hasQuote, hasHexUni bool) {
	rem := sample
	for len(rem) >= 2 {
		idx := bytes.IndexByte(rem, '\\')
		if idx < 0 || idx+1 >= len(rem) {
			break
		}
		switch rem[idx+1] {
		case 'u', 'U', 'x', 'X':
			return hasQuote, true
		case '"':
			hasQuote = true
		}
		rem = rem[idx+2:]
	}
	return hasQuote, false
}

var deserUnescPool = sync.Pool{New: func() any { return new([4096]byte) }}

func matchTextualDeserializationMasked(sample []byte, mask [4]uint64, hasMask bool) (SerializedContentFlags, string, bool) {
	var ser SerializedContentFlags
	if s1, chain, threat := matchTextualDeserializationViewMasked(sample, mask, hasMask); s1 != 0 || threat {
		ser |= s1
		if threat {
			return ser, chain, true
		}
	}
	const escFollow = (uint64(1) << ('u' - 64)) | (uint64(1) << ('U' - 64)) | (uint64(1) << ('x' - 64)) | (uint64(1) << ('X' - 64))
	canEsc := !hasMask || (mask['\\'>>6]&(uint64(1)<<('\\'&63)) != 0 && (mask[1]&escFollow != 0 || (mask[0]&(uint64(1)<<'"') != 0 && mayHaveQuoteEscapedStructure(mask))))
	if canEsc {
		hasQuote, hasHexUni := hasDeserBackslashEscapeKind(sample)
		if hasHexUni || (hasQuote && (!hasMask || mayHaveQuoteEscapedStructure(mask))) {
			if s2, chain, threat := matchTextualDeserializationEscaped(sample); s2 != 0 || threat {
				ser |= s2
				if threat {
					return ser, chain, true
				}
			}
		}
	}
	return ser, "", false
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
		(has('_') && has(':') && (mask[1]&protoLower) == protoLower) ||
		((mask[1] & ctorProtoLowerMask) == ctorProtoLowerMask) ||
		(has(':') && mask[0]&digitBits != 0 && (has('O') || has('o') || has('C') || has('c'))) ||
		(has('.') && (foldedAlpha&invokerCommonLetters) == invokerCommonLetters)
}

func matchTextualDeserializationEscaped(sample []byte) (SerializedContentFlags, string, bool) {
	buf := deserUnescPool.Get().(*[4096]byte)
	defer deserUnescPool.Put(buf)
	n, umask := unescapeJSONIntoStackBufMasked(sample, buf[:])
	if n == 0 {
		return 0, "", false
	}
	return matchTextualDeserializationViewMasked(buf[:n], umask, true)
}

func unescapeJSONIntoStackBufMasked(src, dst []byte) (int, [4]uint64) {
	var m [4]uint64
	n := 0
	for i := 0; i < len(src) && n < len(dst); i++ {
		if src[i] == '\\' && i+1 < len(src) {
			switch src[i+1] {
			case '"', '\\', '/':
				b := src[i+1]
				dst[n] = b
				m[b>>6] |= uint64(1) << (b & 63)
				n++
				i++
				continue
			case 'n':
				dst[n] = '\n'
				m[0] |= uint64(1) << '\n'
				n++
				i++
				continue
			case 'r':
				dst[n] = '\r'
				m[0] |= uint64(1) << '\r'
				n++
				i++
				continue
			case 't':
				dst[n] = '\t'
				m[0] |= uint64(1) << '\t'
				n++
				i++
				continue
			case 'x', 'X':
				if i+3 < len(src) {
					hi, ok1 := hexNibble(src[i+2])
					lo, ok2 := hexNibble(src[i+3])
					if ok1 && ok2 {
						b := (hi << 4) | lo
						dst[n] = b
						m[b>>6] |= uint64(1) << (b & 63)
						n++
						i += 3
						continue
					}
				}
			case 'u', 'U':
				if i+5 < len(src) {
					if u, ok := parseHex16Bytes(src[i+2 : i+6]); ok && u < 0x80 {
						b := byte(u)
						dst[n] = b
						m[b>>6] |= uint64(1) << (b & 63)
						n++
						i += 5
						continue
					}
				}
			}
		}
		b := src[i]
		dst[n] = b
		m[b>>6] |= uint64(1) << (b & 63)
		n++
	}
	return n, m
}

func matchTextualDeserializationView(s []byte) (SerializedContentFlags, string, bool) {
	return matchTextualDeserializationViewMasked(s, [4]uint64{}, false)
}

func matchTextualDeserializationViewMasked(s []byte, mask [4]uint64, hasMask bool) (SerializedContentFlags, string, bool) {
	has := func(c byte) bool { return !hasMask || mask[c>>6]&(uint64(1)<<(c&63)) != 0 }
	const digitBits = uint64(0x3ff) << '0'
	var ser SerializedContentFlags

	// 1. PHP Arbitrary-Length Serialized Object / Custom Serializable: O:+?<len>:"<ClassName>": or C:+?<len>:"<ClassName>":
	if has('"') && has(':') && (!hasMask || mask[0]&digitBits != 0) && (has('O') || has('o') || has('C') || has('c')) {
		if found, threat := classifyPHPSerializedObject(s); found {
			ser |= SerializedPHPObject
			if threat {
				return ser, "php_serialized_pop_gadget", true
			}
		}
	}

	// 2. Jackson DefaultTyping 2-tuple polymorphic array: ["com.pkg.ClassName", { ... }]
	if has('[') && has('"') && has('.') && has(',') {
		if fqcn, ok := extractJacksonPolymorphicArrayFQCN(s); ok {
			ser |= SerializedJavaJSONPoly
			if isDangerousJavaPolymorphicSink(fqcn, s) {
				return ser, "jackson_polymorphic_gadget", true
			}
		}
	}

	// 3. .NET Json.NET "$type" / ASP.NET "__type": "Namespace.Type, Assembly" OR Java "$type" polymorphic discriminator
	if (has('$') || has('_')) && has('"') && has(':') {
		if sDotNet, threat := classifyDollarTypeField(s); sDotNet != 0 {
			ser |= sDotNet
			if threat {
				return ser, "dotnet_or_java_dollar_type_gadget", true
			}
		}
	}

	// 4. Fastjson "@type" & Jackson "@class" polymorphic JSON discriminators (exempting schema.org JSON-LD)
	if has('@') && has('"') && has(':') {
		if sPoly, chain, threat := classifyJavaJSONTypeDiscriminator(s); sPoly != 0 {
			ser |= sPoly
			if threat {
				return ser, chain, true
			}
		}
	}

	// 5. Java XMLDecoder, XStream (<dynamic-proxy>, <pkg.ClassName>...), & SnakeYAML/PyYAML (!!pkg.Class)
	if has('!') || (has('<') && (has('.') || has('-') || has('j') || has('J'))) {
		if sXML, chain, threat := classifyXMLAndYAMLDeserializationMasked(s, mask, hasMask); sXML != 0 {
			ser |= sXML
			if threat {
				return ser, chain, true
			}
		}
	}

	// 6. Nested JSON / Query Prototype Pollution & CRS 944240 runtime gadget keys
	const ctorProtoLowerMask = (uint64(1) << ('c' - 64)) | (uint64(1) << ('o' - 64)) | (uint64(1) << ('n' - 64)) |
		(uint64(1) << ('s' - 64)) | (uint64(1) << ('t' - 64)) | (uint64(1) << ('r' - 64)) | (uint64(1) << ('u' - 64)) |
		(uint64(1) << ('p' - 64)) | (uint64(1) << ('y' - 64)) | (uint64(1) << ('e' - 64))
	if has('"') {
		if has('_') && has(':') && (!hasMask || (mask[1]&protoLower) == protoLower) &&
			bytes.Contains(s, []byte(`"__proto__"`)) && bytes.IndexByte(s, ':') >= 0 {
			return ser, "js_prototype_pollution", true
		}
		if (!hasMask || (mask[1]&ctorProtoLowerMask) == ctorProtoLowerMask) &&
			bytes.Contains(s, []byte(`"constructor"`)) && bytes.Contains(s, []byte(`"prototype"`)) {
			return ser, "js_prototype_pollution", true
		}
	}
	foldedAlpha := mask[1] | ((mask[1] & (uint64(0x3ffffff) << 1)) << 32)
	if has('.') && (has('"') || has('{') || has(':') || has('<')) &&
		(!hasMask || (foldedAlpha&invokerCommonLetters) == invokerCommonLetters) &&
		((!hasMask || (foldedAlpha&invokerVKM) == invokerVKM) && containsMIMEFoldASCII(s, "invokertransformer") &&
			(containsMIMEFoldASCII(s, "runtime.invokertransformer") || containsMIMEFoldASCII(s, "functors.invokertransformer")) ||
			(!hasMask || (foldedAlpha&instUCYS) == instUCYS) && containsMIMEFoldASCII(s, "functors.instantiatefactory")) {
		return ser | SerializedJavaJSONPoly, "java_invokertransformer_gadget", true
	}

	return ser, "", false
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
var phpColonQuote = []byte{':', '"'}

func classifyPHPSerializedObject(b []byte) (found bool, dangerous bool) {
	for pos := 0; pos+6 <= len(b); {
		rel := bytes.Index(b[pos:], phpColonQuote)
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
			return true, true
		}
	}
	return found, false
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
	return (firstChar >= 'a' && firstChar <= 'z') && (lastFirst >= 'A' && lastFirst <= 'Z')
}

// isDangerousJavaPolymorphicSink distinguishes dangerous Fastjson / Jackson / XStream / Hessian
// gadget classes and remote lookup/JDBC/execution sinks from benign serialized value/config beans.
func isDangerousJavaPolymorphicSink(fqcn, fullView []byte) bool {
	// L...; or [com... JNI/array Fastjson autoType obfuscation is inherently an exploit bypass
	if len(fqcn) > 3 && (fqcn[0] == '[' || (fqcn[0] == 'L' && fqcn[len(fqcn)-1] == ';')) {
		return true
	}
	if containsAnyFold(fqcn,
		"jndi", "rowset", "datasource", ".driver", "drivermanager",
		"transactionmanager", "usertransaction", "jta.",
		"rmi.", "rmiconnector", "corba", "iiop", "naming.",
		"referenceindirector", "referencemaker", "referenceable", "referencebean",
		"advisedsupport", "hotswappable", "targetsource", "invocationhandler", "aopproxy",
		"clientinterceptor", "serviceexporter", "remoting.",
		"functors", "transformer", "lazymap", "tiedmapentry", "beancomparator",
		"templatesimpl", "translet", "bcel", "xmldecoder",
		"processbuilder", "java.lang.runtime", "scriptengine",
		"groovy.runtime", "methodclosure", "convertedclosure",
		"bsh.", "beanshell", "mozilla.javascript", "rhino", "javassist", "bytebuddy",
		"aspectj.weaver", "storeablecachingmap",
		"diskfileitem", "deferredfileoutputstream",
		"c3p0", "mchange.v2", "hikari", "druid.pool.", "druiddatasource", "druidxadatasource", "druidabstractdatasource", "ibatis.datasource", "commons.dbcp",
		"catalina.realm", "shiro.realm", "logback.classic.sift", "logback.core.db",
		"commons.configuration", "xalan.", "unixprintservice",
		"java.net.inet", "java.net.url", "classloader", " filewriter", "fileoutputstream") {
		return true
	}
	if containsAnyFold(fullView,
		"ldap://", "ldaps://", "rmi://", "iiop://", "corbaname:", "jdbc:",
		"$$bcel$$", "java.naming.provider.url", "java.naming.factory",
		"autodeserialize", "initsql", "runscript from", "shellexec") {
		return true
	}
	return false
}

func classifyDollarTypeField(b []byte) (SerializedContentFlags, bool) {
	idx := bytes.Index(b, []byte(`"$type"`))
	keyLen := 7
	if idx < 0 {
		idx = bytes.Index(b, []byte(`"__type"`))
		keyLen = 8
	}
	if idx < 0 {
		return 0, false
	}
	typeSpec, ok := extractJSONStringValueAfterColon(b[idx+keyLen:])
	if !ok {
		return 0, false
	}
	// .NET Json.NET assembly-qualified type: "Namespace.TypeName, AssemblyName"
	if bytes.IndexByte(typeSpec, '.') > 0 && bytes.IndexByte(typeSpec, ',') > 0 {
		if hasDangerousDotNetGadget(typeSpec) || hasDangerousDotNetGadget(b) {
			return SerializedDotNet, true
		}
		return SerializedDotNet, false
	}
	// Fastjson2 / Jackson custom "$type": "org.pkg.Class"
	if isValidJavaFQCN(typeSpec) {
		if isDangerousJavaPolymorphicSink(typeSpec, b) {
			return SerializedJavaJSONPoly, true
		}
		return SerializedJavaJSONPoly, false
	}
	return 0, false
}

func classifyJavaJSONTypeDiscriminator(b []byte) (SerializedContentFlags, string, bool) {
	var ser SerializedContentFlags
	// Check both Fastjson "@type" and Jackson "@class" (iterating over all occurrences in nested JSON)
	for _, key := range [...]string{`"@type"`, `"@class"`} {
		kb := []byte(key)
		rem := b
		for len(rem) > len(kb)+6 {
			idx := bytes.Index(rem, kb)
			if idx < 0 {
				break
			}
			after := rem[idx+len(kb):]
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
					return ser, "jackson_at_class_gadget", true
				}
				return ser, "fastjson_autotype_gadget", true
			}
		}
	}
	return ser, "", false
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
	has := func(c byte) bool { return !hasMask || mask[c>>6]&(uint64(1)<<(c&63)) != 0 }
	if has('!') {
		// 0. Ruby Psych YAML `!ruby/object:` / `!ruby/hash:` / `!ruby/struct:` polymorphic tags
		if (has('r') || has('R')) && has('/') {
			if idx := bytes.Index(b, []byte("!ruby/")); idx >= 0 {
				rest := b[idx+6:]
				if containsAnyFold(rest, "gem::", "erb", "deprecatedinstancevariableproxy", "activesupport::", "net::writeadapter", "net::bufferedio", "webrick", "drb::", "open3", "kernel", "tempfile", "rack::") {
					return SerializedRubyMarshal, "ruby_yaml_psych_gadget", true
				}
				return SerializedRubyMarshal, "", false
			}
		}
		// 1. SnakeYAML / PyYAML polymorphic `!!pkg.Class` or `!<tag:yaml.org,2002:python/object:...>`
		if idx := bytes.Index(b, []byte("!!")); idx >= 0 {
			rest := b[idx+2:]
			end := 0
			for end < len(rest) && end < 160 {
				c := rest[end]
				if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '$' || c == '/' || c == ':' {
					end++
				} else {
					break
				}
			}
			tag := rest[:end]
			if hasPrefixFoldASCII(tag, "python/object") {
				if containsAnyFold(tag, "apply:", "new:", "os.", "posix.", "subprocess.", "builtins.", "eval", "exec") ||
					containsAnyFold(b, "os.system", "subprocess", "popen") {
					return SerializedPythonPickle, "pyyaml_object_gadget", true
				}
				return SerializedPythonPickle, "", false
			}
			if isValidJavaFQCN(tag) {
				if isDangerousJavaPolymorphicSink(tag, b) || containsMIMEFoldASCII(tag, "scriptengine") {
					return SerializedJavaXML, "snakeyaml_constructor_gadget", true
				}
				return SerializedJavaXML, "", false
			}
		}
	}

	if !has('<') || (!hasMask && bytes.IndexByte(b, '<') < 0) {
		return 0, "", false
	}

	// 2. Java XMLDecoder (<java ...><object/new/void class=...>)
	if (has('j') || has('J')) && (has('v') || has('V')) && containsMIMEFoldASCII(b, "<java") &&
		(containsMIMEFoldASCII(b, "<object") || containsMIMEFoldASCII(b, "<new") || containsMIMEFoldASCII(b, "xmldecoder")) &&
		(containsMIMEFoldASCII(b, "class=") || containsMIMEFoldASCII(b, "<void")) {
		if isDangerousJavaPolymorphicSink(b, b) || containsAnyFold(b, "processbuilder", "runtime", "exec", "socket", "urlclassloader", "fileoutputstream", "jndi") {
			return SerializedJavaXML, "java_xmldecoder_gadget", true
		}
		return SerializedJavaXML, "", false
	}

	// 3. XStream dynamic-proxy / event-handler / sorted-set (<handler class="..."> or <handler>)
	foldedAlpha := mask[1] | ((mask[1] & (uint64(0x3ffffff) << 1)) << 32)
	const (
		dynProxyAlpha = (uint64(1) << ('d' - 64)) | (uint64(1) << ('y' - 64)) | (uint64(1) << ('n' - 64)) | (uint64(1) << ('m' - 64)) | (uint64(1) << ('p' - 64)) | (uint64(1) << ('x' - 64))
		evtHdlrAlpha  = (uint64(1) << ('e' - 64)) | (uint64(1) << ('v' - 64)) | (uint64(1) << ('h' - 64)) | (uint64(1) << ('d' - 64)) | (uint64(1) << ('l' - 64))
		sortedAlpha   = (uint64(1) << ('s' - 64)) | (uint64(1) << ('o' - 64)) | (uint64(1) << ('r' - 64)) | (uint64(1) << ('t' - 64)) | (uint64(1) << ('d' - 64))
	)
	if has('-') && ((!hasMask || (foldedAlpha&dynProxyAlpha) == dynProxyAlpha) && containsMIMEFoldASCII(b, "<dynamic-proxy") ||
		(!hasMask || (foldedAlpha&evtHdlrAlpha) == evtHdlrAlpha) && containsMIMEFoldASCII(b, "<event-handler") ||
		(!hasMask || (foldedAlpha&sortedAlpha) == sortedAlpha) && containsMIMEFoldASCII(b, "<sorted-set")) &&
		(containsMIMEFoldASCII(b, "<interface>") || containsMIMEFoldASCII(b, "<handler") || containsMIMEFoldASCII(b, "processbuilder") || containsMIMEFoldASCII(b, "eventhandler")) {
		return SerializedJavaXML, "xstream_proxy_handler_gadget", true
	}

	// 4. XStream arbitrary root/nested FQCN element: `<org.pkg.ClassName>` or `<com.pkg.ClassName>`
	if !has('.') {
		return 0, "", false
	}
	var serializedJavaXMLFlag bool
	scan := b[:min(len(b), 4096)]
	for i := 0; i+10 < len(scan); i++ {
		next := bytes.IndexByte(scan[i:], '<')
		if next < 0 || next >= len(scan)-i-10 {
			break
		}
		i += next
		if scan[i+1] == '/' || scan[i+1] == '?' || scan[i+1] == '!' {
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
		if hasDot {
			tag := scan[i+1 : end]
			if isValidJavaFQCN(tag) {
				serializedJavaXMLFlag = true
				if isDangerousJavaPolymorphicSink(tag, b) {
					return SerializedJavaXML, "xstream_fqcn_gadget", true
				}
			}
		} else if end+10 < len(scan) && scan[end] == ' ' {
			tag := scan[i+1 : end]
			isSpringBean := eqFoldASCII(tag, "bean")
			attrWin := scan[end+1 : min(len(scan), end+192)]
			for _, pfx := range [...]string{"class='", `class="`} {
				if pIdx := bytes.Index(attrWin, []byte(pfx)); pIdx >= 0 {
					q := pfx[len(pfx)-1]
					after := attrWin[pIdx+len(pfx):]
					if qEnd := bytes.IndexByte(after, q); qEnd > 4 {
						clsAttr := after[:qEnd]
						if isValidJavaFQCN(clsAttr) {
							if isSpringBean {
								if isDangerousJavaPolymorphicSink(clsAttr, b) || containsAnyFold(b, "<constructor-arg", "factory-method=", "#{", "${jndi:") {
									return SerializedJavaXML, "spring_xml_bean_gadget", true
								}
							} else {
								serializedJavaXMLFlag = true
								if isDangerousJavaPolymorphicSink(clsAttr, b) {
									return SerializedJavaXML, "xstream_class_attr_gadget", true
								}
							}
						}
					}
				}
			}
		}
		i = end
	}
	if serializedJavaXMLFlag {
		return SerializedJavaXML, "", false
	}
	return 0, "", false
}

// matchEscapedExpressionInjection folds octal (\137, \43), hex (\x5f, \u005f), and adjacent
// quote-concatenated ('__glo'~'bals__', '__in'+'it__') literals inside template/EL delimiters.
func matchEscapedExpressionInjection(b []byte) (string, bool) {
	hasDelim := bytes.Contains(b, []byte("{{")) || bytes.Contains(b, []byte("{%")) ||
		bytes.Contains(b, []byte("${")) || bytes.Contains(b, []byte("%{")) || bytes.Contains(b, []byte("#{"))
	if !hasDelim {
		return "", false
	}
	hasEsc := bytes.IndexByte(b, '\\') >= 0
	hasConcat := bytes.Contains(b, []byte("'+")) || bytes.Contains(b, []byte("'~")) ||
		bytes.Contains(b, []byte(`"+`)) || bytes.Contains(b, []byte(`"~`)) ||
		bytes.Contains(b, []byte("' +")) || bytes.Contains(b, []byte("' ~")) ||
		bytes.Contains(b, []byte(`" +`)) || bytes.Contains(b, []byte(`" ~`))
	if !hasEsc && !hasConcat {
		return "", false
	}
	return foldEscapedExpressionIntoStack(b)
}

func foldEscapedExpressionIntoStack(b []byte) (string, bool) {
	var folded [2048]byte
	n := 0
	changed := false
	for i := 0; i < len(b) && n < len(folded); i++ {
		if b[i] == '\\' && i+1 < len(b) {
			if (b[i+1] == 'x' || b[i+1] == 'X') && i+3 < len(b) {
				hi, ok1 := hexNibble(b[i+2])
				lo, ok2 := hexNibble(b[i+3])
				if ok1 && ok2 {
					folded[n] = (hi << 4) | lo
					n++
					i += 3
					changed = true
					continue
				}
			}
			if b[i+1] == 'u' && i+5 < len(b) && b[i+2] == '0' && b[i+3] == '0' {
				hi, ok1 := hexNibble(b[i+4])
				lo, ok2 := hexNibble(b[i+5])
				if ok1 && ok2 {
					folded[n] = (hi << 4) | lo
					n++
					i += 5
					changed = true
					continue
				}
			}
			if b[i+1] >= '0' && b[i+1] <= '7' {
				octVal := int(b[i+1] - '0')
				consumed := 1
				for consumed < 3 && i+1+consumed < len(b) && b[i+1+consumed] >= '0' && b[i+1+consumed] <= '7' {
					next := octVal*8 + int(b[i+1+consumed]-'0')
					if next > 127 {
						break
					}
					octVal = next
					consumed++
				}
				if octVal >= 0x20 && octVal <= 0x7e {
					folded[n] = byte(octVal)
					n++
					i += consumed
					changed = true
					continue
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
	if containsAnyFold(view,
		"__class__", "__mro__", "__subclasses__", "__globals__", "__builtins__", "__import__", "__init__",
		"_memberaccess", "allowstaticmethodaccess", "java.lang.runtime", "processbuilder",
		"getruntime()", "forname(", "getclassloader", "freemarker.template.utility.execute") {
		return "escaped_expression_gadget", true
	}
	return "", false
}

// matchFoundationalClassicalGaps covers deterministic classical CWE gaps:
// 1. W3C XInclude XXE (<xi:include href="file:///..." / "http://internal...");
// 2. Server-Side Includes (<!--#exec cmd=... / <!--#include virtual=...) & ESI (<esi:include src=...);
// 3. XSLT server-side code execution (<xsl:stylesheet / <xsl:transform + Runtime / ProcessBuilder / java:);
// 4. JWT header tampering (alg:none / jku / x5u / path-traversal kid);
// 5. LDAP filter breakouts (*)(uid=*, *)(&(...), )(|(password=*).
func matchFoundationalClassicalGaps(sample []byte, allowSSRF bool) (classicalInspectMatch, bool) {
	return matchFoundationalClassicalGapsMasked(sample, allowSSRF, [4]uint64{}, false)
}

func matchFoundationalClassicalGapsMasked(sample []byte, allowSSRF bool, mask [4]uint64, hasMask bool) (classicalInspectMatch, bool) {
	has := func(c byte) bool { return !hasMask || mask[c>>6]&(uint64(1)<<(c&63)) != 0 }
	foldedAlpha := mask[1] | ((mask[1] & (uint64(0x3ffffff) << 1)) << 32)
	var observed classicalInspectMatch
	if has('<') && (has(':') || has('!')) && (hasMask || bytes.IndexByte(sample, '<') >= 0) {
		if has(':') {
			const (
				includAlpha = (uint64(1) << ('i' - 64)) | (uint64(1) << ('n' - 64)) | (uint64(1) << ('c' - 64)) | (uint64(1) << ('l' - 64)) | (uint64(1) << ('u' - 64)) | (uint64(1) << ('d' - 64)) | (uint64(1) << ('e' - 64))
				xiAlpha     = includAlpha | (uint64(1) << ('x' - 64)) | (uint64(1) << ('h' - 64)) | (uint64(1) << ('r' - 64)) | (uint64(1) << ('f' - 64))
				esiAlpha    = includAlpha | (uint64(1) << ('s' - 64)) | (uint64(1) << ('r' - 64))
				xslAlpha    = (uint64(1) << ('x' - 64)) | (uint64(1) << ('s' - 64)) | (uint64(1) << ('l' - 64)) | (uint64(1) << ('t' - 64))
			)
			// 1. XInclude XXE
			if (!hasMask || (foldedAlpha&xiAlpha) == xiAlpha) && has('=') &&
				containsMIMEFoldASCII(sample, "xi:include") && containsMIMEFoldASCII(sample, "href=") &&
				containsAnyFold(sample, "file:", "http://", "https://", "ftp://", "php:", "jar:", "netdoc:", "/etc/", "c:/", "web-inf") {
				return classicalInspectMatch{
					family: ClassXXE, behavior: clsBehXXE,
					chain: "xxe_xinclude_href", isThreat: true,
				}, true
			}
			// 3. Edge-Side Includes (ESI)
			if allowSSRF && (!hasMask || (foldedAlpha&esiAlpha) == esiAlpha) && has('=') &&
				containsMIMEFoldASCII(sample, "<esi:include") && containsMIMEFoldASCII(sample, "src=") {
				return classicalInspectMatch{
					family: ClassSSRF, behavior: clsBehSSRF,
					chain: "esi_include_ssrf", isThreat: true,
				}, true
			}
			// 4. XSLT Runtime / Extension Gadget Execution
			if (!hasMask || (foldedAlpha&xslAlpha) == xslAlpha) &&
				(containsMIMEFoldASCII(sample, "<xsl:stylesheet") || containsMIMEFoldASCII(sample, "<xsl:transform")) &&
				containsAnyFold(sample, "java.lang.runtime", "processbuilder", "http://xml.apache.org/xalan/java", "php:function", "msxsl:script") {
				return classicalInspectMatch{
					family: ClassSSTI, behavior: clsBehTemplate,
					chain: "xslt_extension_exec", isThreat: true,
				}, true
			}
		}
		// 2. Server-Side Includes (SSI)
		if has('!') && has('-') && has('#') && has('=') && bytes.Contains(sample, []byte("<!--#")) &&
			((containsMIMEFoldASCII(sample, "<!--#exec") && containsAnyFold(sample, "cmd=", "cgi=")) ||
				(containsMIMEFoldASCII(sample, "<!--#include") && containsAnyFold(sample, "file=", "virtual=") &&
					containsAnyFold(sample, "/etc/", "..", "web.xml", ".env", "passwd", "win.ini"))) {
			return classicalInspectMatch{
				family: ClassCMDi, behavior: clsBehCommand,
				chain: "ssi_directive_injection", isThreat: true,
			}, true
		}
	}

	// 5. JWT Header Tampering: eyJ<b64url>.<b64url>.[sig] with alg:none / jku / x5u / traversal kid
	if has('e') && has('y') && has('J') && has('.') {
		if idx := bytes.Index(sample, []byte("eyJ")); idx >= 0 && (idx == 0 || !isBase64AlphaNum(sample[idx-1])) {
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
		(bytes.Contains(sample, []byte("*)(")) || bytes.Contains(sample, []byte(")(|(")) || bytes.Contains(sample, []byte(")(&("))) &&
		(!hasMask || bytes.IndexByte(sample, '=') > 0) &&
		containsAnyFold(sample, "uid=", "cn=", "mail=", "objectclass=", "userpassword", "samaccountname", "memberof=", "=*)") {
		return classicalInspectMatch{
			family: ClassNoSQLiLDAPi, behavior: 0,
			chain: "ldap_filter_breakout", isThreat: true,
		}, true
	}

	return observed, false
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
	if len(h.kid) != 0 && containsAnyFold(h.kid, "../", `..\`, "/dev/null", "/proc/", "/etc/", "' union ", "\" union ", "|", ";") {
		return "jwt_kid_header_injection", true
	}
	remote := false
	for _, u := range [...][]byte{h.jku, h.x5u} {
		if !hasPrefixFoldASCII(u, "https://") && !hasPrefixFoldASCII(u, "http://") {
			continue
		}
		remote = true
		if _, bad := matchSSRFDifferential(u); bad {
			return "jwt_remote_key_url_injection", true
		}
	}
	sig := tok[dot1+1+dot2Rel+1:]
	if eqFoldASCII(h.alg, "none") && (len(sig) == 0 || sig[0] <= ' ' || sig[0] == '"' || sig[0] == '&') {
		return "jwt_alg_none_bypass", true
	}
	if remote {
		return "jwt_key_reference", false
	}
	return "", false
}

// matchSSRFDifferential detects multi-parser URL authority differentials (RFC 3986 vs WHATWG vs Java URL vs curl)
// and obfuscated/rebinding internal SSRF targets without disturbing plain open-redirect backslash URLs.
func matchSSRFDifferential(sample []byte) (string, bool) {
	return matchSSRFDifferentialMasked(sample, [4]uint64{}, false)
}

func matchSSRFDifferentialMasked(sample []byte, mask [4]uint64, hasMask bool) (string, bool) {
	if !hasMask || (mask[0]&((uint64(1)<<':')|(uint64(1)<<'/')) == ((uint64(1)<<':')|(uint64(1)<<'/'))) {
		if idx := bytes.Index(sample, []byte("://")); idx >= 0 {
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
		idx := bytes.Index(rem, []byte("://"))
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
			if hashAt := bytes.Index(rawAuth, []byte("#@")); hashAt > 0 {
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

func eqFoldASCII(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		cb := b[i]
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		cs := s[i]
		if cs >= 'A' && cs <= 'Z' {
			cs += 'a' - 'A'
		}
		if cb != cs {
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
