package secvec

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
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
	case "$type":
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
type classicalPlan uint8

const (
	checkBinary classicalPlan = 1 << iota
	checkEncoded
	checkStructure
	checkExpression
	checkMarkupAuth
	checkAuthority
	checkAll = checkBinary | checkEncoded | checkStructure | checkExpression | checkMarkupAuth | checkAuthority
)

func inspectMaskedClassical(raw []byte, mask [4]uint64, n int, allowSSRF bool) (classicalInspectMatch, bool) {
	if len(raw) != n {
		return inspectDeserializationAndClassical(raw, "", allowSSRF)
	}
	if n < 6 {
		return classicalInspectMatch{}, false
	}
	has := func(c byte) bool { return mask[c>>6]&(uint64(1)<<(c&63)) != 0 }
	var plan classicalPlan
	if has(0) || has(0x80) || has(0xac) || has(0xff) || has(4) || has(0x1f) || hasRFC1950ZlibHeader(raw) ||
		has('\n') && (raw[0] == 'c' || raw[0] == '(' || raw[0] == 'i') || n >= 28 && (has('_') || has('G') && has('B') && has('M')) {
		plan |= checkBinary
	}
	if n >= 12 && (has('%') || mask[1]&0x7fffffe != 0 && possibleEncodedPrefix(mask)) {
		plan |= checkEncoded
	}
	// PHP class headers and JSON discriminators require a quote. Java
	// factory references require a dot and a structural delimiter. Escaped
	// forms still take the full path, even with no visible punctuation.
	if has('<') || has('!') || has('\\') ||
		has('"') && (has(':') || has('[') || has('c') && has('p')) ||
		has('.') && (has('"') || has(':') || has('{')) && (has('f') || has('F')) {
		plan |= checkStructure
	}
	if has('{') && (has('\\') || has('+') || has('~')) {
		plan |= checkExpression
	}
	if has('<') && (has(':') || has('!')) || has(')') && has('(') && has('=') && (has('*') || has('|') || has('&')) ||
		has('J') && has('e') && has('y') && has('.') {
		plan |= checkMarkupAuth
	}
	if allowSSRF && (has(':') && has('/') || has('%') && has('3') && has('2')) {
		plan |= checkAuthority
	}
	if plan == 0 && !(n >= 16 && n <= 128 && has('.') && (has('R') || has('r'))) {
		return classicalInspectMatch{}, false
	}
	return inspectClassicalPlan(raw, "", allowSSRF, plan)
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

func possibleEncodedPrefix(mask [4]uint64) bool {
	for _, pair := range encodedPrefixes {
		if mask[pair[0]>>6]&(uint64(1)<<(pair[0]&63)) != 0 && mask[pair[1]>>6]&(uint64(1)<<(pair[1]&63)) != 0 {
			return true
		}
	}
	return false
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
	if len(raw) == 0 {
		return classicalInspectMatch{}, false
	}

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
	if len(sample) >= 16 && len(sample) <= 128 && bytes.IndexByte(sample, '.') > 0 && runtimeFactoryRef(sample) {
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
		if ser, chain, threat := peelEncodedCompressedDeser(sample); ser != 0 || threat {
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
	if plan&checkStructure != 0 && bytes.IndexAny(sample, `{[<:"!\@$`) >= 0 {
		if ser, chain, threat := matchTextualDeserialization(sample); ser != 0 || threat {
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
	if plan&checkExpression != 0 && bytes.IndexByte(sample, '{') >= 0 {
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
		m, ok = matchFoundationalClassicalGaps(sample, allowSSRF)
		if ok {
			m.serialized |= accSer
			return m, true
		}

	}
	// 6. SSRF Multi-Parser URL Authority Differential
	if allowSSRF && plan&checkAuthority != 0 {
		if chain, ok := matchSSRFDifferential(sample); ok {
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
	if bytes.IndexByte(head, '_') >= 0 && containsMIMEFoldASCII(head, "__halt_compiler") && hasAnyPHPSerializedObject(full[:min(len(full), 32768)]) {
		return true
	}
	if len(full) > 16384 {
		tail := full[len(full)-16384:]
		if bytes.IndexByte(tail, '_') >= 0 && containsMIMEFoldASCII(tail, "__halt_compiler") && hasAnyPHPSerializedObject(tail) {
			return true
		}
	}
	return false
}

func hasRFC1950ZlibHeader(b []byte) bool {
	if len(b) < 2 {
		return false
	}
	if hasZlibHeader(b) {
		return true
	}
	// RFC 1950 CMF/FLG: CM == 8 (deflate), CINFO <= 7 (<=32K window), (CMF*256 + FLG) % 31 == 0
	cmf, flg := b[0], b[1]
	return (cmf&0x0f) == 8 && (cmf>>4) <= 7 && cmf >= 0x28 && ((uint16(cmf)<<8)|uint16(flg))%31 == 0
}

// The pooled decompressor may retain its input until Reset. Keep the
// decode scratch on the stack for uncompressed candidates.
func matchDecodedBinaryDeser(decoded []byte) (SerializedContentFlags, string, bool) {
	if hasGzipHeader(decoded) || hasRFC1950ZlibHeader(decoded) {
		cp := append([]byte(nil), decoded...)
		return matchBinaryOrArchiveDeser(cp, cp)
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
		if dec, ok := readGzipBounded(sample, 8192); ok && len(dec) >= 6 {
			if s2, chain, threat := matchUncompressedBinaryDeser(dec); s2 != 0 || threat {
				ser |= s2
				if threat {
					return ser, "gzip_" + chain, true
				}
			}
			if s2, chain, threat := matchTextualDeserialization(dec); s2 != 0 || threat {
				ser |= s2
				if threat {
					return ser, "gzip_" + chain, true
				}
			}
		}
	} else if hasRFC1950ZlibHeader(sample) {
		if dec, ok := readDeflateBounded(sample, 8192); ok && len(dec) >= 6 {
			if s2, chain, threat := matchUncompressedBinaryDeser(dec); s2 != 0 || threat {
				ser |= s2
				if threat {
					return ser, "zlib_" + chain, true
				}
			}
			if s2, chain, threat := matchTextualDeserialization(dec); s2 != 0 || threat {
				ser |= s2
				if threat {
					return ser, "zlib_" + chain, true
				}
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

	for i := 0; i < len(ops); i++ {
		switch ops[i] {
		// Do not interpret bytes inside length-delimited values, frame
		// headers or numeric operands as opcodes. The view can end in
		// a truncated frame, so check sizes before advancing.
		case 0x95, 'G': // FRAME header or BINFLOAT
			if len(ops)-i < 9 {
				return false, false
			}
			i += 8
		case 'J', 'j', 'r', 0x84:
			i += 4
		case 'M', 0x83:
			i += 2
		case 'K', 'q', 'h', 0x82:
			i++
		case 'U', 'C', 0x8c, 0x8a, 'X', 'T', 'B', 0x8b, 0x8d, 0x8e, 0x96:
			rest := ops[i+1:]
			var size uint64
			var width int
			switch ops[i] {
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
				if !hasOnlySafeStackGlobalBefore(ops[:i]) {
					unsafeCallable = true
				}
			}
		case 'R', 'o', 0x81, 0x92: // REDUCE, OBJ, NEWOBJ, NEWOBJ_EX
			if sawCallable {
				sawInvoke = true
			}
		case '}', ']', ')', 0x94, 0x85, 0x86, 0x87:
			sawStructOp = true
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
	s := trimASCIISpaceBytes(sample)
	if len(s) < 12 {
		return 0, "", false
	}
	if len(s) >= 14 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		s = s[1 : len(s)-1]
	}
	if bytes.IndexByte(s[:min(len(s), 160)], '%') >= 0 {
		return peelURLDecodedDeser(s)
	}
	return peelCleanBase64Deser(s)
}

func peelURLDecodedDeser(s []byte) (SerializedContentFlags, string, bool) {
	var urlBuf [5464]byte
	n := 0
	// Preserve literal plus bytes. Copy contiguous spans only once, even
	// for long form fields with just a few percent escapes.
	for len(s) > 0 && n < len(urlBuf) {
		span := min(len(s), len(urlBuf)-n)
		i := bytes.IndexByte(s[:span], '%')
		if i < 0 {
			n += copy(urlBuf[n:], s[:span])
			break
		}
		n += copy(urlBuf[n:], s[:i])
		s = s[i:]
		if len(s) >= 3 {
			hi, ok1 := hexNibble(s[1])
			lo, ok2 := hexNibble(s[2])
			if ok1 && ok2 {
				urlBuf[n] = hi<<4 | lo
				n++
				s = s[3:]
				continue
			}
		}
		urlBuf[n] = '%'
		n++
		s = s[1:]
	}
	dec := urlBuf[:n]
	var accSer SerializedContentFlags
	if ser, chain, threat := matchUncompressedBinaryDeser(dec); ser != 0 || threat {
		accSer |= ser
		if threat {
			return accSer, "url_" + chain, true
		}
	} else if hasGzipHeader(dec) || hasRFC1950ZlibHeader(dec) {
		// Copy only on verified Gzip/Zlib header so stack-allocated urlBuf never escapes to bytes.NewReader
		cp := append([]byte(nil), dec...)
		if ser, chain, threat := matchBinaryOrArchiveDeser(cp, cp); ser != 0 || threat {
			accSer |= ser
			if threat {
				return accSer, "url_" + chain, true
			}
		}
	}
	// Also scan past key= prefix inside form-urlencoded wire fields (e.g., payload=%AC%ED%00%05...) with zero allocations
	if len(dec) >= 7 {
		if rel := bytes.Index(dec[1:len(dec)-2], []byte{0xac, 0xed, 0, 5}); rel >= 0 {
			ser, chain, threat := matchUncompressedBinaryDeser(dec[rel+1:])
			accSer |= ser
			if threat {
				return accSer, "url_" + chain, true
			}
		}
	}
	ser2, chain2, threat2 := peelCleanBase64Deser(dec)
	return accSer | ser2, chain2, threat2
}

func peelCleanBase64Deser(s []byte) (SerializedContentFlags, string, bool) {
	var accSer SerializedContentFlags
	searchFrom := 0
	for tries := 0; tries < 3 && searchFrom < len(s); tries++ {
		rel := findBase64DeserCandidateIdx(s[searchFrom:])
		if rel < 0 {
			break
		}
		off := searchFrom + rel
		searchFrom = off + 4
		if len(s)-off < 12 {
			break
		}
		cand := s[off:]

		var b64Clean [5464]byte
		cn := 0
		for i := 0; i < len(cand) && cn < len(b64Clean); i++ {
			c := cand[i]
			if c == '\r' || c == '\n' || c == ' ' || c == '\t' {
				continue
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
		if cn%4 == 2 && cn+2 <= len(b64Clean) {
			b64Clean[cn], b64Clean[cn+1] = '=', '='
			cn += 2
		} else if cn%4 == 3 && cn+1 <= len(b64Clean) {
			b64Clean[cn] = '='
			cn++
		}
		qLen := (cn / 4) * 4
		if qLen < 12 {
			continue
		}
		// Decode may write three bytes for every quartet, including the
		// last quartet of a bounded prefix without trailing padding.
		var rawDec [len(b64Clean) / 4 * 3]byte
		dn, err := base64.StdEncoding.Decode(rawDec[:], b64Clean[:qLen])
		if dn < 6 && err != nil {
			continue
		}
		decoded := rawDec[:dn]
		if ser, chain, threat := matchDecodedBinaryDeser(decoded); ser != 0 || threat {
			accSer |= ser
			if threat {
				return accSer, "b64_" + chain, true
			}
		}
		// OWASP CRS 944300 / Base64-embedded Java gadget identifiers inside XML/JSON fields
		if hasBase64JavaGadgetMarker(decoded) {
			return accSer | SerializedJavaNative, "b64_java_gadget_marker", true
		}
	}
	return accSer, "", false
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
}

// Index the fixed signatures once. Only inspect token boundaries and
// compare prefixes with the same first byte. Keep the dynamic families'
// original 4 KiB search budget and the full fixed-prefix search range.
var b64ByFirst = func() (out [256][][]byte) {
	for _, p := range b64FixedPrefixes {
		out[p[0]] = append(out[p[0]], p)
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

func findBase64DeserCandidateIdx(s []byte) int {
	for i := 0; i <= len(s)-12; i++ {
		c := s[i]
		if b64Second[c]&(1<<(s[i+1]&63)) == 0 || i > 0 && isBase64AlphaNum(s[i-1]) {
			continue
		}
		if i <= 4096 {
			b, d := s[i+1], s[i+2]
			switch {
			case c == 'g' && b == 'A' && d >= 'E' && d <= 'X', c == 'B' && b == 'A' && d >= 'g' && d <= 'j',
				c == 'e' && (b == 'A' || b == 'F' || b == 'J' || b == 'N') && isBase64AlphaNum(d):
				return i
			}
		}
		for _, p := range b64ByFirst[c] {
			if bytes.HasPrefix(s[i:], p) {
				return i
			}
		}
	}
	return -1
}

func isBase64AlphaNum(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func matchTextualDeserialization(sample []byte) (SerializedContentFlags, string, bool) {
	var ser SerializedContentFlags
	if s1, chain, threat := matchTextualDeserializationView(sample); s1 != 0 || threat {
		ser |= s1
		if threat {
			return ser, chain, true
		}
	}
	if bytes.IndexByte(sample, '\\') >= 0 &&
		(containsMIMEFoldASCII(sample, `\u`) || containsMIMEFoldASCII(sample, `\x`) || bytes.Contains(sample, []byte(`\"`))) {
		if s2, chain, threat := matchTextualDeserializationEscaped(sample); s2 != 0 || threat {
			ser |= s2
			if threat {
				return ser, chain, true
			}
		}
	}
	return ser, "", false
}

func matchTextualDeserializationEscaped(sample []byte) (SerializedContentFlags, string, bool) {
	var buf [4096]byte
	n := unescapeJSONIntoStackBuf(sample, buf[:])
	if n == 0 {
		return 0, "", false
	}
	return matchTextualDeserializationView(buf[:n])
}

func unescapeJSONIntoStackBuf(src, dst []byte) int {
	n := 0
	for i := 0; i < len(src) && n < len(dst); i++ {
		if src[i] == '\\' && i+1 < len(src) {
			switch src[i+1] {
			case '"', '\\', '/':
				dst[n] = src[i+1]
				n++
				i++
				continue
			case 'n':
				dst[n] = '\n'
				n++
				i++
				continue
			case 'r':
				dst[n] = '\r'
				n++
				i++
				continue
			case 't':
				dst[n] = '\t'
				n++
				i++
				continue
			case 'x', 'X':
				if i+3 < len(src) {
					hi, ok1 := hexNibble(src[i+2])
					lo, ok2 := hexNibble(src[i+3])
					if ok1 && ok2 {
						dst[n] = (hi << 4) | lo
						n++
						i += 3
						continue
					}
				}
			case 'u', 'U':
				if i+5 < len(src) {
					if u, ok := parseHex16Bytes(src[i+2 : i+6]); ok && u < 0x80 {
						dst[n] = byte(u)
						n++
						i += 5
						continue
					}
				}
			}
		}
		dst[n] = src[i]
		n++
	}
	return n
}

func matchTextualDeserializationView(s []byte) (SerializedContentFlags, string, bool) {
	var ser SerializedContentFlags

	// 1. PHP Arbitrary-Length Serialized Object / Custom Serializable: O:+?<len>:"<ClassName>": or C:+?<len>:"<ClassName>":
	if found, threat := classifyPHPSerializedObject(s); found {
		ser |= SerializedPHPObject
		if threat {
			return ser, "php_serialized_pop_gadget", true
		}
	}

	// 2. Jackson DefaultTyping 2-tuple polymorphic array: ["com.pkg.ClassName", { ... }]
	if fqcn, ok := extractJacksonPolymorphicArrayFQCN(s); ok {
		ser |= SerializedJavaJSONPoly
		if isDangerousJavaPolymorphicSink(fqcn, s) {
			return ser, "jackson_polymorphic_gadget", true
		}
	}

	// 3. .NET Json.NET "$type": "Namespace.Type, Assembly" OR Java "$type" polymorphic discriminator
	if sDotNet, threat := classifyDollarTypeField(s); sDotNet != 0 {
		ser |= sDotNet
		if threat {
			return ser, "dotnet_or_java_dollar_type_gadget", true
		}
	}

	// 4. Fastjson "@type" & Jackson "@class" polymorphic JSON discriminators (exempting schema.org JSON-LD)
	if sPoly, chain, threat := classifyJavaJSONTypeDiscriminator(s); sPoly != 0 {
		ser |= sPoly
		if threat {
			return ser, chain, true
		}
	}

	// 5. Java XMLDecoder, XStream (<dynamic-proxy>, <pkg.ClassName>...), & SnakeYAML/PyYAML (!!pkg.Class)
	if sXML, chain, threat := classifyXMLAndYAMLDeserialization(s); sXML != 0 {
		ser |= sXML
		if threat {
			return ser, chain, true
		}
	}

	// 6. Nested JSON / Query Prototype Pollution & CRS 944240 runtime gadget keys
	if bytes.Contains(s, []byte(`"__proto__"`)) && bytes.IndexByte(s, ':') >= 0 {
		return ser, "js_prototype_pollution", true
	}
	if bytes.Contains(s, []byte(`"constructor"`)) && bytes.Contains(s, []byte(`"prototype"`)) {
		return ser, "js_prototype_pollution", true
	}
	if bytes.IndexByte(s, '.') >= 0 && bytes.IndexAny(s, `"{:<`) >= 0 &&
		containsAnyFold(s, "runtime.invokertransformer", "functors.invokertransformer", "functors.instantiatefactory") {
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
func classifyPHPSerializedObject(b []byte) (found bool, dangerous bool) {
	if bytes.IndexByte(b, '"') < 0 {
		return false, false
	}
	for i := 0; i+8 < len(b); i++ {
		// Seek the mandatory colon using the platform byte search.
		next := bytes.IndexByte(b[i+1:], ':')
		if next < 0 || next >= len(b)-i-8 {
			break
		}
		i += next
		if (b[i] != 'O' && b[i] != 'o' && b[i] != 'C' && b[i] != 'c') || b[i+1] != ':' {
			continue
		}
		if i > 0 && isBase64AlphaNum(b[i-1]) {
			continue
		}
		j := i + 2
		hasPlus := false
		if j < len(b) && b[j] == '+' {
			hasPlus = true
			j++
		}
		startDigits := j
		clsLen := 0
		for j < len(b) && b[j] >= '0' && b[j] <= '9' && j-startDigits <= 4 {
			clsLen = clsLen*10 + int(b[j]-'0')
			j++
		}
		if j == startDigits || clsLen < 2 || clsLen > 256 || j+2+clsLen+2 > len(b) {
			continue
		}
		if b[j] != ':' || b[j+1] != '"' {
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
		"diskfileitem", "fileupload", "deferredfileoutputstream",
		"c3p0", "mchange.v2", "hikari", "druid.", "ibatis.datasource", "commons.dbcp",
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
	if idx < 0 {
		return 0, false
	}
	typeSpec, ok := extractJSONStringValueAfterColon(b[idx+7:])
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
	// 0. Ruby Psych YAML `!ruby/object:` / `!ruby/hash:` / `!ruby/struct:` polymorphic tags
	if idx := bytes.Index(b, []byte("!ruby/")); idx >= 0 {
		rest := b[idx+6:]
		if containsAnyFold(rest, "gem::", "erb", "deprecatedinstancevariableproxy", "activesupport::", "net::writeadapter", "net::bufferedio", "webrick", "drb::", "open3", "kernel", "tempfile", "rack::") {
			return SerializedRubyMarshal, "ruby_yaml_psych_gadget", true
		}
		return SerializedRubyMarshal, "", false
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

	if bytes.IndexByte(b, '<') < 0 {
		return 0, "", false
	}

	// 2. Java XMLDecoder (<java ...><object/new/void class=...>)
	if containsMIMEFoldASCII(b, "<java") &&
		(containsMIMEFoldASCII(b, "<object") || containsMIMEFoldASCII(b, "<new") || containsMIMEFoldASCII(b, "xmldecoder")) &&
		(containsMIMEFoldASCII(b, "class=") || containsMIMEFoldASCII(b, "<void")) {
		if isDangerousJavaPolymorphicSink(b, b) || containsAnyFold(b, "processbuilder", "runtime", "exec", "socket", "urlclassloader", "fileoutputstream", "jndi") {
			return SerializedJavaXML, "java_xmldecoder_gadget", true
		}
		return SerializedJavaXML, "", false
	}

	// 3. XStream dynamic-proxy / event-handler / sorted-set (<handler class="..."> or <handler>)
	if (containsMIMEFoldASCII(b, "<dynamic-proxy") || containsMIMEFoldASCII(b, "<event-handler") || containsMIMEFoldASCII(b, "<sorted-set")) &&
		(containsMIMEFoldASCII(b, "<interface>") || containsMIMEFoldASCII(b, "<handler") || containsMIMEFoldASCII(b, "processbuilder") || containsMIMEFoldASCII(b, "eventhandler")) {
		return SerializedJavaXML, "xstream_proxy_handler_gadget", true
	}

	// 4. XStream arbitrary root/nested FQCN element: `<org.pkg.ClassName>` or `<com.pkg.ClassName>`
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
		for end < len(scan) && end-(i+1) < 160 {
			c := scan[end]
			if c == '>' || c == '/' || c <= ' ' {
				break
			}
			end++
		}
		tag := scan[i+1 : end]
		if isValidJavaFQCN(tag) {
			serializedJavaXMLFlag = true
			if isDangerousJavaPolymorphicSink(tag, b) {
				return SerializedJavaXML, "xstream_fqcn_gadget", true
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
	var observed classicalInspectMatch
	if bytes.IndexByte(sample, '<') >= 0 {
		// 1. XInclude XXE
		if containsMIMEFoldASCII(sample, "xi:include") && containsMIMEFoldASCII(sample, "href=") &&
			containsAnyFold(sample, "file:", "http://", "https://", "ftp://", "php:", "jar:", "netdoc:", "/etc/", "c:/", "web-inf") {
			return classicalInspectMatch{
				family: ClassXXE, behavior: clsBehXXE,
				chain: "xxe_xinclude_href", isThreat: true,
			}, true
		}
		// 2. Server-Side Includes (SSI)
		if (containsMIMEFoldASCII(sample, "<!--#exec") && containsAnyFold(sample, "cmd=", "cgi=")) ||
			(containsMIMEFoldASCII(sample, "<!--#include") && containsAnyFold(sample, "file=", "virtual=") &&
				containsAnyFold(sample, "/etc/", "..", "web.xml", ".env", "passwd", "win.ini")) {
			return classicalInspectMatch{
				family: ClassCMDi, behavior: clsBehCommand,
				chain: "ssi_directive_injection", isThreat: true,
			}, true
		}
		// 3. Edge-Side Includes (ESI)
		if allowSSRF && containsMIMEFoldASCII(sample, "<esi:include") && containsMIMEFoldASCII(sample, "src=") {
			return classicalInspectMatch{
				family: ClassSSRF, behavior: clsBehSSRF,
				chain: "esi_include_ssrf", isThreat: true,
			}, true
		}
		// 4. XSLT Runtime / Extension Gadget Execution
		if (containsMIMEFoldASCII(sample, "<xsl:stylesheet") || containsMIMEFoldASCII(sample, "<xsl:transform")) &&
			containsAnyFold(sample, "java.lang.runtime", "processbuilder", "http://xml.apache.org/xalan/java", "php:function", "msxsl:script") {
			return classicalInspectMatch{
				family: ClassSSTI, behavior: clsBehTemplate,
				chain: "xslt_extension_exec", isThreat: true,
			}, true
		}
	}

	// 5. JWT Header Tampering: eyJ<b64url>.<b64url>.[sig] with alg:none / jku / x5u / traversal kid
	if idx := bytes.Index(sample, []byte("eyJ")); idx >= 0 && (idx == 0 || !isBase64AlphaNum(sample[idx-1])) {
		if chain, ok := inspectJWTHdrTamperCold(sample[idx:]); ok {
			return classicalInspectMatch{family: ClassAuthTamper, behavior: clsBehAuthTamper,
				chain: chain, isThreat: true}, true
		} else if chain != "" {
			observed.chain = chain
		}
	}

	// 6. LDAP Search Filter Breakout: `*)(uid=*`, `*)(|(`, `*)(&(`, `)(|(password=`
	if (bytes.Contains(sample, []byte("*)(")) || bytes.Contains(sample, []byte(")(|(")) || bytes.Contains(sample, []byte(")(&("))) &&
		bytes.IndexByte(sample, '=') > 0 &&
		containsAnyFold(sample, "uid=", "cn=", "mail=", "objectclass=", "userpassword", "samaccountname", "memberof=", "=*)") {
		return classicalInspectMatch{
			family: ClassNoSQLiLDAPi, behavior: 0,
			chain: "ldap_filter_breakout", isThreat: true,
		}, true
	}

	return observed, false
}

// joseStrings borrows unescaped top-level strings from the validated
// header. Nested values, numbers and escapes take the full JSON path.
type joseStrings struct{ alg, kid, jku, x5u []byte }

func simpleJOSE(b []byte) (joseStrings, bool) {
	var h joseStrings
	if !json.Valid(b) || b[0] != '{' || bytes.IndexByte(b, '\\') >= 0 {
		return h, false
	}
	b = trimASCIISpaceBytes(b[1:])
	for len(b) > 0 && b[0] == '"' {
		k, n := readJSONStringBytes(b, 0)
		b = trimASCIISpaceBytes(b[n:])
		if len(b) < 2 || b[0] != ':' {
			return h, false
		}
		b = trimASCIISpaceBytes(b[1:])
		if len(b) == 0 || b[0] != '"' {
			return h, false
		}
		value, end := readJSONStringBytes(b, 0)
		switch string(k) {
		case "alg":
			h.alg = value
		case "kid":
			h.kid = value
		case "jku":
			h.jku = value
		case "x5u":
			h.x5u = value
		}
		b = trimASCIISpaceBytes(b[end:])
		if len(b) > 0 && b[0] == ',' {
			b = trimASCIISpaceBytes(b[1:])
		}
	}
	return h, len(b) == 1 && b[0] == '}'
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
	h, flat := simpleJOSE(hdrDec[:dn])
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
	if idx := bytes.Index(sample, []byte("://")); idx >= 0 {
		if chain, ok := matchSSRFDifferentialAllInView(sample); ok {
			return chain, true
		}
	}
	if bytes.IndexByte(sample, '%') >= 0 && containsMIMEFoldASCII(sample, "%3a%2f%2f") {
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
	for i := 0; i < len(rest); i++ {
		if rest[i] == '/' || rest[i] == '?' || rest[i] <= ' ' || rest[i] == '"' || rest[i] == '\'' || rest[i] == '>' {
			authEnd = i
			break
		}
	}
	if authEnd == 0 {
		return "", false
	}
	rawAuth := rest[:authEnd]

	// Differential 1: Fragment #@ authority confusion (`http://169.254.169.254#@safe.example.com`)
	if hashAt := bytes.Index(rawAuth, []byte("#@")); hashAt > 0 {
		leftHost := rawAuth[:hashAt]
		if isInternalOrObfuscatedSSRFHost(leftHost) {
			return "ssrf_fragment_authority_differential", true
		}
	}
	if h := bytes.IndexByte(rawAuth, '#'); h >= 0 {
		rawAuth = rawAuth[:h]
	}

	// Differential 2: Backslash \@ or \ authority confusion (`http://safe.example.com\@127.0.0.1:8080`)
	if bs := bytes.IndexByte(rawAuth, '\\'); bs > 0 {
		rightHost := bytes.TrimLeft(rawAuth[bs+1:], "@")
		if isInternalOrObfuscatedSSRFHost(rightHost) || isInternalOrObfuscatedSSRFHost(rawAuth[:bs]) {
			return "ssrf_backslash_authority_differential", true
		}
	}

	// Differential 3: Userinfo @ authority confusion (`http://safe.example.com@169.254.169.254` or `http://127.0.0.1@safe.example.com`)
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

	// Differential 4: Direct obfuscated IP (octal/hex/decimal-int/short-v4/hex-4in6/fullwidth), cloud metadata, or DNS rebinding domain
	p := parseTrustIPToken(rawAuth, false, false)
	if p.valid {
		if p.scope == ipScopeMetadata {
			return "ssrf_cloud_metadata_target", true
		}
		if p.obfuscated && !p.literalLoopback && (p.scope == ipScopeLoopback || p.scope == ipScopePrivate || p.scope == ipScopeMetadata) {
			return "ssrf_obfuscated_ip_authority", true
		}
	}
	if isSSRFRebindingOrInternalServiceHost(rawAuth) {
		return "ssrf_rebinding_or_internal_service", true
	}

	return "", false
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
