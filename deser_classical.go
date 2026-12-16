package secvec

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
)

// classicalInspectMatch represents a format-verified deserialization, Phar archive,
// SSRF URL parser-differential, or escaped expression-injection match.
type classicalInspectMatch struct {
	family   string
	behavior uint8
	chain    string
}

const (
	clsBehTemplate = 3
	clsBehDeser    = 10
	clsBehSSRF     = 11
)

// inspectDeserializationAndClassical runs fast zero-false-positive structural state machines for:
// 1. Multi-layer Base64/URL-Base64 + Gzip/Zlib stream peeling -> Java ACED0005, Pickle v0..v5,
//    Hessian/Hessian2, .NET BinaryFormatter/LosFormatter ViewState, Ruby Marshal 0x04 0x08;
// 2. Polymorphic JSON/XML/YAML deserialization (Fastjson, Jackson 2-tuple ["pkg.Class", {...}],
//    .NET "$type" assembly-qualified names, Java XMLDecoder / XStream);
// 3. PHP arbitrary-length namespaced O:+?N:"Class": & C:N:"Class": POP chains + Phar polyglot archives;
// 4. Deep nested prototype pollution (__proto__ / constructor.prototype in JSON or bracket keys);
// 5. SSRF multi-parser URL authority differentials (@, #@, \@, all-base obfuscated IP, nip.io/k8s);
// 6. Octal/Hex string-literal escape folding inside SSTI/EL/OGNL/SpEL/Jinja2 expressions.
func inspectDeserializationAndClassical(raw []byte, keyName string, allowSSRF bool) (classicalInspectMatch, bool) {
	if len(raw) == 0 {
		return classicalInspectMatch{}, false
	}

	// 0. Check key name itself for deep bracket/dot prototype pollution (e.g. user[__proto__][isAdmin], a.constructor.prototype.x)
	if len(keyName) >= 9 && hasPrototypePollutionPath([]byte(keyName)) {
		return classicalInspectMatch{family: ClassDeserialization, behavior: clsBehDeser, chain: "prototype_pollution_path"}, true
	}

	sample := raw
	if len(sample) > 32768 {
		sample = sample[:32768]
	}

	// 1. Direct binary & Phar polyglot deserialization check
	if chain, ok := matchBinaryOrArchiveDeser(sample, raw); ok {
		return classicalInspectMatch{family: ClassDeserialization, behavior: clsBehDeser, chain: chain}, true
	}

	// 2. Peel URL -> Base64/URL-Base64 -> Gzip/Zlib head (catches Shiro/ViewState Base64(Gzip(ACED0005)), Pickle v2/v3/v5, Ruby Marshal, .NET)
	if chain, ok := peelEncodedCompressedDeser(sample); ok {
		return classicalInspectMatch{family: ClassDeserialization, behavior: clsBehDeser, chain: chain}, true
	}

	// 3. Text/Structured Deserialization: PHP arbitrary-length POP, Jackson 2-tuple ["pkg.Class", {...}],
	//    .NET "$type": "Ns.Type, Assembly", Fastjson escaped @type, XMLDecoder / XStream, Prototype Pollution
	if chain, ok := matchTextualDeserialization(sample); ok {
		return classicalInspectMatch{family: ClassDeserialization, behavior: clsBehDeser, chain: chain}, true
	}

	// 4. Escaped SSTI / EL / OGNL / SpEL / Jinja2 expression string-literal folding ('\x5f\x5fclass\x5f\x5f', '\43_memberAccess')
	if chain, ok := matchEscapedExpressionInjection(sample); ok {
		return classicalInspectMatch{family: ClassSSTI, behavior: clsBehTemplate, chain: chain}, true
	}

	// 5. SSRF Multi-Parser URL Authority Differential
	if allowSSRF {
		if chain, ok := matchSSRFDifferential(sample); ok {
			return classicalInspectMatch{family: ClassSSRF, behavior: clsBehSSRF, chain: chain}, true
		}
	}

	return classicalInspectMatch{}, false
}

func hasPrototypePollutionPath(b []byte) bool {
	if containsMIMEFoldASCII(b, "__proto__") {
		return bytes.IndexAny(b, "[].:\"'%") >= 0 || len(b) == 9
	}
	if containsMIMEFoldASCII(b, "constructor") && containsMIMEFoldASCII(b, "prototype") {
		return true
	}
	return false
}

// hasPharPolyglotArchive detects PHP Phar polyglot files (e.g. valid PNG/JPEG/GIF containing
// __HALT_COMPILER() stub or a valid Phar GBMB binary footer manifest + serialized PHP object).
func hasPharPolyglotArchive(full []byte) bool {
	if len(full) < 28 {
		return false
	}
	// Check Phar binary signature footer: [20..64B digest][uint32 sig_flags 1..4]["GBMB"] at end of file
	if bytes.HasSuffix(full, []byte("GBMB")) && len(full) >= 32 {
		flags := binary.LittleEndian.Uint32(full[len(full)-8 : len(full)-4])
		if flags >= 1 && flags <= 0x0010 {
			tail := full[max(0, len(full)-8192):]
			if bytes.Contains(tail, []byte("__HALT_COMPILER")) || matchPHPSerializedObject(tail) {
				return true
			}
		}
	}
	// Check __HALT_COMPILER(); stub paired with PHP serialized object metadata
	head := full[:min(len(full), 16384)]
	if containsMIMEFoldASCII(head, "__halt_compiler") && matchPHPSerializedObject(full[:min(len(full), 32768)]) {
		return true
	}
	if len(full) > 16384 {
		tail := full[len(full)-16384:]
		if containsMIMEFoldASCII(tail, "__halt_compiler") && matchPHPSerializedObject(tail) {
			return true
		}
	}
	return false
}

func matchBinaryOrArchiveDeser(sample, full []byte) (string, bool) {
	// Gzip or Zlib at start of raw field: inflate first 1024 bytes and inspect inner magic!
	if hasGzipHeader(sample) {
		if dec, ok := readGzipBounded(sample, 1024); ok && len(dec) >= 6 {
			if chain, ok2 := matchUncompressedBinaryDeser(dec); ok2 {
				return "gzip_" + chain, true
			}
			if chain, ok2 := matchTextualDeserialization(dec); ok2 {
				return "gzip_" + chain, true
			}
		}
	} else if hasZlibHeader(sample) {
		if dec, ok := readDeflateBounded(sample, 1024); ok && len(dec) >= 6 {
			if chain, ok2 := matchUncompressedBinaryDeser(dec); ok2 {
				return "zlib_" + chain, true
			}
		}
	}
	if chain, ok := matchUncompressedBinaryDeser(sample); ok {
		return chain, true
	}
	if hasPharPolyglotArchive(full) {
		return "php_phar_polyglot", true
	}
	return "", false
}

func matchUncompressedBinaryDeser(b []byte) (string, bool) {
	if len(b) < 6 {
		return "", false
	}
	// 1. Java ObjectInputStream: 0xAC 0xED 0x00 0x05 + TC_* tag (0x70..0x7E)
	if b[0] == 0xac && b[1] == 0xed && b[2] == 0x00 && b[3] == 0x05 && b[4] >= 0x70 && b[4] <= 0x7e {
		return "java_serialization_stream", true
	}
	// 2. Python Pickle Protocol 1..5: 0x80 <1..5> + opcode stack confirming callable invocation
	if b[0] == 0x80 && b[1] >= 1 && b[1] <= 5 && verifyPickleBytecode(b[2:]) {
		return "python_pickle_bytecode", true
	}
	// 3. Ruby Marshal 4.8: 0x04 0x08 followed by 'o' (Object), 'u' (UserDef), 'U' (UserMarshal), 'C' (UserClass), 'e' (Extended), '['/'{' containing objects
	if b[0] == 0x04 && b[1] == 0x08 && verifyRubyMarshalStream(b[2:]) {
		return "ruby_marshal_stream", true
	}
	// 4. .NET BinaryFormatter SerializationHeaderRecord: 00 01 00 00 00 FF FF FF FF 01 00 00 00 00 00 00 00
	if len(b) >= 18 && b[0] == 0x00 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00 && b[4] == 0x00 &&
		b[5] == 0xff && b[6] == 0xff && b[7] == 0xff && b[8] == 0xff && b[9] == 0x01 {
		return "dotnet_binary_formatter", true
	}
	// 5. .NET LosFormatter (__VIEWSTATE): 0xFF 0x01 + gadget class markers
	if b[0] == 0xff && b[1] == 0x01 && containsAnyFold(b, "system.", "objectdataprovider", "typeconfusedelegate", "activitysurrogateselector", "windowsidentity", "process") {
		return "dotnet_viewstate_losformatter", true
	}
	// 6. Caucho Hessian / Hessian 2 RPC & Map/Object Serialization
	if ((b[0] == 'H' && b[1] == 0x02 && b[2] == 0x00) || (b[0] == 'c' && (b[1] == 0x01 || b[1] == 0x02) && b[2] == 0x00)) &&
		containsAnyFold(b, "com.", "org.", "java.", "javax.", "sun.", "springframework") {
		return "java_hessian_rpc", true
	}
	return "", false
}

// verifyPickleBytecode checks for a valid Python Pickle callable construction + reduce/newobj invocation sequence.
func verifyPickleBytecode(ops []byte) bool {
	sawCallable := false
	sawInvoke := false
	for i := 0; i < len(ops); i++ {
		switch ops[i] {
		case 'c', 'i': // GLOBAL / INST ("module\nname\n")
			if nl := bytes.IndexByte(ops[i+1:min(len(ops), i+96)], '\n'); nl > 0 {
				sawCallable = true
			}
		case 0x93: // STACK_GLOBAL (Pickle v4/v5)
			sawCallable = true
		case 'R', 'o', 0x81, 0x92: // REDUCE, OBJ, NEWOBJ, NEWOBJ_EX
			if sawCallable {
				sawInvoke = true
			}
		case '.': // STOP
			if sawCallable && sawInvoke {
				return true
			}
		}
	}
	return sawCallable && sawInvoke
}

func verifyRubyMarshalStream(b []byte) bool {
	limit := min(len(b), 64)
	for i := 0; i < limit; i++ {
		switch b[i] {
		case 'o', 'u', 'U', 'C', 'e':
			// Next byte or short symbol ':' should declare a Ruby class name (A-Z...)
			if i+4 < len(b) && b[i+1] == ':' {
				sLen := int(int8(b[i+2])) - 5
				if sLen > 0 && sLen <= 128 && i+3+min(sLen, 16) <= len(b) {
					first := b[i+3]
					if first >= 'A' && first <= 'Z' {
						return true
					}
				}
			}
		}
	}
	return false
}

var b64DeserPrefixes = [...][]byte{
	[]byte("H4sIA"), []byte("rO0AB"), []byte("rO0ABX"), []byte("AAEAAAD"), []byte("/wEP"),
	[]byte("gAJ"), []byte("gAN"), []byte("gAS"), []byte("gAW"), []byte("BAhv"), []byte("BAhU"), []byte("BAhC"),
	[]byte("eJw"), []byte("eNo"), []byte("eNp"), []byte("eJx"),
}

func peelEncodedCompressedDeser(sample []byte) (string, bool) {
	s := trimASCIISpaceBytes(sample)
	if len(s) < 16 {
		return "", false
	}
	// Strip surrounding quotes or URL encoding on prefix if present
	if len(s) >= 18 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		s = s[1 : len(s)-1]
	}
	if bytes.IndexByte(s[:min(len(s), 128)], '%') >= 0 {
		return peelURLDecodedDeser(s)
	}
	return peelCleanBase64Deser(s)
}

func peelURLDecodedDeser(s []byte) (string, bool) {
	var urlBuf [1536]byte
	n := 0
	for i := 0; i < len(s) && n < len(urlBuf); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := hexNibble(s[i+1])
			lo, ok2 := hexNibble(s[i+2])
			if ok1 && ok2 {
				urlBuf[n] = (hi << 4) | lo
				n++
				i += 2
				continue
			}
		}
		urlBuf[n] = s[i]
		n++
	}
	return peelCleanBase64Deser(urlBuf[:n])
}

func peelCleanBase64Deser(s []byte) (string, bool) {
	off := findBase64DeserCandidateIdx(s)
	if off < 0 || len(s)-off < 16 {
		return "", false
	}
	cand := s[off:]

	// Clean whitespace/newlines and normalize URL-safe Base64 ('-' -> '+', '_' -> '/')
	var b64Clean [1536]byte
	cn := 0
	for i := 0; i < len(cand) && cn < len(b64Clean); i++ {
		c := cand[i]
		if c == '\r' || c == '\n' || c == ' ' || c == '\t' {
			continue
		}
		if c == '-' {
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
	// Align quantum to multiple of 4 for prefix decoding
	qLen := (cn / 4) * 4
	if qLen < 12 {
		return "", false
	}
	var rawDec [1152]byte
	dn, err := base64.StdEncoding.Decode(rawDec[:], b64Clean[:qLen])
	if dn < 6 && err != nil {
		return "", false
	}
	decoded := rawDec[:dn]
	if chain, ok := matchBinaryOrArchiveDeser(decoded, decoded); ok {
		return "b64_" + chain, true
	}
	return "", false
}

func findBase64DeserCandidateIdx(s []byte) int {
	for _, p := range b64DeserPrefixes {
		if idx := bytes.Index(s, p); idx >= 0 {
			if idx == 0 || !isBase64AlphaNum(s[idx-1]) {
				return idx
			}
		}
	}
	return -1
}

func isBase64AlphaNum(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func matchTextualDeserialization(sample []byte) (string, bool) {
	if chain, ok := matchTextualDeserializationView(sample); ok {
		return chain, true
	}
	if bytes.IndexByte(sample, '\\') >= 0 &&
		(containsMIMEFoldASCII(sample, `\u`) || containsMIMEFoldASCII(sample, `\x`) || bytes.Contains(sample, []byte(`\"`))) {
		return matchTextualDeserializationEscaped(sample)
	}
	return "", false
}

func matchTextualDeserializationEscaped(sample []byte) (string, bool) {
	var buf [4096]byte
	n := unescapeJSONIntoStackBuf(sample, buf[:])
	if n == 0 {
		return "", false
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

func matchTextualDeserializationView(s []byte) (string, bool) {

	// 1. PHP Arbitrary-Length Serialized Object / Custom Serializable: O:+?<len>:"<ClassName>":<props>:{ or C:+?<len>:"<ClassName>":<len>:{
	if matchPHPSerializedObject(s) {
		return "php_serialized_object", true
	}

	// 2. Jackson DefaultTyping 2-tuple polymorphic array: ["com.pkg.ClassName", { ... }]
	if matchJacksonPolymorphicArray(s) {
		return "jackson_polymorphic_array", true
	}

	// 3. .NET Json.NET TypeNameHandling "$type": "Namespace.TypeName, AssemblyName"
	if matchDotNetJsonType(s) {
		return "dotnet_json_net_type", true
	}

	// 4. Fastjson "@type": "pkg.Class" or "LPkg/Class;" or "[com.pkg.Class" (excluding benign schema.org JSON-LD nouns)
	if matchFastjsonAutoType(s) {
		return "fastjson_autotype", true
	}

	// 5. Java XMLDecoder (<java ...><object/new/void class=...>) & XStream (<dynamic-proxy>, <sorted-set>, <event-handler>)
	if matchXMLDeserialization(s) {
		return "java_xml_deserialization", true
	}

	// 6. Nested JSON / Query Prototype Pollution
	if bytes.Contains(s, []byte(`"__proto__"`)) && bytes.IndexByte(s, ':') >= 0 {
		return "js_prototype_pollution", true
	}
	if bytes.Contains(s, []byte(`"constructor"`)) && bytes.Contains(s, []byte(`"prototype"`)) {
		return "js_prototype_pollution", true
	}

	return "", false
}

// matchPHPSerializedObject validates `O:+?<len>:"<ClassName>":` or `C:+?<len>:"<ClassName>":`
// verifying that <len> equals the exact byte length of <ClassName> (any length 1..256, including namespaces!).
func matchPHPSerializedObject(b []byte) bool {
	for i := 0; i+8 < len(b); i++ {
		if (b[i] != 'O' && b[i] != 'o' && b[i] != 'C' && b[i] != 'c') || b[i+1] != ':' {
			continue
		}
		if i > 0 && isBase64AlphaNum(b[i-1]) {
			continue
		}
		j := i + 2
		if j < len(b) && b[j] == '+' {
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
		if isValidPHPClassName(clsName) {
			return true
		}
	}
	return false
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

// matchJacksonPolymorphicArray recognizes Jackson enableDefaultTyping array tuples:
// `["pkg.subpkg.ClassName", {` where element 0 is a multi-segment Java FQCN ending in an uppercase ClassName.
func matchJacksonPolymorphicArray(b []byte) bool {
	for i := 0; i+12 < len(b); i++ {
		if b[i] != '[' {
			continue
		}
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
		if !isLikelyJavaGadgetFQCN(fqcn) {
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
			return true
		}
	}
	return false
}

func isLikelyJavaGadgetFQCN(s []byte) bool {
	// Strip optional Fastjson/JNI `[` or `L...;`
	if len(s) > 2 && s[0] == '[' {
		s = s[1:]
	}
	if len(s) > 3 && s[0] == 'L' && s[len(s)-1] == ';' {
		s = s[1 : len(s)-1]
	}
	dots := 0
	segStart := 0
	lastSegUpper := false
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
	lastSegUpper = lastFirst >= 'A' && lastFirst <= 'Z'
	return (firstChar >= 'a' && firstChar <= 'z') && lastSegUpper
}

func matchDotNetJsonType(b []byte) bool {
	idx := bytes.Index(b, []byte(`"$type"`))
	if idx < 0 {
		return false
	}
	rest := b[idx+7:]
	for len(rest) > 0 && rest[0] <= ' ' {
		rest = rest[1:]
	}
	if len(rest) == 0 || rest[0] != ':' {
		return false
	}
	rest = rest[1:]
	for len(rest) > 0 && rest[0] <= ' ' {
		rest = rest[1:]
	}
	if len(rest) < 6 || rest[0] != '"' {
		return false
	}
	endQ := bytes.IndexByte(rest[1:min(len(rest), 256)], '"')
	if endQ < 5 {
		return false
	}
	typeSpec := rest[1 : 1+endQ]
	// .NET assembly-qualified type has "Namespace.Type, Assembly" (dot + comma)
	return bytes.IndexByte(typeSpec, '.') > 0 && bytes.IndexByte(typeSpec, ',') > 0
}

func matchFastjsonAutoType(b []byte) bool {
	idx := bytes.Index(b, []byte(`"@type"`))
	if idx < 0 {
		return false
	}
	// Exempt benign JSON-LD (@context with schema.org / w3.org) when @type is a simple noun without Java package dots
	rest := b[idx+7:]
	for len(rest) > 0 && rest[0] <= ' ' {
		rest = rest[1:]
	}
	if len(rest) == 0 || rest[0] != ':' {
		return false
	}
	rest = rest[1:]
	for len(rest) > 0 && rest[0] <= ' ' {
		rest = rest[1:]
	}
	if len(rest) < 5 || rest[0] != '"' {
		return false
	}
	endQ := bytes.IndexByte(rest[1:min(len(rest), 256)], '"')
	if endQ < 4 {
		return false
	}
	typeVal := rest[1 : 1+endQ]
	return isLikelyJavaGadgetFQCN(typeVal)
}

func matchXMLDeserialization(b []byte) bool {
	if bytes.IndexByte(b, '<') < 0 {
		return false
	}
	if containsMIMEFoldASCII(b, "<java") &&
		(containsMIMEFoldASCII(b, "<object") || containsMIMEFoldASCII(b, "<new") || containsMIMEFoldASCII(b, "xmldecoder")) &&
		(containsMIMEFoldASCII(b, "class=") || containsMIMEFoldASCII(b, "<void")) {
		return true
	}
	if (containsMIMEFoldASCII(b, "<dynamic-proxy>") || containsMIMEFoldASCII(b, "<event-handler>") || containsMIMEFoldASCII(b, "<sorted-set>")) &&
		(containsMIMEFoldASCII(b, "<interface>") || containsMIMEFoldASCII(b, "<handler>") || containsMIMEFoldASCII(b, "processbuilder")) {
		return true
	}
	return false
}

// matchEscapedExpressionInjection folds octal (\137, \43) and hex (\x5f, \u005f) character escapes
// inside template/EL delimiters ({{...}}, {%...%}, ${...}, %{...}, #{...}) to expose hidden reflection gadgets.
func matchEscapedExpressionInjection(b []byte) (string, bool) {
	hasDelim := bytes.Contains(b, []byte("{{")) || bytes.Contains(b, []byte("{%")) ||
		bytes.Contains(b, []byte("${")) || bytes.Contains(b, []byte("%{")) || bytes.Contains(b, []byte("#{"))
	if !hasDelim || bytes.IndexByte(b, '\\') < 0 {
		return "", false
	}
	var folded [2048]byte
	n := 0
	changed := false
	for i := 0; i < len(b) && n < len(folded); i++ {
		if b[i] == '\\' && i+1 < len(b) {
			// Hex \xHH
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
			// Unicode \u00HH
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
			// Octal \DDD or \DD (e.g. \137 = '_', \43 = '#')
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
		// Also collapse adjacent single/double quote concatenation ('__cla'+'ss__')
		if (b[i] == '\'' || b[i] == '"') && i+2 < len(b) && (b[i+1] == '+' || b[i+1] == '~') && b[i+2] == b[i] {
			i += 2
			changed = true
			continue
		}
		folded[n] = b[i]
		n++
	}
	if !changed {
		return "", false
	}
	view := folded[:n]
	if containsAnyFold(view,
		"__class__", "__mro__", "__subclasses__", "__globals__", "__builtins__", "__import__",
		"_memberaccess", "allowstaticmethodaccess", "java.lang.runtime", "processbuilder",
		"getruntime()", "forname(", "getclassloader") {
		return "escaped_expression_gadget", true
	}
	return "", false
}

// matchSSRFDifferential detects multi-parser URL authority differentials (RFC 3986 vs WHATWG vs Java URL vs curl)
// and obfuscated/rebinding internal SSRF targets without disturbing plain open-redirect backslash URLs.
func matchSSRFDifferential(sample []byte) (string, bool) {
	if idx := bytes.Index(sample, []byte("://")); idx >= 0 {
		return matchSSRFDifferentialAt(sample, idx)
	}
	if containsMIMEFoldASCII(sample, "%3a%2f%2f") {
		return matchSSRFDifferentialPercentEncoded(sample)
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
	s := decBuf[:n]
	idx := bytes.Index(s, []byte("://"))
	if idx < 0 {
		return "", false
	}
	return matchSSRFDifferentialAt(s, idx)
}

func isAllowedSSRFScheme(sc []byte) bool {
	return eqFoldASCII(sc, "http") || eqFoldASCII(sc, "https") ||
		eqFoldASCII(sc, "gopher") || eqFoldASCII(sc, "dict") ||
		eqFoldASCII(sc, "ldap") || eqFoldASCII(sc, "ldaps") ||
		eqFoldASCII(sc, "rmi") || eqFoldASCII(sc, "tftp") || eqFoldASCII(sc, "netdoc")
}

func matchSSRFDifferentialAt(s []byte, idx int) (string, bool) {
	if idx <= 0 || idx > 32 {
		return "", false
	}
	// Find scheme start
	scStart := idx
	for scStart > 0 && ((s[scStart-1] >= 'a' && s[scStart-1] <= 'z') || (s[scStart-1] >= 'A' && s[scStart-1] <= 'Z') || s[scStart-1] == '+') {
		scStart--
	}
	// Do not fire inside inline Markdown backtick documentation examples (`http://...`)
	if scStart > 0 && s[scStart-1] == '`' {
		return "", false
	}
	if !isAllowedSSRFScheme(s[scStart:idx]) {
		return "", false
	}

	rest := s[idx+3:]
	// Extract complete authority block up to first '/', '?', or whitespace/quote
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
	// Strip plain '#' if any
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
		if p.obfuscated && (p.scope == ipScopeLoopback || p.scope == ipScopePrivate || p.scope == ipScopeMetadata) {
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
				// Find start of last 4 dot-separated labels in ipBuf[:n]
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
