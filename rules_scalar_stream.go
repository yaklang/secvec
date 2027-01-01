package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

type scalarStreamState struct {
	spec *embedRulesSpec
}

func (s *scalarStreamState) Reset()                       {}
func (s *scalarStreamState) EOFOnly() bool                { return true }
func (s *scalarStreamState) Step(*ragel.ActionCtx, byte) bool { return false }

const (
	scalarBehNone int32 = iota
	scalarBehCallback
	scalarBehCommand
	scalarBehTemplateProbe
	scalarBehSQL
	scalarBehExternalEntity
	scalarBehSystemPath
	scalarBehActiveMarkup
	scalarBehServerScript
	scalarBehDeserialization
	scalarBehSSRF
	scalarBehAuthTamper
	scalarBehOpenRedirect
	scalarBehQueryOperator
	scalarBehHeaderBoundary
	scalarBehJSONParser
	scalarBehFileUpload
	scalarBehHPP
	scalarBehEmbeddedSmuggling
)

func scalarBehCode(family string) int32 {
	switch family {
	case ClassSSTI, ClassJNDI:
		return scalarBehTemplateProbe
	case ClassSQLi:
		return scalarBehSQL
	case ClassCMDi:
		return scalarBehCommand
	case ClassXSS:
		return scalarBehActiveMarkup
	case ClassAuthTamper:
		return scalarBehAuthTamper
	case ClassSSRF:
		return scalarBehSSRF
	case ClassOpenRedirect:
		return scalarBehOpenRedirect
	case ClassCRLF:
		return scalarBehHeaderBoundary
	case ClassNoSQLiLDAPi:
		return scalarBehQueryOperator
	case ClassPathTraversal:
		return scalarBehSystemPath
	case ClassCodeWebShell:
		return scalarBehServerScript
	case ClassFileUpload:
		return scalarBehFileUpload
	case ClassJSONParser:
		return scalarBehJSONParser
	case ClassHPP:
		return scalarBehHPP
	case ClassDeserialization:
		return scalarBehDeserialization
	case ClassXXE:
		return scalarBehExternalEntity
	case ClassHTTPSmuggling:
		return scalarBehEmbeddedSmuggling
	case ClassReconScanner:
		return scalarBehCallback
	}
	return scalarBehNone
}

func scalarBehFamily(code int32) string {
	switch code {
	case scalarBehCallback:
		return ClassReconScanner
	case scalarBehCommand:
		return ClassCMDi
	case scalarBehTemplateProbe:
		return ClassSSTI
	case scalarBehSQL:
		return ClassSQLi
	case scalarBehExternalEntity:
		return ClassXXE
	case scalarBehSystemPath:
		return ClassPathTraversal
	case scalarBehActiveMarkup:
		return ClassXSS
	case scalarBehServerScript:
		return ClassCodeWebShell
	case scalarBehDeserialization:
		return ClassDeserialization
	case scalarBehSSRF:
		return ClassSSRF
	case scalarBehAuthTamper:
		return ClassAuthTamper
	case scalarBehOpenRedirect:
		return ClassOpenRedirect
	case scalarBehQueryOperator:
		return ClassNoSQLiLDAPi
	case scalarBehHeaderBoundary:
		return ClassCRLF
	case scalarBehJSONParser:
		return ClassJSONParser
	case scalarBehFileUpload:
		return ClassFileUpload
	case scalarBehHPP:
		return ClassHPP
	case scalarBehEmbeddedSmuggling:
		return ClassHTTPSmuggling
	}
	return ""
}

func (s *scalarStreamState) OnEOF(c *ragel.ActionCtx) {
	evalScalarStream(c, s.spec, false)
}

func evalScalarStream(c *ragel.ActionCtx, spec *embedRulesSpec, dryRun bool) bool {
	if c.Track() == ragel.TrackBase64 {
		return false
	}
	n := c.TrackLen()
	if n < 3 || n > maxProofBytes {
		return false
	}
	st := c.Stats()
	if st.HasFences {
		return false
	}
	fl := &spec.flags
	hasXML := c.Flag(fl.ssTrigXML)
	hasReq := c.Flag(fl.ssTrigReqRec)
	hasUpl := c.Flag(fl.ssTrigUpload)
	hasJSON := c.Flag(fl.ssTrigJSON)
	hasHPP := c.Flag(fl.ssTrigHPP)
	hasDest := c.Flag(fl.ssTrigDest)
	hasSQLCase := c.Flag(fl.ssTrigSQLCase)
	if !(hasXML || hasReq || hasUpl || hasJSON || hasHPP || hasDest || hasSQLCase) {
		return false
	}
	b := c.Lookbehind(maxProofBytes)
	if len(b) != n {
		return false
	}
	mask := &st.RawByteMask
	if c.Track() == ragel.TrackDecoded {
		mask = &st.NormByteMask
	}
	recordBeh := func(p scalarProof) bool {
		if p.family == "" {
			return false
		}
		beh := scalarBehCode(p.family)
		if beh == 0 {
			return false
		}
		if !dryRun {
			c.SetReg(spec.regs.scalarProofBehavior, beh)
			c.SetFlag(fl.scalarProofHit)
		}
		return true
	}
	emitted := false

	if hasXML {
		if p := uploadConfigMasked(b, mask); recordBeh(p) {
			return true
		}
		if p := serverScriptProofMasked(b, mask); recordBeh(p) {
			return true
		}
		if p := requestRecordSOAPProof(b); recordBeh(p) {
			return true
		}
		if !hasActiveXMLConstructStream(b) {
			if checkInertXMLDocStream(b) {
				if dryRun {
					return true
				}
				c.SetFlag(fl.inertXMLDoc)
				emitted = true
			} else if checkInertHTMLOrMIMEHTMLStream(b) {
				if dryRun {
					return true
				}
				c.SetFlag(fl.inertHTMLDoc)
				emitted = true
			}
		}
	}

	if hasReq {
		if rm := requestRecordProof(b); recordBeh(rm.scalarProof) {
			return true
		}
		if p := (literalEvidence{}).uploadExcerpt(b, mask); recordBeh(p) {
			return true
		}
		if p := uploadConfigMasked(b, mask); recordBeh(p) {
			return true
		}
		if plainHTTPMessageStream(b) {
			if dryRun {
				return true
			}
			c.SetFlag(fl.inertLineDoc)
			emitted = true
		}
	}

	if hasUpl {
		// Classify multipart Content-Disposition filename extension for cross-part correlation.
		if idx := findFilenameEqStream(b); idx >= 0 {
			fn := trimFilenameTokenStream(b[idx:])
			if dot := findLastByte(fn, '.'); dot > 0 && dot+1 < len(fn) {
				ext := fn[dot+1:]
				if isPrimaryScriptExt(ext) {
					if dryRun {
						return true
					}
					c.SetFlag(fl.partFnPrimaryScript)
					emitted = true
				} else if isSafeTailExt(ext) && !isExecExt(ext) {
					if dryRun {
						return true
					}
					c.SetFlag(fl.partFnSafeExt)
					emitted = true
				}
			}
		}
		if p := (literalEvidence{}).uploadExcerpt(b, mask); recordBeh(p) {
			return true
		}
		if p := uploadFilenameMasked(b, false, mask); recordBeh(p) {
			return true
		}
		if p := uploadConfigMasked(b, mask); recordBeh(p) {
			return true
		}
		if p := serverScriptProofMasked(b, mask); recordBeh(p) {
			return true
		}
		if sliceHasPrefixASCII(b, "filename=") && plainFileRecordStream(b) {
			if dryRun {
				return true
			}
			c.SetFlag(fl.inertLineDoc)
			emitted = true
		}
	}

	if hasJSON {
		tb := trimScalar(b)
		if len(tb) >= 5 && (tb[0] == '{' || tb[0] == '[' || operandStarts(tb, "\xef\xbb\xbf{")) {
			if p := jsonParserDifferentialMasked(b, true, mask); recordBeh(p) {
				return true
			}
			if p := proveScalarMasked(b, mask); recordBeh(p) {
				return true
			}
		}
	}

	if hasHPP {
		if p := hppScalarProof(b); recordBeh(p) {
			return true
		}
	}

	if hasDest {
		if p := destinationProof(b, incidentalDestination, nil); p.family != "" {
			if p.family == ClassOpenRedirect {
				if dryRun {
					return true
				}
				if p.chain == "protocol_relative" || p.chain == "protocol_relative_redirect" {
					c.SetReg(spec.regs.scalarNavBehavior, scalarBehOpenRedirect|0x100)
				} else {
					c.SetReg(spec.regs.scalarNavBehavior, scalarBehOpenRedirect)
				}
				c.SetFlag(fl.scalarProofHit)
				return true
			}
			if recordBeh(p) {
				return true
			}
		}
		if p := destinationProof(b, navigationDestination, nil); p.family != "" {
			beh := scalarBehCode(p.family)
			if beh != 0 {
				if dryRun {
					return true
				}
				c.SetReg(spec.regs.scalarNavBehavior, beh|0x100)
				c.SetFlag(fl.scalarProofHit)
				return true
			}
		}
	}

	if hasSQLCase && len(b) <= 256 && nestedSQLCaseConstantStream(b) {
		if !dryRun {
			c.SetReg(spec.regs.scalarProofBehavior, scalarBehSQL)
			c.SetFlag(fl.scalarProofHit)
		}
		return true
	}
	return emitted
}

func nestedSQLCaseConstantStream(b []byte) bool {
	s := sqlScalarReader{p: b}
	if !s.take("select") {
		return false
	}
	// Pattern 1: SELECT CASE WHEN (SELECT <num>) <cmp> <num> ...
	if s.take("case") && s.take("when") && s.take("(") && s.take("select") {
		if !s.ordinal() || !s.take(")") || !s.comparison() || !s.ordinal() {
			return false
		}
		return s.take("then")
	}
	// Pattern 2: SELECT ... OFFSET (SELECT CASE WHEN (<num> <cmp> <num>) THEN ... END)
	for len(s.p) >= 24 {
		if (s.p[0]|0x20) == 'o' && s.take("offset") && s.take("(") && s.take("select") &&
			s.take("case") && s.take("when") && s.take("(") &&
			s.ordinal() && s.comparison() && s.ordinal() && s.take(")") && s.take("then") {
			return true
		}
		s.p = s.p[1:]
	}
	return false
}

func (m *docContextModule) scalarStreamRules(b *ragel.Builder) {
	f := &m.spec.flags
	r := &m.spec.regs
	f.scalarProofHit = b.Flag("scalar_proof_hit")
	f.inertXMLDoc = b.ObservationFlag()
	f.inertHTMLDoc = b.ObservationFlag()
	f.inertLineDoc = b.ObservationFlag()
	f.partFnPrimaryScript = b.ObservationFlag()
	f.partFnSafeExt = b.ObservationFlag()
	f.ssTrigReqRec = b.ObservationFlag()
	f.ssTrigUpload = b.ObservationFlag()
	f.ssTrigJSON = b.ObservationFlag()
	f.ssTrigHPP = b.ObservationFlag()
	f.ssTrigDest = b.ObservationFlag()
	f.ssTrigXML = b.ObservationFlag()
	f.ssTrigSQLCase = b.ObservationFlag()
	r.scalarProofBehavior = b.Reg("scalar_proof_beh")
	r.scalarNavBehavior = b.Reg("scalar_nav_beh")

	id := b.RegisterTrackState("scalar_stream", true, func() ragel.TrackState {
		return &scalarStreamState{spec: m.spec}
	})
	m.spec.subs.scalarStream = id

	// Pure C99 flag triggers (zero Go OnMatch callbacks, zero C99 yields):
	// scalarStream executes strictly at EOF when at least one trigger fired.
	ruleTrig := func(flag ragel.FlagID, pat ragel.Expr) {
		b.RuleFlag(flag, b.GuardTrack(ragel.TrackMaskRaw|ragel.TrackMaskDecoded, b.GuardOffsetBelow(maxProofBytes, pat)))
	}

	// Keep trim_soi free of ASCII letters so C99 soi_possible kills prefix tries at byte 0
	// on ordinary text fields, preserving ragel_plain_pred2 throughput.
	// 1. Embedded HTTP request / smuggling records & benign HTTP message logs.
	ruleTrig(f.ssTrigReqRec, ciLitGroup(b,
		" http/1.", " http/2", "\ntransfer-encoding:", "\ncontent-length:",
		"\npost ", "\nget ", "\nput ", "\ndelete ", "\nhead ", "\noptions ", "\npatch ",
		"0\r\n\r\n", "0\n\n",
	))
	ruleTrig(f.ssTrigReqRec, b.GuardLineStart(ciLitGroup(b,
		"http/1.", "http/2", "transfer-encoding:", "content-length:", "pri * ",
	)))

	// 2. Upload filenames, multipart excerpts, server upload configs, & benign file records.
	ruleTrig(f.ssTrigUpload, b.GuardLineStart(ciLitGroup(b,
		"addtype ", "sethandler ", "addhandler ", "forcetype ",
		"php_value ", "php_flag ", "auto_prepend", "auto_append",
	)))
	ruleTrig(f.ssTrigUpload, ciLitGroup(b,
		"content-disposition:", "filename=", "filename*=",
		".php", ".pht", ".phar", ".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".asmx",
		".cfm", ".cgi", ".war", ".htaccess", "web.config", ".user.ini", "::$data", ".shtml",
	))
	ruleTrig(f.ssTrigUpload, b.Lit("\xe2\x80\xae"))
	ruleTrig(f.ssTrigUpload, b.Lit("\xef\xbc\x8e"))

	// 3. XML / HTML markup SOI (covers inert XML/HTML doc verification + upload/SOAP/script proofs).
	b.PrefixFlag(ragel.PrefixTrimSOI, false, f.ssTrigXML, "<")
	ruleTrig(f.ssTrigXML, b.GuardLineStart(ciLitGroup(b, "content-type:")))

	ruleTrig(f.ssTrigSQLCase, ciLitGroup(b, "case when "))

	// 4. JSON parser differentials & actionable JSON records (sparse triggers: zero wakeups on clean JSON).
	ruleTrig(f.ssTrigJSON, b.GuardLineStart(ciLitGroup(b,
		"{'", "{/", "[[[[", "{{{{",
	)))
	ruleTrig(f.ssTrigJSON, b.Lit("\xef\xbb\xbf{"))
	ruleTrig(f.ssTrigJSON, b.Lit("{\"／／"))
	ruleTrig(f.ssTrigJSON, ciLitGroup(b,
		"\"cmd\"", "\"command\"", "\"exec\"", "\"admin\"", "\"role\"",
		"\"__proto__\"", "\"constructor\"", "\"prototype\"", "\"@type\"",
		"\"$where\"", "\"$ne\"", "\"$gt\"", "\"$lt\"", "\"$regex\"", "\"$eq\"",
		"\"$in\"", "\"$nin\"", "\"$exists\"", "\"$expr\"", "\"$function\"",
		"\"$accumulator\"", "\"$lookup\"", "\"$set\"", "\"$or\"", "\"$and\"", "\"$ref\"",
		"\"isadmin\"", "\"is_admin\"", "\"permission\"", "\"privilege\"",
		"\" role", "\" admin", "\" cmd", "role \"", "admin \"", "cmd \"",
		":nan", ":infinity", ":-infinity", ":+1", ":+0", ":0x", ": 0x",
		"\\u0000", "\\u00", ",}", ",]",
	))

	// 5. Embedded HPP parameter records (sparse: never wake on bare %26 or common &id= in benign URLs).
	ruleTrig(f.ssTrigHPP, ciLitGroup(b,
		"%2526", "%26role", "%26admin", "%26amount", "%26price",
		"%26action", "%26email", "%26account", "%26status", "%26perm", "%26scope", "%26token",
		"&role=", "&admin=", "&amount=", "&price=",
		"&action=", "&email=", "&account=", "&status=", "&perm", "&scope=", "&token=",
		";role=", ";admin=", ";user=", ";id=", ";amount=", ";price=",
	))

	// 6. Dangerous URL schemes, relative authority redirects, and internal SSRF destinations.
	b.PrefixFlag(ragel.PrefixTrimSOI, true, f.ssTrigDest,
		"//", "/\\", "\\\\", "%2f%2f", "%5c",
	)
	ruleTrig(f.ssTrigDest, b.GuardLineStart(ciLitGroup(b,
		"file:", "gopher:", "dict:", "ldap:", "ldaps:", "ftp:", "sftp:", "tftp:",
		"jar:", "netdoc:", "php:", "expect:", "data:", "javascript:", "vbscript:", "phar:",
		"http%3a", "https%3a",
	)))
	ruleTrig(f.ssTrigDest, ciLitGroup(b,
		"://127.", "://169.254.", "://10.", "://192.168.", "://172.", "://localhost",
		"://0.", "://0x", "://[", "@127.", "@localhost", "@169.254.",
		"%40127.", "%40localhost", "%40169.254.", "%400.", "%40[",
		":/\\", ":\\/", ":\\\\", "///",
		"metadata.google", "100.100.100.200", ".nip.io", ".xip.io", ".sslip.io", ".localtest.me",
	))
}

func hasActiveXMLConstructStream(b []byte) bool {
	for i := 0; i < len(b); i++ {
		c := asciiLowerLUT[b[i]]
		switch c {
		case '<':
			if i+1 >= len(b) {
				continue
			}
			rem := b[i:]
			if sliceHasPrefixASCII(rem, "<!entity") || sliceHasPrefixASCII(rem, "<!element") ||
				sliceHasPrefixASCII(rem, "<!attlist") || sliceHasPrefixASCII(rem, "<![cdata[") ||
				sliceHasPrefixASCII(rem, "<script") || sliceHasPrefixASCII(rem, "<svg") ||
				sliceHasPrefixASCII(rem, "<iframe") || sliceHasPrefixASCII(rem, "<embed") ||
				sliceHasPrefixASCII(rem, "<object") || sliceHasPrefixASCII(rem, "<applet") ||
				sliceHasPrefixASCII(rem, "<math") || sliceHasPrefixASCII(rem, "<details") ||
				sliceHasPrefixASCII(rem, "<video") || sliceHasPrefixASCII(rem, "<audio") ||
				sliceHasPrefixASCII(rem, "<marquee") || sliceHasPrefixASCII(rem, "<bean") {
				return true
			}
		case '.':
			if i+2 < len(b) && b[i+1] == '.' && (b[i+2] == '/' || b[i+2] == '\\') {
				return true
			}
		case ':':
			rem := b[i:]
			if sliceHasPrefixASCII(rem, ":include") || sliceHasPrefixASCII(rem, ":import") {
				return true
			}
		case 'x':
			rem := b[i:]
			if sliceHasPrefixASCII(rem, "xi:include") || sliceHasPrefixASCII(rem, "xinclude") ||
				sliceHasPrefixASCII(rem, "xsl:") || sliceHasPrefixASCII(rem, "xslt") ||
				sliceHasPrefixASCII(rem, "xml-stylesheet") || sliceHasPrefixASCII(rem, "xlink:href") {
				return true
			}
		case 's':
			rem := b[i:]
			if sliceHasPrefixASCII(rem, "schemalocation") || sliceHasPrefixASCII(rem, "srcdoc") {
				return true
			}
		case 'f':
			if sliceHasPrefixASCII(b[i:], "file:") {
				return true
			}
		case 'e':
			if sliceHasPrefixASCII(b[i:], "expect:") {
				return true
			}
		case 'p':
			if sliceHasPrefixASCII(b[i:], "php:") {
				return true
			}
		case 'g':
			if sliceHasPrefixASCII(b[i:], "gopher:") {
				return true
			}
		case 'j':
			rem := b[i:]
			if sliceHasPrefixASCII(rem, "jar:") || sliceHasPrefixASCII(rem, "javascript:") {
				return true
			}
		case 'n':
			rem := b[i:]
			if sliceHasPrefixASCII(rem, "netdoc:") || sliceHasPrefixASCII(rem, "nonamespaceschemalocation") {
				return true
			}
		case 'd':
			rem := b[i:]
			if sliceHasPrefixASCII(rem, "data:text/html") || sliceHasPrefixASCII(rem, "data:application") ||
				sliceHasPrefixASCII(rem, "dynamic-proxy") {
				return true
			}
		case 'v':
			if sliceHasPrefixASCII(b[i:], "vbscript:") {
				return true
			}
		case 'o':
			if sliceHasPrefixASCII(b[i:], "objectdataprovider") {
				return true
			}
		}
	}
	return false
}

func findFilenameEqStream(b []byte) int {
	for i := 0; i+9 <= len(b); i++ {
		if (b[i]|32) == 'f' && sliceHasPrefixASCII(b[i:], "filename=") {
			return i + 9
		}
	}
	return -1
}

func trimFilenameTokenStream(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	if b[0] == '"' || b[0] == '\'' {
		q := b[0]
		b = b[1:]
		if end := findByte(b, q); end >= 0 {
			b = b[:end]
		}
	} else {
		for i := 0; i < len(b); i++ {
			if b[i] == ';' || b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n' {
				b = b[:i]
				break
			}
		}
	}
	return b
}

// --- Pure byte-slice verifiers (zero stdlib strings/bytes imports) ---

func isXMLNameStartStream(c byte) bool { return isASCIIAlphaByte(c) || c == '_' }
func isXMLNameByteStream(c byte) bool {
	return isASCIIAlphaByte(c) || jsonDigit(c) || c == '_' || c == '-' || c == '.' || c == ':'
}

func equalBytesStream(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func find2BytesStream(b []byte, c0, c1 byte) int {
	for i := 0; i+1 < len(b); i++ {
		if b[i] == c0 && b[i+1] == c1 {
			return i
		}
	}
	return -1
}

func find3BytesStream(b []byte, c0, c1, c2 byte) int {
	for i := 0; i+2 < len(b); i++ {
		if b[i] == c0 && b[i+1] == c1 && b[i+2] == c2 {
			return i
		}
	}
	return -1
}

func validateXMLAttrsStream(attrs []byte) bool {
	i, n := 0, len(attrs)
	for i < n {
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n {
			break
		}
		if !isXMLNameStartStream(attrs[i]) {
			return false
		}
		nameStart := i
		for i < n && isXMLNameByteStream(attrs[i]) {
			i++
		}
		attrName := attrs[nameStart:i]
		// Reject inline HTML on* event attributes (non-namespaced).
		if len(attrName) >= 4 && asciiLowerLUT[attrName[0]] == 'o' && asciiLowerLUT[attrName[1]] == 'n' && findByte(attrName, ':') < 0 {
			return false
		}
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n || attrs[i] != '=' {
			return false
		}
		i++
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n || (attrs[i] != '"' && attrs[i] != '\'') {
			return false
		}
		q := attrs[i]
		i++
		for i < n && attrs[i] != q {
			if attrs[i] == '<' {
				return false
			}
			i++
		}
		if i >= n {
			return false
		}
		i++
	}
	return true
}

func checkInertXMLDocStream(view []byte) bool {
	b := trimScalar(view)
	n := len(b)
	if n < 16 || n > maxProofBytes || b[0] != '<' || b[n-1] != '>' {
		return false
	}
	var stack [32][]byte
	depth := 0
	elements := 0
	rootClosed := false
	i := 0
	if n >= 7 && b[0] == '<' && b[1] == '?' &&
		asciiLowerLUT[b[2]] == 'x' && asciiLowerLUT[b[3]] == 'm' && asciiLowerLUT[b[4]] == 'l' &&
		(b[5] == ' ' || b[5] == '\t' || b[5] == '\r' || b[5] == '\n') {
		end := find2BytesStream(b[6:], '?', '>')
		if end < 0 || !validateXMLAttrsStream(b[6:6+end]) {
			return false
		}
		i = 6 + end + 2
	}
	for i < n {
		if b[i] != '<' {
			if depth == 0 && b[i] != ' ' && b[i] != '\t' && b[i] != '\r' && b[i] != '\n' {
				return false
			}
			i++
			continue
		}
		if i+1 >= n {
			return false
		}
		if b[i+1] == '?' {
			return false
		}
		if b[i+1] == '!' {
			if i+4 >= n || b[i+2] != '-' || b[i+3] != '-' {
				return false
			}
			end := find3BytesStream(b[i+4:], '-', '-', '>')
			if end < 0 {
				return false
			}
			i += 4 + end + 3
			continue
		}
		if b[i+1] == '/' {
			if depth == 0 {
				return false
			}
			j := i + 2
			if j >= n || !isXMLNameStartStream(b[j]) {
				return false
			}
			nameStart := j
			for j < n && isXMLNameByteStream(b[j]) {
				j++
			}
			name := b[nameStart:j]
			for j < n && (b[j] == ' ' || b[j] == '\t' || b[j] == '\r' || b[j] == '\n') {
				j++
			}
			if j >= n || b[j] != '>' || !equalBytesStream(stack[depth-1], name) {
				return false
			}
			depth--
			if depth == 0 {
				rootClosed = true
			}
			i = j + 1
			continue
		}
		if rootClosed || !isXMLNameStartStream(b[i+1]) {
			return false
		}
		j := i + 1
		for j < n && isXMLNameByteStream(b[j]) {
			j++
		}
		name := b[i+1 : j]
		attrStart := j
		var quote byte
		for j < n {
			ch := b[j]
			if quote != 0 {
				if ch == quote {
					quote = 0
				} else if ch == '<' {
					return false
				}
				j++
				continue
			}
			if ch == '"' || ch == '\'' {
				quote = ch
				j++
				continue
			}
			if ch == '<' {
				return false
			}
			if ch == '>' {
				break
			}
			j++
		}
		if j >= n || quote != 0 {
			return false
		}
		attrEnd := j
		selfClosing := false
		if attrEnd > attrStart && b[attrEnd-1] == '/' {
			selfClosing = true
			attrEnd--
		}
		if !validateXMLAttrsStream(b[attrStart:attrEnd]) {
			return false
		}
		if eqFoldASCII(name, "body") || eqFoldASCII(name, "head") || eqFoldASCII(name, "meta") ||
			eqFoldASCII(name, "link") || eqFoldASCII(name, "style") || eqFoldASCII(name, "form") ||
			eqFoldASCII(name, "input") || eqFoldASCII(name, "img") || eqFoldASCII(name, "html") {
			return false
		}
		elements++
		if selfClosing {
			if depth == 0 {
				rootClosed = true
			}
		} else {
			if depth >= len(stack) {
				return false
			}
			stack[depth] = name
			depth++
		}
		i = j + 1
	}
	return elements > 0 && depth == 0 && rootClosed
}

func isPassiveHTMLTagStream(name []byte) bool {
	if len(name) == 0 || len(name) > 10 {
		return false
	}
	switch asciiLowerLUT[name[0]] {
	case 'a':
		return len(name) == 1 || eqFoldASCII(name, "article") || eqFoldASCII(name, "aside")
	case 'b':
		return len(name) == 1 || eqFoldASCII(name, "body") || eqFoldASCII(name, "br") || eqFoldASCII(name, "button")
	case 'c':
		return eqFoldASCII(name, "code") || eqFoldASCII(name, "caption")
	case 'd':
		return eqFoldASCII(name, "div") || eqFoldASCII(name, "dl") || eqFoldASCII(name, "dt") || eqFoldASCII(name, "dd")
	case 'e':
		return eqFoldASCII(name, "em")
	case 'f':
		return eqFoldASCII(name, "footer") || eqFoldASCII(name, "form") || eqFoldASCII(name, "fieldset")
	case 'h':
		return eqFoldASCII(name, "html") || eqFoldASCII(name, "head") || eqFoldASCII(name, "header") || eqFoldASCII(name, "hr") ||
			(len(name) == 2 && name[1] >= '1' && name[1] <= '6')
	case 'i':
		return len(name) == 1 || eqFoldASCII(name, "input")
	case 'l':
		return eqFoldASCII(name, "link") || eqFoldASCII(name, "label") || eqFoldASCII(name, "li") || eqFoldASCII(name, "legend")
	case 'm':
		return eqFoldASCII(name, "meta") || eqFoldASCII(name, "main")
	case 'n':
		return eqFoldASCII(name, "nav")
	case 'o':
		return eqFoldASCII(name, "ol") || eqFoldASCII(name, "option")
	case 'p':
		return len(name) == 1 || eqFoldASCII(name, "pre")
	case 's':
		return eqFoldASCII(name, "section") || eqFoldASCII(name, "span") || eqFoldASCII(name, "strong") || eqFoldASCII(name, "small") || eqFoldASCII(name, "select")
	case 't':
		return eqFoldASCII(name, "title") || eqFoldASCII(name, "table") || eqFoldASCII(name, "thead") ||
			eqFoldASCII(name, "tbody") || eqFoldASCII(name, "tfoot") || eqFoldASCII(name, "tr") ||
			eqFoldASCII(name, "td") || eqFoldASCII(name, "th") || eqFoldASCII(name, "textarea")
	case 'u':
		return eqFoldASCII(name, "ul")
	}
	return false
}

func isVoidHTMLTagStream(name []byte) bool {
	return eqFoldASCII(name, "meta") || eqFoldASCII(name, "link") || eqFoldASCII(name, "input") || eqFoldASCII(name, "br") || eqFoldASCII(name, "hr")
}

func validateHTMLAttrsStream(attrs []byte) bool {
	i, n := 0, len(attrs)
	for i < n {
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n {
			break
		}
		if !isXMLNameStartStream(attrs[i]) {
			return false
		}
		nameStart := i
		for i < n && isXMLNameByteStream(attrs[i]) {
			i++
		}
		attrName := attrs[nameStart:i]
		// Forbid all on* event handlers and dangerous form/frame attributes.
		if len(attrName) >= 2 && asciiLowerLUT[attrName[0]] == 'o' && asciiLowerLUT[attrName[1]] == 'n' {
			return false
		}
		if eqFoldASCII(attrName, "formaction") || eqFoldASCII(attrName, "srcdoc") || eqFoldASCII(attrName, "style") {
			return false
		}
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n || attrs[i] != '=' {
			// Boolean attribute like "required" / "disabled" / "checked".
			if eqFoldASCII(attrName, "required") || eqFoldASCII(attrName, "disabled") || eqFoldASCII(attrName, "checked") || eqFoldASCII(attrName, "readonly") {
				continue
			}
			return false
		}
		i++
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n || (attrs[i] != '"' && attrs[i] != '\'') {
			return false
		}
		q := attrs[i]
		i++
		valStart := i
		for i < n && attrs[i] != q {
			if attrs[i] == '<' || attrs[i] == '>' {
				return false
			}
			i++
		}
		if i >= n {
			return false
		}
		val := attrs[valStart:i]
		// Require local-only paths on href/action attributes (no external URLs or protocol-relative //).
		if eqFoldASCII(attrName, "href") || eqFoldASCII(attrName, "action") || eqFoldASCII(attrName, "src") {
			if len(val) == 0 || val[0] != '/' || (len(val) >= 2 && (val[1] == '/' || val[1] == '\\')) || findByte(val, ':') >= 0 {
				return false
			}
		}
		i++
	}
	return true
}

// checkInertHTMLOrMIMEHTMLStream verifies either a direct passive HTML page
// or a strict benign MIME header block (Content-Type: text/html...) followed by
// a verified passive HTML page.
func checkInertHTMLOrMIMEHTMLStream(view []byte) bool {
	b := trimScalar(view)
	if len(b) < 16 || len(b) > maxProofBytes {
		return false
	}
	if b[0] == '<' {
		return checkInertHTMLDocStream(b)
	}
	if !sliceHasPrefixASCII(b, "content-type:") {
		return false
	}
	sep, sepLen := -1, 0
	for i := 0; i < len(b); i++ {
		if i+3 < len(b) && b[i] == '\r' && b[i+1] == '\n' && b[i+2] == '\r' && b[i+3] == '\n' {
			sep, sepLen = i, 4
			break
		}
		if i+1 < len(b) && b[i] == '\n' && b[i+1] == '\n' {
			sep, sepLen = i, 2
			break
		}
	}
	if sep < 22 || sep > 512 || sep+sepLen >= len(b) {
		return false
	}
	head := b[:sep]
	rest := head
	lines := 0
	for len(rest) > 0 {
		var line []byte
		if idx := findByte(rest, '\n'); idx >= 0 {
			line, rest = rest[:idx], rest[idx+1:]
		} else {
			line, rest = rest, nil
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		colon := findByte(line, ':')
		if colon <= 0 || colon > 40 {
			return false
		}
		hname := line[:colon]
		hval := trimScalar(line[colon+1:])
		if len(hval) == 0 || len(hval) > 128 {
			return false
		}
		for i := 0; i < len(hval); i++ {
			c := hval[i]
			if c < 0x20 || c >= 0x7f || c == '<' || c == '>' || c == '\'' || c == '"' || c == '`' || c == '$' || c == '\\' {
				return false
			}
		}
		if lines == 0 {
			if !eqFoldASCII(hname, "content-type") || !sliceHasPrefixASCII(hval, "text/html") {
				return false
			}
		} else {
			if !eqFoldASCII(hname, "content-language") && !eqFoldASCII(hname, "cache-control") &&
				!eqFoldASCII(hname, "x-content-type-options") && !eqFoldASCII(hname, "pragma") &&
				!eqFoldASCII(hname, "vary") && !eqFoldASCII(hname, "date") &&
				!eqFoldASCII(hname, "etag") && !eqFoldASCII(hname, "expires") &&
				!eqFoldASCII(hname, "last-modified") && !eqFoldASCII(hname, "content-length") {
				return false
			}
		}
		lines++
		if lines > 6 {
			return false
		}
	}
	return lines > 0 && checkInertHTMLDocStream(b[sep+sepLen:])
}

// checkInertHTMLDocStream verifies a closed, passive HTML page or local form
// example (e.g. <!doctype html><html>...</html> or <form action="/search">...</form>)
// with zero active tags, event handlers, or external destinations.
func checkInertHTMLDocStream(view []byte) bool {
	b := trimScalar(view)
	n := len(b)
	if n < 16 || n > maxProofBytes || b[0] != '<' || b[n-1] != '>' {
		return false
	}
	i := 0
	if sliceHasPrefixASCII(b, "<!doctype") {
		end := findByte(b, '>')
		if end < 14 {
			return false
		}
		inner := trimScalar(b[9:end])
		if !eqFoldASCII(inner, "html") {
			return false
		}
		i = end + 1
	}
	var stack [32][]byte
	depth := 0
	elements := 0
	rootClosed := false
	for i < n {
		if b[i] != '<' {
			if depth == 0 && b[i] != ' ' && b[i] != '\t' && b[i] != '\r' && b[i] != '\n' {
				return false
			}
			i++
			continue
		}
		if i+1 >= n || b[i+1] == '?' || b[i+1] == '!' {
			return false
		}
		if b[i+1] == '/' {
			if depth == 0 {
				return false
			}
			j := i + 2
			nameStart := j
			for j < n && isXMLNameByteStream(b[j]) {
				j++
			}
			name := b[nameStart:j]
			for j < n && (b[j] == ' ' || b[j] == '\t' || b[j] == '\r' || b[j] == '\n') {
				j++
			}
			if j >= n || b[j] != '>' || !eqFoldASCII(stack[depth-1], string(name)) {
				return false
			}
			depth--
			if depth == 0 {
				rootClosed = true
			}
			i = j + 1
			continue
		}
		if rootClosed || !isXMLNameStartStream(b[i+1]) {
			return false
		}
		j := i + 1
		for j < n && isXMLNameByteStream(b[j]) {
			j++
		}
		name := b[i+1 : j]
		if !isPassiveHTMLTagStream(name) {
			return false
		}
		attrStart := j
		var quote byte
		for j < n {
			ch := b[j]
			if quote != 0 {
				if ch == quote {
					quote = 0
				} else if ch == '<' {
					return false
				}
				j++
				continue
			}
			if ch == '"' || ch == '\'' {
				quote = ch
				j++
				continue
			}
			if ch == '<' {
				return false
			}
			if ch == '>' {
				break
			}
			j++
		}
		if j >= n || quote != 0 {
			return false
		}
		attrEnd := j
		selfClosing := false
		if attrEnd > attrStart && b[attrEnd-1] == '/' {
			selfClosing = true
			attrEnd--
		}
		if !validateHTMLAttrsStream(b[attrStart:attrEnd]) {
			return false
		}
		elements++
		if selfClosing || isVoidHTMLTagStream(name) {
			if depth == 0 {
				rootClosed = true
			}
		} else {
			if depth >= len(stack) {
				return false
			}
			stack[depth] = name
			depth++
		}
		i = j + 1
	}
	return elements > 0 && depth == 0 && rootClosed
}

// plainHTTPMessageStream verifies a benign, single-message strict-CRLF HTTP
// request or status-response log excerpt with zero smuggling or injection syntax.
func plainHTTPMessageStream(b []byte) bool {
	if len(b) < 24 || len(b) > 1024 {
		return false
	}
	// Must have strict CRLF header terminator \r\n\r\n.
	sep := -1
	for i := 0; i+3 < len(b); i++ {
		if b[i] == '\r' && b[i+1] == '\n' && b[i+2] == '\r' && b[i+3] == '\n' {
			sep = i
			break
		}
	}
	if sep < 14 {
		return false
	}
	head := b[:sep]
	// Reject bare CR or bare LF inside head.
	for i := 0; i < len(head); i++ {
		if head[i] == '\r' {
			if i+1 >= len(head) || head[i+1] != '\n' {
				return false
			}
			i++
		} else if head[i] == '\n' || head[i] < 0x20 && head[i] != '\t' || head[i] == 0x7f {
			return false
		}
	}
	e1 := find2BytesStream(head, '\r', '\n')
	if e1 < 12 {
		return false
	}
	startLine := head[:e1]
	// Either strict GET/HEAD/POST /clean-path HTTP/1.x or HTTP/1.x 200/204/301/302/304/404 Reason.
	// Use ASCII case-folding so both TrackRaw and lowercased TrackDecoded match identically.
	isStatus := sliceHasPrefixASCII(startLine, "http/1.1 ") || sliceHasPrefixASCII(startLine, "http/1.0 ")
	if isStatus {
		if len(startLine) < 13 || !jsonDigit(startLine[9]) || !jsonDigit(startLine[10]) || !jsonDigit(startLine[11]) || startLine[12] != ' ' {
			return false
		}
	} else {
		sp1 := findByte(startLine, ' ')
		if sp1 < 3 || sp1 > 7 {
			return false
		}
		m := startLine[:sp1]
		if !eqFoldASCII(m, "get") && !eqFoldASCII(m, "head") &&
			!eqFoldASCII(m, "post") && !eqFoldASCII(m, "put") &&
			!eqFoldASCII(m, "delete") && !eqFoldASCII(m, "options") {
			return false
		}
		restLine := startLine[sp1+1:]
		sp2 := findByte(restLine, ' ')
		if sp2 <= 0 || restLine[0] != '/' {
			return false
		}
		proto := restLine[sp2+1:]
		if !eqFoldASCII(proto, "http/1.1") && !eqFoldASCII(proto, "http/1.0") {
			return false
		}
		target := restLine[:sp2]
		for i := 0; i < len(target); i++ {
			c := target[i]
			if c == '%' || c == '\\' || c == '\'' || c == '"' || c == '<' || c == '>' || c == ';' || c == '`' || c == '$' {
				return false
			}
			if c == '.' && i+1 < len(target) && target[i+1] == '.' {
				return false
			}
		}
	}
	// Verify every header line is strictly "Clean-Name: clean-value" without dangerous headers/chars.
	rest := head[e1+2:]
	lines := 0
	clSeen, teSeen, hostSeen := false, false, false
	for len(rest) > 0 {
		var line []byte
		if idx := find2BytesStream(rest, '\r', '\n'); idx >= 0 {
			line, rest = rest[:idx], rest[idx+2:]
		} else {
			line, rest = rest, nil
		}
		colon := findByte(line, ':')
		if colon <= 0 || colon > 48 {
			return false
		}
		hname := line[:colon]
		for i := 0; i < len(hname); i++ {
			c := hname[i]
			if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '-' {
				return false
			}
		}
		if eqFoldASCII(hname, "transfer-encoding") {
			if teSeen || clSeen {
				return false
			}
			teSeen = true
		} else if eqFoldASCII(hname, "content-length") {
			if clSeen || teSeen {
				return false
			}
			clSeen = true
		} else if eqFoldASCII(hname, "host") {
			if hostSeen {
				return false
			}
			hostSeen = true
		} else if eqFoldASCII(hname, "set-cookie") {
			return false
		}
		hval := trimScalar(line[colon+1:])
		for i := 0; i < len(hval); i++ {
			c := hval[i]
			if c == '<' || c == '>' || c == '`' || c == '$' || c == '\\' {
				return false
			}
		}
		lines++
		if lines > 24 {
			return false
		}
	}
	return lines > 0
}

// plainFileRecordStream verifies benign "filename=foo.txt\ncontent-type: text/plain\n\n..." summaries.
func plainFileRecordStream(b []byte) bool {
	if len(b) < 30 || len(b) > maxProofBytes || !sliceHasPrefixASCII(b, "filename=") {
		return false
	}
	nl1 := findByte(b[9:], '\n')
	if nl1 <= 2 || nl1 > 144 {
		return false
	}
	name := b[9 : 9+nl1]
	if len(name) > 0 && name[len(name)-1] == '\r' {
		name = name[:len(name)-1]
	}
	dot := findByte(name, '.')
	if dot <= 0 || dot+1 >= len(name) {
		return false
	}
	ext := name[dot+1:]
	if findByte(ext, '.') >= 0 || findByte(ext, ';') >= 0 || findByte(ext, '%') >= 0 {
		return false
	}
	if !eqFoldASCII(ext, "txt") && !eqFoldASCII(ext, "csv") && !eqFoldASCII(ext, "json") &&
		!eqFoldASCII(ext, "pdf") && !eqFoldASCII(ext, "png") && !eqFoldASCII(ext, "jpg") &&
		!eqFoldASCII(ext, "jpeg") && !eqFoldASCII(ext, "mp4") &&
		!eqFoldASCII(ext, "docx") && !eqFoldASCII(ext, "xlsx") && !eqFoldASCII(ext, "pptx") {
		return false
	}
	rest := b[9+nl1+1:]
	nl2 := findByte(rest, '\n')
	if nl2 <= 13 || !sliceHasPrefixASCII(rest[:nl2], "content-type:") {
		return false
	}
	body := rest[nl2+1:]
	if len(body) > 0 && body[0] == '\r' {
		body = body[1:]
	}
	if len(body) == 0 || body[0] != '\n' {
		return false
	}
	body = body[1:]
	if len(body) < 4 || len(body) > 512 {
		return false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c == '<' || c == '>' || c == '`' || c == '$' || c == ';' || c == '|' || c == 0 {
			return false
		}
	}
	return true
}
