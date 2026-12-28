package secvec

import "github.com/yaklang/minirehs/ragel"

const (
	gnBitNullExt = iota
	gnBitTruncRes
	gnBitFilenameAttr
	gnBitExecExt
	gnBitSingleTrav
	gnBitMultiTrav
	gnBitPathSens
	gnBitCRLFHdr
	gnBitDeserBCEL
	gnBitDeserProto
	gnBitDeserTypeKey
	gnBitDeserGadgetTok
	gnBitDeserPHPTag
	gnBitDeserJavaB64
	gnBitJNDI
	gnBitSQLResultRow
	gnBitSQLSysTable
	gnBitSQLPred
	gnBitSQLSelect
	gnBitSQLUnion
	gnBitSQLFrom
	gnBitXSSScriptMarkup
	gnBitXSSActiveAttr
	gnBitCMDiTok
	gnBitSSTIExprOpen
	gnBitSSTITemp
	gnBitXXELead
	gnBitXXERef
	gnBitSSRF
)

const (
	gnWordSingleQuote ragel.WordID = iota + 1
	gnWordDoubleQuote
	gnWordLT
	gnWordRO0AB
	gnWordH4sI
	gnWordND_FUNC
)

var (
	ghostNarrowMask = mustCompileGhostNarrowMask()
	ghostNarrowText = mustCompileGhostNarrowText()
)

func mustCompileGhostNarrowText() *ragel.TextPlan {
	p, err := ragel.CompileTextPlan(ragel.TextSpec{
		Words: []ragel.Word{
			{ID: gnWordSingleQuote, Text: "'", Match: ragel.WordContains},
			{ID: gnWordDoubleQuote, Text: `"`, Match: ragel.WordContains},
			{ID: gnWordLT, Text: "<", Match: ragel.WordContains},
			{ID: gnWordRO0AB, Text: "rO0AB", Match: ragel.WordContains},
			{ID: gnWordH4sI, Text: "H4sI", Match: ragel.WordContains},
			{ID: gnWordND_FUNC, Text: "_$$ND_FUNC$$_", Match: ragel.WordContains},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}

func mustCompileGhostNarrowMask() *ragel.LiteralMask {
	var bits []ragel.LiteralBit
	add := func(bit int, lits ...string) {
		for _, lit := range lits {
			bits = append(bits, ragel.LiteralBit{Bit: bit, Text: lit})
		}
	}

	add(gnBitNullExt, ".jsp", ".jspx", ".jspf", ".war", ".php", ".phtml", ".phar", ".asp", ".aspx", ".ashx")
	add(gnBitTruncRes, "../", `..\`, "/etc/passwd", "/etc/shadow", "web-inf/web.xml", ".env", "win.ini")
	add(gnBitFilenameAttr, "filename=", "filename*=")
	add(gnBitExecExt, ".jsp", ".jspx", ".war", ".php", ".phtml", ".phar", ".asp", ".aspx", ".ashx", ".cshtml", ".jspf")
	add(gnBitSingleTrav, "../", `..\`)
	add(gnBitMultiTrav, "../../", `..\..\`)
	add(gnBitPathSens, "web-inf/", "meta-inf/", "/etc/passwd", "/etc/shadow", "win.ini", "/proc/self/", ".env", ".jsp", ".php")
	add(gnBitCRLFHdr,
		"\nset-cookie:", "\nlocation:", "\ncontent-length:", "\ntransfer-encoding:",
		"\ncontent-type:", "\nrefresh:", "\naccess-control-allow-origin:", "\nx-xss-protection:",
		"\nhttp/1.1 ", "\nhttp/1.0 ", "\nrcpt to:", "\nmail from:", "\ndata\r\n", "\ndata\n",
	)
	add(gnBitDeserBCEL, "$$bcel$$", "apache.bcel.")
	add(gnBitDeserProto, `"__proto__"`)
	add(gnBitDeserTypeKey, `"@type"`, `"@class"`, `"$type"`, `"__type"`, `"constructor"`)
	add(gnBitDeserGadgetTok,
		"jndi", "rowset", "datasource", ".driver", "drivermanager", ".jdbc.",
		"java.lang.autocloseable", "java.lang.class", "transactionmanager", "usertransaction",
		"rmi.", "rmiconnector", "corba", "iiop", "naming.", "referencebean", "advisedsupport",
		"invocationhandler", "aopproxy", "functors", "transformer", "lazymap", "tiedmapentry",
		"beancomparator", "templatesimpl", "translet", "bcel", "xmldecoder", "processbuilder",
		"java.lang.runtime", "scriptengine", "groovy.runtime", "methodclosure", "beanshell",
		"javassist", "bytebuddy", "aspectj.weaver", "c3p0", "mchange.v2", "hikari", "druid.pool.",
		"druiddatasource", "ibatis.datasource", "commons.dbcp", "xalan.", "nashorn.",
		"java.net.inet", "java.net.url", "classloader", "fileoutputstream",
		"objectdataprovider", "typeconfusedelegate", "assemblyinstaller", "losformatter",
		"binaryformatter", "objectstateformatter", "ldap://", "ldaps://", "rmi://", "iiop://",
		"corbaname:", "jdbc:", "initsql", "shellexec", "autotype",
		"monolog\\", "illuminate\\", "invokertransformer", "instantiatefactory",
	)
	add(gnBitDeserPHPTag,
		`o:4:"`, `o:5:"`, `o:6:"`, `o:7:"`, `o:8:"`, `o:9:"`, `o:10:"`, `o:11:"`, `o:12:"`,
		`c:4:"`, `c:5:"`, `c:6:"`, `c:7:"`, `c:8:"`, `c:9:"`, `c:10:"`, `c:11:"`, `c:12:"`,
		`!!python/`, `!!javax.`, `!ruby/object:`, `!ruby/hash:`, `!ruby/struct:`,
	)
	add(gnBitDeserJavaB64, "aced0005", "%ac%ed%00%05", "%1f%8b%08", "aaeaaad/////")
	add(gnBitJNDI, "${jndi:")
	add(gnBitSQLResultRow, " from ", "null", "@@version", "user(", "database(", "password", "1,2")
	add(gnBitSQLSysTable, " where ", "pg_sleep(", "information_schema", "xp_cmdshell", "sqlite_master")
	add(gnBitSQLPred, " or 1=1", " or '1'='1", " and 1=1", "' or true--", "waitfor delay", "sleep(", "benchmark(", "extractvalue(", "updatexml(")
	add(gnBitSQLSelect, "select")
	add(gnBitSQLUnion, "union")
	add(gnBitSQLFrom, "from")
	add(gnBitXSSScriptMarkup, "<script", "</script>", "javascript:alert(", "javascript:confirm(", "javascript:prompt(", "javascript:eval(")
	add(gnBitXSSActiveAttr, "onerror=", "onload=", "onmouseover=", "onfocus=", "ontoggle=", "onanimationstart=")
	add(gnBitCMDiTok, "/bin/sh", "/bin/bash", "/etc/passwd", "whoami", "curl ", "wget ", "nc -e", "powershell", "cmd.exe /c", "id;", "cat /etc/")
	add(gnBitSSTIExprOpen, "{{", "${", "%{", "#{")
	add(gnBitSSTITemp, "__class__", "__mro__", "__globals__", "__subclasses__", "__builtins__", "__init__", "java.lang.runtime", "processbuilder", "freemarker.template", "_memberaccess", "getruntime(")
	add(gnBitXXELead, "<!entity", "xi:include")
	add(gnBitXXERef, "system", "file:", "href=")
	add(gnBitSSRF, "gopher://", "dict://", "http://169.254.169.254", "https://169.254.169.254", "http://127.0.0.1", "file:///etc/passwd", "metadata.google.internal")

	m, err := ragel.CompileLiteralMask(bits)
	if err != nil {
		panic(err)
	}
	return m
}

// evaluateGhostNarrowing resolves all GhostBits narrowing checks solely from
// Minirehs single-pass NarrowingFacts with zero rescanning of input bytes.
func evaluateGhostNarrowing(nf ragel.NarrowingFacts, isFilename, allowHeaderCRLF bool) (ghostBitsMatch, bool) {
	if nf.Count == 0 {
		return ghostBitsMatch{}, false
	}
	var extraFlags uint16
	if nf.HexFolded {
		extraFlags |= HTTPGhostBitsHexLookup
	}
	winHas := func(c uint8) bool {
		return nf.WindowMask[c>>6]&(uint64(1)<<(c&63)) != 0
	}
	has := func(m [2]uint64, bit uint) bool {
		return m[0]&(uint64(1)<<bit) != 0
	}
	const (
		behCommand     = 2
		behTemplate    = 3
		behSQL         = 4
		behXXE         = 5
		behSystemPath  = 6
		behMarkup      = 7
		behServerScr   = 8
		behDeser       = 10
		behSSRF        = 11
		behSmuggleCRLF = 13
	)

	// 0. Ghost-Bit NUL (0xXX00) Filename / Sensitive Path Extension Truncation
	if nf.HasNulTrail && (winHas('.') || winHas('/')) {
		if has(nf.NulTerminalMask, gnBitNullExt) {
			return ghostBitsMatch{
				family: ClassCodeWebShell, behavior: behServerScr,
				flags: extraFlags | HTTPGhostBitsNullTrunc | HTTPGhostBitsFilenameExt,
				start: nf.FirstOffset, end: nf.LastOffset, chain: "ghostbits_null_truncation",
			}, true
		}
		if has(nf.NulPrefixMask, gnBitTruncRes) {
			return ghostBitsMatch{
				family: ClassPathTraversal, behavior: behSystemPath,
				flags: extraFlags | HTTPGhostBitsNullTrunc | HTTPGhostBitsFilenameExt,
				start: nf.FirstOffset, end: nf.LastOffset, chain: "ghostbits_null_truncation",
			}, true
		}
	}

	// 1. Upload Filename Extension & Path Traversal Cast
	if (isFilename || has(nf.Mask, gnBitFilenameAttr)) && winHas('.') &&
		((nf.TokenEndMask[0] &^ nf.TokenEndPlain[0]) & (uint64(1) << gnBitExecExt)) != 0 {
		return ghostBitsMatch{
			family: ClassCodeWebShell, behavior: behServerScr,
			flags: extraFlags | HTTPGhostBitsFilenameExt,
			start: nf.FirstOffset, end: nf.LastOffset, chain: "ghostbits_filename_ext",
		}, true
	}
	if (winHas('/') || winHas('\\')) && has(nf.Mask, gnBitSingleTrav) {
		multiChanged := has(nf.Mask, gnBitMultiTrav) && !has(nf.PlainMask, gnBitMultiTrav)
		sensChanged := has(nf.Mask, gnBitPathSens) && (!has(nf.PlainMask, gnBitSingleTrav) || !has(nf.PlainMask, gnBitPathSens))
		if multiChanged || sensChanged {
			return ghostBitsMatch{
				family: ClassPathTraversal, behavior: behSystemPath,
				flags: extraFlags | HTTPGhostBitsFilenameExt,
				start: nf.FirstOffset, end: nf.LastOffset, chain: "ghostbits_path_traversal",
			}, true
		}
	}

	// 2. Two-Tier Apache Commons BCEL & Fastjson / Jackson / Java / PHP / .NET Deserialization Cast
	var serFlags SerializedContentFlags
	var serState serializationState
	if winHas('$') || winHas('@') || winHas('<') || winHas('!') || winHas(':') || winHas('[') || winHas('_') {
		if has(nf.ChangedMask, gnBitDeserBCEL) || has(nf.ChangedMask, gnBitDeserProto) {
			return ghostBitsMatch{
				family: ClassDeserialization, behavior: behDeser,
				flags: extraFlags | HTTPGhostBitsBCELDeser, serialized: SerializedJavaNative,
				serialState: serialStateConfirmedThreat, start: nf.FirstOffset, end: nf.LastOffset,
				chain: "ghostbits_deserialization",
			}, true
		}
		if has(nf.Mask, gnBitDeserTypeKey) {
			serFlags |= SerializedJavaJSONPoly
			serState = serialStateVerifiedBenign
			if has(nf.Mask, gnBitDeserGadgetTok) && (has(nf.ChangedMask, gnBitDeserTypeKey) || has(nf.ChangedMask, gnBitDeserGadgetTok)) {
				return ghostBitsMatch{
					family: ClassDeserialization, behavior: behDeser,
					flags: extraFlags | HTTPGhostBitsBCELDeser, serialized: serFlags,
					serialState: serialStateConfirmedThreat, start: nf.FirstOffset, end: nf.LastOffset,
					chain: "ghostbits_deserialization",
				}, true
			}
		}
		if has(nf.Mask, gnBitDeserPHPTag) {
			serFlags |= SerializedPHPObject
			serState = serialStateVerifiedBenign
			if has(nf.Mask, gnBitDeserGadgetTok) && (has(nf.ChangedMask, gnBitDeserPHPTag) || has(nf.ChangedMask, gnBitDeserGadgetTok)) {
				return ghostBitsMatch{
					family: ClassDeserialization, behavior: behDeser,
					flags: extraFlags | HTTPGhostBitsBCELDeser, serialized: serFlags,
					serialState: serialStateConfirmedThreat, start: nf.FirstOffset, end: nf.LastOffset,
					chain: "ghostbits_deserialization",
				}, true
			}
		}
		hasJavaWord := (nf.TextWords & ((1 << (gnWordRO0AB - 1)) | (1 << (gnWordH4sI - 1)))) != 0
		chgJavaWord := (nf.ChangedWords & ((1 << (gnWordRO0AB - 1)) | (1 << (gnWordH4sI - 1)))) != 0
		if has(nf.Mask, gnBitDeserJavaB64) || hasJavaWord {
			serFlags |= SerializedJavaNative
			serState = serialStateVerifiedBenign
			if (has(nf.Mask, gnBitDeserJavaB64) || hasJavaWord) && has(nf.Mask, gnBitDeserGadgetTok) &&
				(has(nf.ChangedMask, gnBitDeserJavaB64) || chgJavaWord || has(nf.ChangedMask, gnBitDeserGadgetTok)) {
				return ghostBitsMatch{
					family: ClassDeserialization, behavior: behDeser,
					flags: extraFlags | HTTPGhostBitsBCELDeser, serialized: serFlags,
					serialState: serialStateConfirmedThreat, start: nf.FirstOffset, end: nf.LastOffset,
					chain: "ghostbits_deserialization",
				}, true
			}
		}
		if (nf.ChangedWords&(1<<(gnWordND_FUNC-1))) != 0 {
			return ghostBitsMatch{
				family: ClassDeserialization, behavior: behDeser,
				flags: extraFlags | HTTPGhostBitsBCELDeser, serialized: SerializedJavaJSONPoly,
				serialState: serialStateConfirmedThreat, start: nf.FirstOffset, end: nf.LastOffset,
				chain: "ghostbits_deserialization",
			}, true
		}
	}

	// 3. CRLF / HTTP Response Splitting / SMTP Command Injection
	if allowHeaderCRLF && nf.CRLFCount > 0 && ((nf.AfterCRLFMask[0] &^ nf.AfterCRLFPlain[0]) & (uint64(1) << gnBitCRLFHdr)) != 0 {
		return ghostBitsMatch{
			family: ClassCRLF, behavior: behSmuggleCRLF,
			flags: extraFlags | HTTPGhostBitsHeaderCRLF, serialized: serFlags,
			start: nf.FirstOffset, end: nf.LastOffset, chain: "ghostbits_crlf_injection",
		}, true
	}

	// 4. General multi-token SQLi / XSS / CMDi / JNDI / SSTI / XXE / SSRF
	if nf.OpCount > 0 || nf.Count >= 4 || nf.HexFolded {
		if has(nf.ChangedMask, gnBitJNDI) {
			return ghostBitsMatch{
				family: ClassJNDI, behavior: behTemplate,
				flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
				start: nf.FirstOffset, end: nf.LastOffset, chain: "ghostbits_jndi_lookup",
			}, true
		}
		winQuote := winHas('\'') || winHas('"')
		winSQL := (has(nf.Mask, gnBitSQLSelect) && ((has(nf.Mask, gnBitSQLUnion) && has(nf.Mask, gnBitSQLResultRow)) || (has(nf.Mask, gnBitSQLFrom) && has(nf.Mask, gnBitSQLSysTable)))) ||
			(winQuote && has(nf.Mask, gnBitSQLPred))
		if winSQL {
			plainQuote := (nf.TextWords &^ nf.ChangedWords) & ((uint64(1) << (gnWordSingleQuote - 1)) | (uint64(1) << (gnWordDoubleQuote - 1))) != 0
			plainSQL := (has(nf.PlainMask, gnBitSQLSelect) && ((has(nf.PlainMask, gnBitSQLUnion) && has(nf.PlainMask, gnBitSQLResultRow)) || (has(nf.PlainMask, gnBitSQLFrom) && has(nf.PlainMask, gnBitSQLSysTable)))) ||
				(plainQuote && has(nf.PlainMask, gnBitSQLPred))
			if !plainSQL || nf.HexFolded || nf.NarrowedQuotes > 0 {
				return ghostBitsMatch{
					family: ClassSQLi, behavior: behSQL,
					flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
					start: nf.FirstOffset, end: nf.LastOffset, chain: "ghostbits_sqli",
				}, true
			}
		}
		winXSS := has(nf.Mask, gnBitXSSScriptMarkup) || (winHas('<') && has(nf.Mask, gnBitXSSActiveAttr))
		if winXSS {
			plainLT := (nf.TextWords &^ nf.ChangedWords) & (uint64(1) << (gnWordLT - 1)) != 0
			plainXSS := has(nf.PlainMask, gnBitXSSScriptMarkup) || (plainLT && has(nf.PlainMask, gnBitXSSActiveAttr))
			if !plainXSS || nf.OpCount > 0 || nf.HexFolded {
				return ghostBitsMatch{
					family: ClassXSS, behavior: behMarkup,
					flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
					start: nf.FirstOffset, end: nf.LastOffset, chain: "ghostbits_xss",
				}, true
			}
		}
		winCmdSep := winHas(';') || winHas('|') || winHas('`') || winHas('$') || winHas('&')
		if winCmdSep && ((nf.HasNarrowedSep && has(nf.Mask, gnBitCMDiTok)) || has(nf.ChangedMask, gnBitCMDiTok)) {
			return ghostBitsMatch{
				family: ClassCMDi, behavior: behCommand,
				flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
				start: nf.FirstOffset, end: nf.LastOffset, chain: "ghostbits_cmdi",
			}, true
		}
		if winHas('{') && has(nf.Mask, gnBitSSTIExprOpen) && has(nf.Mask, gnBitSSTITemp) {
			origSSTI := has(nf.PlainMask, gnBitSSTIExprOpen) && has(nf.PlainMask, gnBitSSTITemp)
			if !origSSTI || nf.OpCount > 0 || nf.HexFolded {
				return ghostBitsMatch{
					family: ClassSSTI, behavior: behTemplate,
					flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
					start: nf.FirstOffset, end: nf.LastOffset, chain: "ghostbits_ssti",
				}, true
			}
		}
		if winHas('<') && has(nf.Mask, gnBitXXELead) && has(nf.Mask, gnBitXXERef) && !has(nf.PlainMask, gnBitXXELead) {
			return ghostBitsMatch{
				family: ClassXXE, behavior: behXXE,
				flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
				start: nf.FirstOffset, end: nf.LastOffset, chain: "ghostbits_xxe",
			}, true
		}
		if has(nf.ChangedMask, gnBitSSRF) {
			return ghostBitsMatch{
				family: ClassSSRF, behavior: behSSRF,
				flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
				start: nf.FirstOffset, end: nf.LastOffset, chain: "ghostbits_ssrf",
			}, true
		}
	}

	// 5. Close-Proximity / Contiguous Ghost-Bit Syntax Cluster
	if serFlags == 0 && (nf.ClusterFlags&ragel.NarrowClusterPaired) != 0 {
		fam, beh := ClassSuspiciousObfusc, uint8(behTemplate)
		switch {
		case nf.ClusterFlags&ragel.NarrowClusterExpr != 0:
			fam, beh = ClassSSTI, behTemplate
		case nf.ClusterFlags&ragel.NarrowClusterAngle != 0:
			fam, beh = ClassXSS, behMarkup
		case nf.ClusterFlags&ragel.NarrowClusterSemiSlash != 0:
			fam, beh = ClassCMDi, behCommand
		case nf.ClusterFlags&ragel.NarrowClusterQuoteEq != 0:
			fam, beh = ClassSQLi, behSQL
		}
		return ghostBitsMatch{
			family: fam, behavior: beh,
			flags: extraFlags | HTTPGhostBitsProximityCluster | HTTPGhostBitsCastPayload,
			start: nf.FirstOffset, end: nf.LastOffset, chain: "ghostbits_proximity_cluster",
		}, true
	}

	return ghostBitsMatch{serialized: serFlags, serialState: serState}, false
}
