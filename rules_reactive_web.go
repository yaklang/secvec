package secvec

import "github.com/yaklang/minirehs/ragel"

type reactiveWebDataSpec struct {
	browserMask   [4]uint64
	nosqlMask     [4]uint64
	objTmplMask   [4]uint64
	structArgMask [4]uint64
	anyMask       [4]uint64
}

func reactiveOrMasks(dst *[4]uint64, src *[4]uint64) {
	dst[0] |= src[0]
	dst[1] |= src[1]
	dst[2] |= src[2]
	dst[3] |= src[3]
}

// reactiveMorphHasRule reports whether precompiled reactive rule id matched
// on the requested track of morph.
func reactiveMorphHasRule(morph *ragel.MorphemeSummary, tr ragel.TrackKind, id ragel.MorphemeRuleID) bool {
	if morph == nil {
		return false
	}
	if tr == ragel.TrackDecoded {
		return morph.HasNormRule(id)
	}
	return morph.HasRawRule(id)
}

// reactiveMorphHasAny reports whether any precompiled reactive rule in mask
// matched on the requested track of morph.
func reactiveMorphHasAny(morph *ragel.MorphemeSummary, tr ragel.TrackKind, mask *[4]uint64) bool {
	if morph == nil {
		return false
	}
	if tr == ragel.TrackDecoded {
		h := &morph.NormHits
		return ((h[0] & mask[0]) | (h[1] & mask[1]) | (h[2] & mask[2]) | (h[3] & mask[3])) != 0
	}
	h := &morph.RawHits
	return ((h[0] & mask[0]) | (h[1] & mask[1]) | (h[2] & mask[2]) | (h[3] & mask[3])) != 0
}

func registerReactiveWebData(b *ragel.Builder, s *embedRulesSpec) {
	w := &s.reactive.web

	// 1. Complete tracked JSON member keys from argumentMember (non-$ spellings).
	// Closed quoted JSON keys <= 48B without escapes hash their full inner text
	// (including '-' and '_') against vocabTab.
	clsStructArgKey := b.MorphemeClass("web_struct_arg_key",
		"__proto__", "constructor", "prototype",
		"role", "roles", "user_role", "account_role", "access_level",
		"admin", "isadmin", "is_admin",
		"action", "scope",
		"_method", "http_method", "x-http-method-override",
		"user", "username",
		"cmd", "command", "args", "arguments", "argv",
		"alg", "payload", "claims",
		"permissions", "permission",
		"content-length", "content_length",
		"scripts", "spec", "containers", "initcontainers",
		"securitycontext", "privileged", "allowprivilegeescalation",
		"capabilities", "add", "volumes", "hostpath", "path",
		"jsonrpc", "method", "op", "kid",
		"url", "uri", "endpoint", "artifact_uri", "callback",
		"run", "exec", "script", "shell", "sh", "inline", "entrypoint",
		"pre_hook", "post_hook", "preinstall", "install", "postinstall",
		"execstart", "execstartpre", "execstartpost", "execstop",
		"_id", "id", "uid", "user_id", "userid", "login", "email",
		"password", "passwd", "pwd", "pass", "secret", "token",
		"access_token", "api_key", "apikey", "credential",
		"tenant_id", "account_id", "auth",
		"privileges", "groups",
		"mapreduce", "map", "reduce", "init", "accumulate", "finalize", "body",
		"match_all", "wildcard", "where",
	)

	// 2. Quoted Mongo/JSON-query '$' operator keys ("$where", '$regex', etc.).
	clsMongoDollarQuoted := b.MorphemeClass("web_mongo_dollar_quoted",
		"$where", "$eval", "$accumulator", "$function", "$jsonschema", "$expr",
		"$unset", "$rename",
		"$size", "$ne", "$regex", "$mod", "$or", "$and",
		"$in", "$all", "$nin", "$not", "$nor", "$eq",
		"$gt", "$gte", "$lt", "$lte",
		"$push", "$addtoset", "$set", "$type", "$exists", "$elemmatch",
	)

	// 3. Unquoted Mongo operator identifier stems following '$'.
	clsMongoBareOp := b.MorphemeClass("web_mongo_bare_op",
		"where", "eval", "accumulator", "function", "jsonschema", "expr",
		"unset", "rename",
		"size", "ne", "regex", "mod", "or", "and",
		"in", "all", "nin", "not", "nor", "eq",
		"gt", "gte", "lt", "lte",
		"push", "addtoset", "set", "type", "exists", "elemmatch",
	)

	// 4. Server-side NoSQL / Redis / Lua / SSJS / CouchDB / GraphQL vocabulary.
	clsNoSQLWord := b.MorphemeClass("web_nosql_word",
		"eval", "evalsha", "script", "config", "flushall", "flushdb",
		"slaveof", "replicaof", "module", "keys", "redis", "loadstring",
		"function", "sleep",
		"_search", "_users", "_all_docs",
		"fragment", "__schema", "__type",
	)

	// 5. Object deserialization, polymorphic type discriminators, & SSTI gadget roots.
	clsObjTmplWord := b.MorphemeClass("web_obj_tmpl_word",
		"classloader", "prototype", "__proto__", "constructor", "phar",
		"__viewstate", "__eventvalidation", "enableviewstatemac", "machinekey",
		"@type", "@class", "$type",
		"binaryformatter", "serialize_handler", "php_session_upload_progress", "hessian",
		"ysoserial", "unicastref", "dgcimpl_stub", "remoteobjectinvocationhandler",
		"unserialize", "nd_func", "_$$nd_func$$_",
		"channelservices", "crossappdomaindelegate", "objectinputstream", "enabledefaulttyping",
		"xstream", "kryo", "readclassandobject", "setregistrationrequired", "marshal",
		"__lambda__", "keras", "onnx", "onnxruntime", "torch", "tokenizer_config",
		"antbuilder", "base64", "ognl", "validation", "trust_remote_code",
	)

	// 6. Smarty single-brace directive identifiers ('{' + ident).
	clsObjTmplSmarty := b.MorphemeClass("web_obj_tmpl_smarty",
		"math", "include", "if", "assign", "exec", "system", "passthru",
	)

	// 7. Browser script, DOM sink/source, runtime capability, & scheme vocabulary.
	clsBrowserIdent := b.MorphemeClass("web_browser_ident",
		"callback", "jsonp", "constructor",
		"const", "let", "var",
		"javascript", "vbscript", "data",
		"spawn", "spawnsync", "execfile", "execfilesync", "subprocess", "os", "child_process",
		"contextbridge", "window", "ipcmain", "chrome", "browser", "electron", "process", "require",
		"self", "globalthis", "top", "parent", "frames", "reflect", "object",
		"innerhtml", "outerhtml", "srcdoc", "location", "document",
		"alert", "confirm", "prompt", "eval", "function", "settimeout", "setinterval", "fetch", "import", "open",
		"appendto", "prependto", "insertbefore", "insertafter", "html", "insertadjacenthtml",
		"write", "writeln", "postmessage",
		"dompurify", "caches", "localstorage", "sessionstorage",
	)

	// 8. Browser inline/detached DOM event attribute identifiers.
	clsBrowserOnEvent := b.MorphemeClass("web_browser_on_event",
		"onload", "onerror", "onclick", "onmouseover", "onmouseenter",
		"onfocus", "onblur", "onsubmit", "onchange", "oninput",
		"onanimationstart", "ontoggle", "onmessage", "onpageshow", "onbeforetoggle",
	)

	// --- Structured Argument rules ---
	rStructKey := b.AddMorphemeRule("web_struct_arg_key",
		ragel.MorphStepClass(clsStructArgKey),
	)
	rMongoQuoted := b.AddMorphemeRule("web_mongo_dollar_quoted",
		ragel.MorphStepClass(clsMongoDollarQuoted),
	)
	rMongoUnquoted := b.AddMorphemeRule("web_mongo_dollar_unquoted",
		ragel.MorphStepIdentClass(clsMongoBareOp).Adjacent().Lookbehind(1, ragel.MorphLBPrevChEq, '$'),
	)
	rContentLenPhrase := reactiveAddPhraseRule(b, "web_struct_content_length", "content-length")
	rMethodOverridePhrase := reactiveAddPhraseRule(b, "web_struct_method_override", "x-http-method-override")

	reactiveSetRuleBit(&w.structArgMask, rStructKey)
	reactiveSetRuleBit(&w.structArgMask, rMongoQuoted)
	reactiveSetRuleBit(&w.structArgMask, rMongoUnquoted)
	reactiveSetRuleBit(&w.structArgMask, rContentLenPhrase)
	reactiveSetRuleBit(&w.structArgMask, rMethodOverridePhrase)

	// --- NoSQL Scalar rules ---
	rNoSQLWord := b.AddMorphemeRule("web_nosql_word",
		ragel.MorphStepClass(clsNoSQLWord),
	)
	rNoSQLThisDot := b.AddMorphemeRule("web_nosql_this_dot",
		ragel.MorphStepIdentWord(b.MorphemeWord("this")),
		ragel.MorphStepPunct('.'),
	)
	rNoSQLReturn := b.AddMorphemeRule("web_nosql_return_val",
		ragel.MorphStepIdentWord(b.MorphemeWord("return")),
		ragel.MorphStepFam((1<<ragel.MorphFamIdentifier)|(1<<ragel.MorphFamNumeric)),
	)
	rRedisResp := b.AddMorphemeRule("web_nosql_redis_resp",
		ragel.MorphStepPunct('*').AtFirst(),
		ragel.MorphStepFam(1<<ragel.MorphFamNumeric).Adjacent(),
	)
	rRedisSetQuote := b.AddMorphemeRule("web_nosql_redis_set",
		ragel.MorphStepIdentWord(b.MorphemeWord("set")).AtFirst(),
		ragel.MorphStepFam(1<<ragel.MorphFamQuoteString).WithGap(0, 0, 0),
	)
	rNoSQLQuoteFirst := b.AddMorphemeRule("web_nosql_quote_first",
		ragel.MorphStepFam(1<<ragel.MorphFamQuoteString).AtFirst(),
	)
	rNoSQLIdentAdjQuote := b.AddMorphemeRule("web_nosql_ident_adj_quote",
		ragel.MorphStepFam((1<<ragel.MorphFamIdentifier)|(1<<ragel.MorphFamNumeric)).AtFirst(),
		ragel.MorphStepFam(1<<ragel.MorphFamQuoteString).Adjacent(),
	)
	rNoSQLNumIdentAdjQuote := b.AddMorphemeRule("web_nosql_num_ident_adj_quote",
		ragel.MorphStepFam(1<<ragel.MorphFamNumeric).AtFirst(),
		ragel.MorphStepFam(1<<ragel.MorphFamIdentifier).Adjacent().Repeat(),
		ragel.MorphStepFam(1<<ragel.MorphFamQuoteString).Adjacent(),
	)
	rNoSQLStrCmpTaut := b.AddMorphemeRule("web_nosql_strcmp_taut",
		ragel.MorphStepPunct('|').LenBetween(2, 2),
		ragel.MorphStepFam(1<<ragel.MorphFamQuoteString),
		ragel.MorphStepOp(ragel.MorphOpEq),
		ragel.MorphStepFam(1<<ragel.MorphFamQuoteString).Lookbehind(2, ragel.MorphLBSameSymHash, 0),
	)

	reactiveSetRuleBit(&w.nosqlMask, rMongoQuoted)
	reactiveSetRuleBit(&w.nosqlMask, rMongoUnquoted)
	reactiveSetRuleBit(&w.nosqlMask, rNoSQLWord)
	reactiveSetRuleBit(&w.nosqlMask, rNoSQLThisDot)
	reactiveSetRuleBit(&w.nosqlMask, rNoSQLReturn)
	reactiveSetRuleBit(&w.nosqlMask, rRedisResp)
	reactiveSetRuleBit(&w.nosqlMask, rRedisSetQuote)
	reactiveSetRuleBit(&w.nosqlMask, rNoSQLQuoteFirst)
	reactiveSetRuleBit(&w.nosqlMask, rNoSQLIdentAdjQuote)
	reactiveSetRuleBit(&w.nosqlMask, rNoSQLNumIdentAdjQuote)
	reactiveSetRuleBit(&w.nosqlMask, rNoSQLStrCmpTaut)

	// --- Object / Template / Deserialization rules ---
	rObjTmplWord := b.AddMorphemeRule("web_obj_tmpl_word",
		ragel.MorphStepClass(clsObjTmplWord),
	)
	rObjTmplAtType := b.AddMorphemeRule("web_obj_tmpl_at_type",
		ragel.MorphStepIdentWord(b.MorphemeWord("type")).Adjacent().Lookbehind(1, ragel.MorphLBPrevChEq, '@'),
	)
	rObjTmplAtClass := b.AddMorphemeRule("web_obj_tmpl_at_class",
		ragel.MorphStepIdentWord(b.MorphemeWord("class")).Adjacent().Lookbehind(1, ragel.MorphLBPrevChEq, '@'),
	)
	rObjTmplAngleHash := b.AddMorphemeRule("web_obj_tmpl_angle_hash",
		ragel.MorphStepPunct('<'),
		ragel.MorphStepPunct('#').Adjacent(),
	)
	rObjTmplPctBrace := b.AddMorphemeRule("web_obj_tmpl_pct_brace",
		ragel.MorphStepPunct('%'),
		ragel.MorphStepPunct('{').Adjacent(),
	)
	rObjTmplSmarty := b.AddMorphemeRule("web_obj_tmpl_smarty_open",
		ragel.MorphStepPunct('{').AtFirst(),
		ragel.MorphStepIdentClass(clsObjTmplSmarty).Adjacent(),
	)
	rObjTmplDotExec := b.AddMorphemeRule("web_obj_tmpl_dot_execute",
		ragel.MorphStepIdentWord(b.MorphemeWord("execute")).AsCallee().Lookbehind(1, ragel.MorphLBPrevChEq, '.'),
	)
	rObjTmplSQLCall := b.AddMorphemeRule("web_obj_tmpl_sql_call",
		ragel.MorphStepIdentWord(b.MorphemeWord("call")).AtFirst(),
		ragel.MorphStepFam(1<<ragel.MorphFamIdentifier).AsCallee(),
	)
	rObjTmplJavaEnv := b.AddMorphemeRule("web_obj_tmpl_java_env",
		ragel.MorphStepIdentWord(b.MorphemeWord("java")).AtFirst(),
		ragel.MorphStepPunct(':').LenBetween(1, 1).Adjacent(),
	)
	rObjTmplPHPArray := b.AddMorphemeRule("web_obj_tmpl_php_array",
		ragel.MorphStepIdentWord(b.MorphemeWord("a")).AtFirst(),
		ragel.MorphStepPunct(':').LenBetween(1, 1).Adjacent(),
		ragel.MorphStepFam(1<<ragel.MorphFamNumeric).Adjacent(),
	)

	reactiveSetRuleBit(&w.objTmplMask, rMongoUnquoted)
	reactiveSetRuleBit(&w.objTmplMask, rObjTmplWord)
	reactiveSetRuleBit(&w.objTmplMask, rObjTmplAtType)
	reactiveSetRuleBit(&w.objTmplMask, rObjTmplAtClass)
	reactiveSetRuleBit(&w.objTmplMask, rObjTmplAngleHash)
	reactiveSetRuleBit(&w.objTmplMask, rObjTmplPctBrace)
	reactiveSetRuleBit(&w.objTmplMask, rObjTmplSmarty)
	reactiveSetRuleBit(&w.objTmplMask, rObjTmplDotExec)
	reactiveSetRuleBit(&w.objTmplMask, rObjTmplSQLCall)
	reactiveSetRuleBit(&w.objTmplMask, rObjTmplJavaEnv)
	reactiveSetRuleBit(&w.objTmplMask, rObjTmplPHPArray)

	// --- Browser Script & Markup rules ---
	rBrowserIdent := b.AddMorphemeRule("web_browser_ident",
		ragel.MorphStepIdentClass(clsBrowserIdent),
	)
	rBrowserTagOpen := b.AddMorphemeRule("web_browser_tag_open",
		ragel.MorphStepPunct('<'),
	)
	rBrowserOnEvent := b.AddMorphemeRule("web_browser_on_event",
		ragel.MorphStepIdentClass(clsBrowserOnEvent),
		ragel.MorphStepPunct('=').LenBetween(1, 1),
	)
	rBrowserJSScheme := b.AddMorphemeRule("web_browser_js_scheme",
		ragel.MorphStepIdentWord(b.MorphemeWord("javascript")),
		ragel.MorphStepPunct(':').LenBetween(1, 1),
	)
	rBrowserVBScheme := b.AddMorphemeRule("web_browser_vb_scheme",
		ragel.MorphStepIdentWord(b.MorphemeWord("vbscript")),
		ragel.MorphStepPunct(':').LenBetween(1, 1),
	)
	rBrowserDataScheme := b.AddMorphemeRule("web_browser_data_scheme",
		ragel.MorphStepIdentWord(b.MorphemeWord("data")),
		ragel.MorphStepPunct(':').LenBetween(1, 1),
	)

	reactiveSetRuleBit(&w.browserMask, rBrowserIdent)
	reactiveSetRuleBit(&w.browserMask, rBrowserTagOpen)
	reactiveSetRuleBit(&w.browserMask, rBrowserOnEvent)
	reactiveSetRuleBit(&w.browserMask, rBrowserJSScheme)
	reactiveSetRuleBit(&w.browserMask, rBrowserVBScheme)
	reactiveSetRuleBit(&w.browserMask, rBrowserDataScheme)

	reactiveOrMasks(&w.anyMask, &w.structArgMask)
	reactiveOrMasks(&w.anyMask, &w.nosqlMask)
	reactiveOrMasks(&w.anyMask, &w.objTmplMask)
	reactiveOrMasks(&w.anyMask, &w.browserMask)
}

func resolveReactiveWebSpec(spec *reactiveWebDataSpec) *reactiveWebDataSpec {
	if spec != nil {
		return spec
	}
	return &getRulesEngine().reactive.web
}

func validPresenceMask(b []byte, m *[4]uint64) *[4]uint64 {
	if m == nil || len(b) == 0 || (m[0]|m[1]|m[2]|m[3]) == 0 {
		return nil
	}
	return m
}

// canSkipStructuredArgument certifies in O(1) from precompiled reactive
// morpheme hits and the track byte mask that readStructuredArgument cannot
// match any tracked member key, array Content-Length tuple, or value-level
// embedded command/query/record production.
func canSkipStructuredArgument(b []byte, m *[4]uint64, morph *ragel.MorphemeSummary, tr ragel.TrackKind, spec *reactiveWebDataSpec) bool {
	if len(b) < 8 || len(b) > maxProofBytes || (b[0] != '{' && b[0] != '[') {
		return true
	}
	m = validPresenceMask(b, m)
	if morph == nil || morph.Status == 0 || morph.Status.HasOverflow() || m == nil || maskHas(m, '\\') || (m[2]|m[3]) != 0 {
		return false
	}
	spec = resolveReactiveWebSpec(spec)
	if reactiveMorphHasAny(morph, tr, &spec.structArgMask) {
		return false
	}
	// Array header tuple [[" content-length ", "-1"]] with padded whitespace inside quotes.
	if maskHas(m, '[') && maskHas(m, '-') && m[0]&(1<<' '|1<<'\t') != 0 {
		return false
	}
	// Value-level observations on ordinary (otherMember) keys inside an object:
	// - ';' (separatedStatus / quotedOperation)
	// - '\'' (json5SingleQuotedProof / mongoWhereBreakout)
	// - '\n', '\r' (requestRecordProof)
	// - '*', '?', '$' (redisCommandScalar / nosqlEndpointOrEmbeddedOp)
	if m[0]&(1<<';'|1<<'\''|1<<'\n'|1<<'\r'|1<<'*'|1<<'?'|1<<'$'|1<<'\v'|1<<'\f') != 0 {
		return false
	}
	// Unescaped SSJS constructor chain inside string value ("this.constructor.constructor(...)").
	if m[0]&(1<<'('|1<<')'|1<<'.') == (1<<'(' | 1<<')' | 1<<'.') {
		return false
	}
	if m[0]&(1<<' '|1<<'\t') != 0 {
		// Cyclic GraphQL fragments or Redis EVALSHA inside a long (>48B) string value.
		if morph.DotCount >= 3 {
			return false
		}
		if len(b) >= 24 && maskLetter(m, 'e') && maskLetter(m, 'v') && maskLetter(m, 'a') &&
			maskLetter(m, 'l') && maskLetter(m, 's') && maskLetter(m, 'h') {
			return false
		}
		// Whitespace-padded JSON key quotes (e.g. {" role ": ...}) require '"' adjacent to space;
		// preserve fallback whenever a tracked key's letters could hide inside space-padded quotes.
		if maskHas(m, ':') && hasPaddedJSONKeyQuote(b) {
			return false
		}
	}
	return true
}

func hasPaddedJSONKeyQuote(b []byte) bool {
	// Fast check for leading/trailing whitespace immediately inside a quoted key (" key": or "key ":).
	inStr := false
	padded := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c == '"' {
			if !inStr {
				inStr = true
				padded = i+1 < len(b) && trimWSLUT[b[i+1]]
			} else {
				inStr = false
				if padded || (i > 0 && trimWSLUT[b[i-1]]) {
					j := i + 1
					for j < len(b) && trimWSLUT[b[j]] {
						j++
					}
					if j < len(b) && b[j] == ':' {
						return true
					}
				}
			}
		}
	}
	return false
}

// reactiveIncompleteStatus marks morpheme statuses where reactive token scanning
// stopped early or encountered invalid/truncated encoding. Note that
// MorphemeStatusOverflowDepth and MorphemeStatusOverflowComposites only affect
// the 16-entry shift-reduce expression stack, whereas reactive Glushkov NFA rules
// execute across every token up to MorphemeStatusOverflowAtoms / OverflowBytes.
const reactiveIncompleteStatus = ragel.MorphemeStatusOverflowBytes |
	ragel.MorphemeStatusOverflowAtoms |
	ragel.MorphemeStatusInvalidEncoding |
	ragel.MorphemeStatusTruncated

// canSkipBrowserScalar certifies in O(1) from precompiled reactive morpheme
// hits that browserScalar(b) cannot match any HTML/SVG fragment or JS flow.
func canSkipBrowserScalar(b []byte, m *[4]uint64, morph *ragel.MorphemeSummary, tr ragel.TrackKind, spec *reactiveWebDataSpec) bool {
	if len(b) < 3 {
		return true
	}
	if b[0] != '<' && (len(b) < 9 || len(b) > 768) {
		return true
	}
	m = validPresenceMask(b, m)
	if m != nil && m[0]&(1<<'<'|1<<'('|1<<'=') == 0 {
		return true
	}
	if morph == nil || morph.Status == 0 || morph.Status&reactiveIncompleteStatus != 0 {
		return false
	}
	if morph.PairFlags&ragel.MorphPairTagOpen != 0 {
		return false
	}
	spec = resolveReactiveWebSpec(spec)
	return !reactiveMorphHasAny(morph, tr, &spec.browserMask)
}

// canSkipNoSQLScalar certifies in O(1) from precompiled reactive morpheme hits
// and byte presence mask that nosqlScalarMasked(b, m) cannot match.
func canSkipNoSQLScalar(b []byte, m *[4]uint64, morph *ragel.MorphemeSummary, tr ragel.TrackKind, spec *reactiveWebDataSpec) bool {
	b = trimScalar(b)
	if len(b) < 8 || len(b) > maxProofBytes {
		return true
	}
	m = validPresenceMask(b, m)
	if morph == nil || morph.Status == 0 || morph.Status&reactiveIncompleteStatus != 0 || (m != nil && maskHas(m, '\\')) {
		return false
	}
	if m == nil && findByte(b, '\\') >= 0 {
		return false
	}
	spec = resolveReactiveWebSpec(spec)
	return !reactiveMorphHasAny(morph, tr, &spec.nosqlMask)
}

// canSkipObjectTemplateScalar certifies in O(1) from precompiled reactive
// morpheme hits, structural pair flags, and prefix/escape gates that
// objectTemplateScalarProofMasked(b, m) cannot match.
func canSkipObjectTemplateScalar(b []byte, m *[4]uint64, morph *ragel.MorphemeSummary, tr ragel.TrackKind, spec *reactiveWebDataSpec) bool {
	b = trimScalar(b)
	if len(b) < 6 || len(b) > maxProofBytes {
		return true
	}
	if morph == nil || morph.Status == 0 || morph.Status&reactiveIncompleteStatus != 0 {
		return false
	}
	if b[0] == '#' || b[0] == '$' || b[0] == '@' || b[0] == '%' || b[0] >= 0x80 || (b[0] == '&' && b[1] == '#') {
		return false
	}
	m = validPresenceMask(b, m)
	if m != nil {
		if maskHas(m, '\\') {
			return false
		}
	} else if findByte(b, '\\') >= 0 {
		return false
	}
	c0 := b[0] | 32
	const pairNeeds = ragel.MorphPairDoubleBrace | ragel.MorphPairDollarBrace |
		ragel.MorphPairPercent00 | ragel.MorphPairSemiDashComment
	if morph.PairFlags&pairNeeds != 0 ||
		(morph.PairFlags&ragel.MorphPairTagOpen != 0 && (b[0] == '<' || c0 == 's')) {
		return false
	}
	switch {
	case c0 == 'g' && len(b) >= 16 && (b[1]|32) == 'a' && (b[2]|32) == 's' && (b[3]|32) == 'v':
		return false
	case c0 == 'p' && len(b) >= 12 && sliceHasPrefixASCII(b, "phar://"):
		return false
	case c0 == 'y' && len(b) >= 24 && (b[1]|32) == 'w':
		return false
	case c0 == 'o' && len(b) >= 16 && b[1] == '%':
		return false
	case b[0] == '{' && b[len(b)-1] == '}' &&
		(m == nil || (maskHas(m, '"') && maskLetter(m, 'g') && maskLetter(m, 'a') && maskLetter(m, 's') && maskLetter(m, 'v'))):
		return false
	}
	spec = resolveReactiveWebSpec(spec)
	return !reactiveMorphHasAny(morph, tr, &spec.objTmplMask)
}

// StructuredArgumentReactive evaluates structuredArgument(b) gated by the
// precompiled single-pass reactive morpheme summary when available.
func StructuredArgumentReactive(b []byte, m *[4]uint64, morph *ragel.MorphemeSummary, tr ragel.TrackKind, spec *reactiveWebDataSpec) scalarProof {
	if canSkipStructuredArgument(b, m, morph, tr, spec) {
		return scalarProof{}
	}
	return structuredArgument(b)
}

// AnalyzeArgumentReactive evaluates analyzeArgument(b) gated by the
// precompiled single-pass reactive morpheme summary when available.
func AnalyzeArgumentReactive(b []byte, m *[4]uint64, morph *ragel.MorphemeSummary, tr ragel.TrackKind, spec *reactiveWebDataSpec) (scalarProof, bool) {
	if canSkipStructuredArgument(b, m, morph, tr, spec) {
		return scalarProof{}, false
	}
	return analyzeArgument(b)
}

// BrowserScalarReactive evaluates browserScalar(b) gated by the precompiled
// single-pass reactive morpheme summary when available.
func BrowserScalarReactive(b []byte, m *[4]uint64, morph *ragel.MorphemeSummary, tr ragel.TrackKind, spec *reactiveWebDataSpec) string {
	if canSkipBrowserScalar(b, m, morph, tr, spec) {
		return ""
	}
	return browserScalar(b)
}

// NoSQLScalarReactive evaluates nosqlScalarMasked(b, m) gated by the
// precompiled single-pass reactive morpheme summary when available.
func NoSQLScalarReactive(b []byte, m *[4]uint64, morph *ragel.MorphemeSummary, tr ragel.TrackKind, spec *reactiveWebDataSpec) scalarProof {
	return literalEvidence{}.noSQLScalarReactive(b, m, morph, tr, spec)
}

func (f literalEvidence) noSQLScalarReactive(b []byte, m *[4]uint64, morph *ragel.MorphemeSummary, tr ragel.TrackKind, spec *reactiveWebDataSpec) scalarProof {
	m = validPresenceMask(b, m)
	if canSkipNoSQLScalar(b, m, morph, tr, spec) {
		return scalarProof{}
	}
	return f.nosqlScalarMasked(b, m)
}

// ObjectTemplateScalarReactive evaluates objectTemplateScalarProofMasked(b, m)
// gated by the precompiled single-pass reactive morpheme summary when available.
func ObjectTemplateScalarReactive(b []byte, m *[4]uint64, morph *ragel.MorphemeSummary, tr ragel.TrackKind, spec *reactiveWebDataSpec) scalarProof {
	return literalEvidence{}.objectTemplateReactive(b, m, morph, tr, spec)
}

func (facts literalEvidence) objectTemplateReactive(b []byte, m *[4]uint64, morph *ragel.MorphemeSummary, tr ragel.TrackKind, spec *reactiveWebDataSpec) scalarProof {
	m = validPresenceMask(b, m)
	if canSkipObjectTemplateScalar(b, m, morph, tr, spec) {
		return scalarProof{}
	}
	return facts.objectTemplate(b, m)
}
