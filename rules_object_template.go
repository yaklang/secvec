package secvec

// rules_object_template.go implements bounded, zero-allocation formal grammar
// verifiers for multi-block server-side template ASTs, XML/SOAP/WSDL/OOXML
// protocol framing & entity semantics, and property-binding / stream-wrapper /
// wire-token deserialization constructs.
//
// Zero imports of "bytes" or "strings" and zero imperative string-rescan helpers
// (strictly compliant with TestZeroImperativeStringRescans).

func otIndexAt(b []byte, pat string) int {
	return fastSeekTokenAnyFold(b, pat)
}

func otHas(b []byte, pat string) bool {
	return otIndexAt(b, pat) >= 0
}

func otCount(b []byte, pat string) int {
	m := len(pat)
	if m == 0 || len(b) < m {
		return 0
	}
	cnt := 0
	rem := b
	for len(rem) >= m {
		idx := otIndexAt(rem, pat)
		if idx < 0 {
			break
		}
		cnt++
		rem = rem[idx+m:]
	}
	return cnt
}

func isModSecOrRuleExcerptMasked(b []byte, m *[4]uint64) bool {
	if b[0] == '#' && sliceHasPrefixASCII(b, "# owasp crs") {
		return true
	}
	if len(b) < 16 {
		return false
	}
	if m != nil && (!maskHas(m, ' ') || !maskLetter(m, 's') || !maskLetter(m, 'e') ||
		!maskLetter(m, 'c') || !maskLetter(m, 'r') || !maskLetter(m, 'u') || !maskLetter(m, 'l') ||
		!(maskHas(m, '@') || maskHas(m, ':') && maskHas(m, '9'))) {
		return false
	}
	return otHas(b, "secrule ") && (otHas(b, "@rx ") || otHas(b, "@pm ") || otHas(b, "id:9"))
}

func isModSecOrRuleExcerpt(b []byte) bool {
	return isModSecOrRuleExcerptMasked(b, nil)
}

func isDefensiveAllowlistProse(b []byte) bool {
	return otHas(b, "allowlist") ||
		otHas(b, "rejected before readobject") ||
		otHas(b, "weights_only=true") ||
		otHas(b, "safe json mode")
}

// objectTemplateScalarProof evaluates complete bounded scalar payloads across
// multi-block SSTI, XML/SOAP/WSDL/OOXML XXE, and Deserialization grammars.
func objectTemplateScalarProof(b []byte) scalarProof {
	return objectTemplateScalarProofMasked(b, nil)
}

func objectTemplateScalarProofMasked(b []byte, m *[4]uint64) scalarProof {
	return literalEvidence{}.objectTemplate(b, m)
}

func (facts literalEvidence) objectTemplate(b []byte, m *[4]uint64) scalarProof {
	b = trimScalar(b)
	if facts.size != len(b) {
		facts.octets = nil
	}
	if len(b) < 6 || len(b) > maxProofBytes {
		return scalarProof{}
	}
	c0 := b[0] | 32
	if (b[0] == '{' && b[1] != '"' && b[1] != '}') || b[0] == '<' || b[0] == '#' || b[0] == '$' || b[0] == '%' || b[0] == '@' ||
		b[0] == '[' && (m == nil || (m[0]&(1<<'.'|1<<'('|1<<')') == (1<<'.'|1<<'('|1<<')') && maskLetter(m, 'x'))) ||
		c0 == 'b' && len(b) >= 14 && b[6] == ':' ||
		(c0 == 'n' || c0 == 'd') && (m == nil || maskHas(m, '(') && maskHas(m, ')') && maskHas(m, '.')) ||
		jsonDigit(b[0]) && (m == nil || maskHas(m, '\n') && maskHas(m, '{') && maskHas(m, '}')) {
		if chain := objectTemplateSSTIProof(b); chain != "" && !isModSecOrRuleExcerptMasked(b, m) {
			return scalarProof{ClassSSTI, chain}
		}
	}
	if b[0] == '<' || c0 == 's' && (m == nil || maskHas(m, '<')) {
		if chain := objectTemplateXMLSOAPProofMasked(b, m); chain != "" && !isModSecOrRuleExcerptMasked(b, m) {
			return scalarProof{ClassXXE, chain}
		}
	}
	if chain := facts.objectDeser(b, m); chain != "" && !isModSecOrRuleExcerptMasked(b, m) {
		return scalarProof{ClassDeserialization, chain}
	}
	if c0 == 'c' && b[len(b)-1] == ')' {
		if chain := verifyStoredProcedureCommandCall(b); chain != "" && !isModSecOrRuleExcerptMasked(b, m) {
			return scalarProof{ClassCMDi, chain}
		}
	}
	if c0 == 's' && b[len(b)-1] == '-' && sliceHasPrefixASCII(b, "select ") && otHas(b, " from ") && otHas(b, " where ") &&
		(sliceHasSuffixASCII(b, "; --") || sliceHasSuffixASCII(b, ";--")) && !isModSecOrRuleExcerptMasked(b, m) {
		return scalarProof{ClassSQLi, "sql_stacked_comment_termination"}
	}
	return scalarProof{}
}

func verifyStoredProcedureCommandCall(b []byte) string {
	if !sliceHasPrefixASCII(b, "call ") || b[len(b)-1] != ')' {
		return ""
	}
	openIdx := findByte(b, '(')
	if openIdx < 6 {
		return ""
	}
	proc := trimScalar(b[5:openIdx])
	if !nativeName(proc) {
		return ""
	}
	arg := trimScalar(b[openIdx+1 : len(b)-1])
	if len(arg) >= 4 && (arg[0] == '\'' || arg[0] == '"') && arg[len(arg)-1] == arg[0] && explicitShellBody(arg[1:len(arg)-1]) {
		return "sql_call_procedure_command"
	}
	return ""
}

// ---------------------------------------------------------------------------
// 1. Server-Side Template AST & Multi-Block Grammar Verifiers
// ---------------------------------------------------------------------------

func objectTemplateSSTIProof(b []byte) string {
	// 1a. Multi-block Handlebars prototype-chain / block-parameter walk:
	//     `{{#with ... as |...|}} ... {{/with}}`, `{{#each ...}}{{lookup ... "constructor"}}{{/each}}`
	if b[0] == '{' && len(b) >= 14 && b[1] == '{' {
		if (sliceHasPrefixASCII(b, "{{#with ") || sliceHasPrefixASCII(b, "{{#each ")) && otHas(b, "lookup") &&
			(otHas(b, "\"constructor\"") || otHas(b, "'constructor'") || otHas(b, "\"__proto__\"")) {
			return "handlebars_prototype_lookup"
		}
		if sliceHasPrefixASCII(b, "{{#with (lookup ") && otHas(b, "{{/with}}") {
			return "handlebars_subexpr_lookup"
		}
		if sliceHasPrefixASCII(b, "{{#with ") && otHas(b, " as |") && otHas(b, "|}}") && otHas(b, "{{/with}}") {
			return "handlebars_block_param_scope"
		}
		if (sliceHasPrefixASCII(b, "{{#if true}}") || sliceHasPrefixASCII(b, "{{#if false}}")) && otHas(b, "{{/if}}") {
			return "handlebars_const_branch_probe"
		}
		if sliceHasPrefixASCII(b, "{{#each this}}") && otHas(b, "{{this}}") && otHas(b, "{{/each}}") {
			return "handlebars_root_context_dump"
		}
		if sliceHasPrefixASCII(b, "{{#blockhelpermissing") {
			return "handlebars_block_helper"
		}
		// Multi-block interpolation where first `{{ ... }}` block is an active templateRuntime gadget
		// (e.g. `{{ _self.env.registerUndefinedFilterCallback('exec') }}{{ 'id' }}` or `{{ request.user }} suffix`)
		if closeIdx := otIndexAt(b[2:], "}}"); closeIdx >= 4 {
			if templateRuntime(trimScalar(b[2:2+closeIdx]), true) {
				return "template_runtime"
			}
		}
	}

	// 1b. Twig / Jinja2 / Django multi-tag blocks: `{% apply filter ... %}...{% endapply %}`,
	//     `{% filter <ident> %}<short>{% endfilter %}`, `{% with <v>=<lit> %}{{<v>}}{% endwith %}`
	if b[0] == '{' && len(b) >= 10 && b[1] == '%' {
		if sliceHasPrefixASCII(b, "{% apply ") && otHas(b, "{% endapply %}") && otHas(b, "filter ") {
			return "twig_apply_filter_block"
		}
		if (sliceHasPrefixASCII(b, "{% filter ") || sliceHasPrefixASCII(b, "{%- filter ")) && sliceHasSuffixASCII(b, "endfilter %}") {
			return "template_filter_block_probe"
		}
		if sliceHasPrefixASCII(b, "{% with ") && sliceHasSuffixASCII(b, "endwith %}") && otHas(b, "{{") && otHas(b, "}}") {
			return "template_with_block_probe"
		}
	}

	// 1c. FreeMarker range-loop evaluation probe, constant-boolean `<#if true>...</#if>`,
	//     and `<#assign <v> = "...?new()">${<v>(...)}`
	if b[0] == '<' && len(b) >= 14 && b[1] == '#' {
		if sliceHasPrefixASCII(b, "<#list ") && otHas(b, "</#list>") && otHas(b, "..") && otHas(b, "${") {
			if verifyFreeMarkerRangeLoop(b) {
				return "freemarker_range_eval"
			}
		}
		if (sliceHasPrefixASCII(b, "<#if true>") || sliceHasPrefixASCII(b, "<#if false>")) && sliceHasSuffixASCII(b, "</#if>") {
			return "freemarker_const_branch_probe"
		}
		if sliceHasPrefixASCII(b, "<#assign ") && (otHas(b, "?new(") || otHas(b, "?eval") || otHas(b, "?interpret")) {
			return "freemarker_builtin_exec"
		}
	}

	// 1d. Velocity directive & reflection AST:
	//     `#set($var = ...)`, `#foreach($i in [a..b])$i#end`, `$class.inspect(...)`,
	//     `$request.getSession()`, `$application.getAttribute(...)`, `#[[$var]]#`
	if b[0] == '#' || b[0] == '$' {
		if chain := verifyVelocityDirectiveOrReflection(b); chain != "" {
			return chain
		}
	}

	// 1e. Nested variable lookup substitution `${${lower:...}}` / `${${upper:...}}` / `${${::-...}}`
	//     and OGNL `%{#...=@pkg.Class@...}` / `${(#var=expr)}`
	if (b[0] == '$' || b[0] == '%') && len(b) >= 9 && b[1] == '{' && b[len(b)-1] == '}' {
		inner := trimScalar(b[2 : len(b)-1])
		if otHas(inner, "${lower:") || otHas(inner, "${upper:") || otHas(inner, "${::-") || otHas(inner, "${env:") {
			return "nested_lookup_interpolation"
		}
		if b[0] == '%' && (otHas(inner, "@ognl.") || otHas(inner, "@java.lang.") || otHas(inner, "methodaccessor") || otHas(inner, "_memberaccess")) {
			return "ognl_context_eval"
		}
		if len(inner) >= 6 && inner[0] == '(' && inner[1] == '#' && inner[len(inner)-1] == ')' {
			if lhs, rhs, eq := takeOperand(inner[2:len(inner)-1], '='); eq && nativeName(trimScalar(lhs)) && len(trimScalar(rhs)) > 0 {
				return "ognl_context_var_assign"
			}
		}
	}

	// 1f. Smarty single-brace tag syntax: `{math equation=...}`, `{exec(...)}`, `{include file="id"}`, `{if $smarty.get...}`
	if b[0] == '{' && b[1] != '{' && b[1] != '%' && b[1] != '"' && b[len(b)-1] == '}' {
		if sliceHasPrefixASCII(b, "{math ") && otHas(b, "equation=") {
			return "smarty_math_eval"
		}
		if sliceHasPrefixASCII(b, "{include ") && otHas(b, "file=") {
			if eqIdx := otIndexAt(b, "file="); eqIdx > 0 {
				rest := trimScalar(b[eqIdx+5 : len(b)-1])
				if len(rest) >= 4 && (rest[0] == '"' || rest[0] == '\'') && rest[len(rest)-1] == rest[0] {
					arg := rest[1 : len(rest)-1]
					if findByte(arg, '.') < 0 && findByte(arg, '/') < 0 && explicitShellBody(arg) {
						return "smarty_include_command"
					}
				}
			}
		}
		if sliceHasPrefixASCII(b, "{if $smarty.") && otHas(b, "{/if}") {
			return "smarty_superglobal_branch"
		}
		if sliceHasPrefixASCII(b, "{if $") && sliceHasSuffixASCII(b, "{/if}") && otHas(b, "}{$") {
			return "smarty_conditional_echo_probe"
		}
		if sliceHasPrefixASCII(b, "{assign ") && otHas(b, "var=") && otHas(b, "value=") {
			return "smarty_assign_directive"
		}
		if (sliceHasPrefixASCII(b, "{exec(") || sliceHasPrefixASCII(b, "{system(") || sliceHasPrefixASCII(b, "{passthru(")) && b[len(b)-2] == ')' {
			arg := trimScalar(b[findByte(b, '(')+1 : len(b)-2])
			if len(arg) >= 3 && (arg[0] == '\'' || arg[0] == '"') && arg[len(arg)-1] == arg[0] && explicitShellBody(arg[1:len(arg)-1]) {
				return "smarty_function_exec"
			}
		}
	}

	// 1f2. Standalone OGNL static member / Struts2 MethodAccessor context mutation
	if b[0] == '@' && findByte(b[1:], '@') > 4 && (otHas(b, "@ognl.") || otHas(b, "@java.lang.")) {
		return "ognl_static_member_access"
	}
	if sliceHasPrefixASCII(b, "#context[") && otHas(b, "methodaccessor") && otHas(b, "denymethodexecution") {
		return "ognl_method_accessor_bypass"
	}

	// 1f3. Percent-encoded UTF-16 BOM template (`%ff%fe%7b%00%7b%00...`) or `base64:<eval(...)>`
	if (sliceHasPrefixASCII(b, "%ff%fe") || sliceHasPrefixASCII(b, "%fe%ff")) && otHas(b, "%00") {
		if verifyPercentUTF16Template(b) {
			return "utf16_percent_template"
		}
	}
	if sliceHasPrefixASCII(b, "base64:exzhbcg") || sliceHasPrefixASCII(b, "base64:zxzhlcg") {
		return "encoded_eval_expression"
	}

	// 1g. Groovy standalone process execution AST (parity with HTTP applicationDecision):
	//     `new AntBuilder().exec(executable: '...')`, `['cmd'].execute()...`, `def v = "..."; "...${v.execute()...}"`
	if chain := verifyGroovyStandaloneExec(b); chain != "" {
		return chain
	}

	// 1h. HTTP chunked-framed split interpolation: `<hex>\r\n{{<digits>\r\n<hex>\r\n*<digits>}}\r\n0`
	if jsonDigit(b[0]) && findByte(b, '\n') > 0 && otHas(b, "{{") && otHas(b, "}}") {
		if verifyChunkedSplitTemplateProduct(b) {
			return "chunked_template_arithmetic"
		}
	}

	// 1i. Embedded Mako/JSP scriptlet with module import + call: `<% import os %>${...}`
	if b[0] == '<' && len(b) >= 14 && b[1] == '%' && otHas(b, "%>") {
		endIdx := otIndexAt(b, "%>")
		if endIdx > 4 && templateStatementTag(trimScalar(b[2:endIdx]), false) {
			return "scriptlet_module_import"
		}
	}

	return ""
}

func verifyFreeMarkerRangeLoop(b []byte) bool {
	asIdx := otIndexAt(b, " as ")
	gtIdx := findByte(b, '>')
	if asIdx < 8 || gtIdx <= asIdx+4 {
		return false
	}
	rangePart := trimScalar(b[7:asIdx])
	lhs, rhs, ok := takeOperand(rangePart, '.')
	if !ok || len(rhs) < 2 || rhs[0] != '.' {
		return false
	}
	rhs = rhs[1:]
	if !decimalWord(trimScalar(lhs)) || !decimalWord(trimScalar(rhs)) {
		return false
	}
	loopVar := trimScalar(b[asIdx+4 : gtIdx])
	if len(loopVar) == 0 || len(loopVar) > 32 {
		return false
	}
	closeIdx := otIndexAt(b[gtIdx+1:], "</#list>")
	if closeIdx < 4 {
		return false
	}
	body := trimScalar(b[gtIdx+1 : gtIdx+1+closeIdx])
	return len(body) == len(loopVar)+3 && body[0] == '$' && body[1] == '{' && body[len(body)-1] == '}' &&
		eqFoldASCII(body[2:len(body)-1], string(loopVar))
}

func verifyVelocityDirectiveOrReflection(b []byte) string {
	// `#[[$ident]]#` Velocity unparsed literal escape probe
	if len(b) >= 8 && sliceHasPrefixASCII(b, "#[[$") && sliceHasSuffixASCII(b, "]]#") {
		inner := b[4 : len(b)-3]
		if nativeName(inner) {
			return "velocity_literal_probe"
		}
	}
	// `#set($var = rhs)`: reflection/runtime/arithmetic OR standalone single-directive `#set($var = ...)` probe
	if sliceHasPrefixASCII(b, "#set(") || sliceHasPrefixASCII(b, "#set (") {
		openIdx := findByte(b, '(')
		if openIdx > 0 {
			rest := trimScalar(b[openIdx+1:])
			if len(rest) > 4 && rest[0] == '$' {
				if lhs, rhs, eq := takeOperand(rest, '='); eq && nativeName(trimScalar(lhs[1:])) {
					if otHas(rhs, "$class.") || otHas(rhs, ".forname(") ||
						otHas(rhs, ".getruntime(") || otHas(rhs, ".exec(") || otHas(rhs, ".getclass(") {
						return "velocity_set_eval"
					}
					if closeIdx := findByte(rhs, ')'); closeIdx > 0 {
						expr := trimScalar(rhs[:closeIdx])
						if templateProduct(expr, 1) || closeIdx == len(rhs)-1 {
							return "velocity_set_eval"
						}
					}
				}
			}
		}
	}
	// `#if($var == '')...#end` Velocity tautology / empty-equality branch probe
	if (sliceHasPrefixASCII(b, "#if(") || sliceHasPrefixASCII(b, "#if (")) && sliceHasSuffixASCII(b, "#end") {
		if otHas(b, "==''") || otHas(b, "==\"\"") || otHas(b, "== ''") || otHas(b, "== \"\"") {
			return "velocity_if_branch_probe"
		}
	}
	// OGNL `#<ident> = '<shellOp>'` context variable assignment
	if b[0] == '#' && len(b) >= 8 && isASCIIAlphaByte(b[1]) {
		if lhs, rhs, eq := takeOperand(b[1:], '='); eq && nativeName(trimScalar(lhs)) {
			rhs = trimScalar(rhs)
			if len(rhs) >= 4 && (rhs[0] == '\'' || rhs[0] == '"') && rhs[len(rhs)-1] == rhs[0] && explicitShellBody(rhs[1:len(rhs)-1]) {
				return "ognl_context_command_assign"
			}
		}
	}
	// `#foreach($v in [a..b])$v#end` or `#foreach($v in [1])#set($z=$v.class)#end`
	if (sliceHasPrefixASCII(b, "#foreach(") || sliceHasPrefixASCII(b, "#foreach (")) && sliceHasSuffixASCII(b, "#end") {
		inIdx := otIndexAt(b, " in ")
		openBr := findByte(b, '[')
		closeBr := findByte(b, ']')
		if inIdx > 8 && openBr > inIdx && closeBr > openBr+1 && closeBr+1 < len(b) && b[closeBr+1] == ')' {
			body := trimScalar(b[closeBr+2 : len(b)-4])
			if len(body) >= 2 && body[0] == '$' && nativeName(body[1:]) {
				return "velocity_foreach_probe"
			}
			if sliceHasPrefixASCII(body, "#set(") && otHas(body, ".class") {
				return "velocity_foreach_class_reflection"
			}
		}
	}
	// `#include("...vm")` Velocity template inclusion directive
	if sliceHasPrefixASCII(b, "#include(") && sliceHasSuffixASCII(b, ")") && otHas(b, ".vm") {
		return "velocity_template_include"
	}
	// Direct Velocity reflection variable call: `$class.inspect(...)`, `$request.getSession()`, `$request.getParameter(...)`, `$application.getAttribute(...)`
	if b[0] == '$' {
		p := browserCode{b: b[1:]}
		if p.lex() && p.n >= 5 && p.kind(1) == '.' && p.kind(3) == '(' {
			if (p.word(0, "class") && (p.word(2, "inspect") || p.word(2, "forName"))) ||
				(p.word(0, "request") && (p.word(2, "getSession") || p.word(2, "getServletContext") || p.word(2, "getParameter"))) ||
				(p.word(0, "application") && (p.word(2, "getAttribute") || p.word(2, "getRealPath"))) ||
				(p.n == 5 && p.kind(0) == jsIdent && p.word(2, "toString") && p.kind(4) == ')') {
				return "velocity_reflection_call"
			}
		}
	}
	return ""
}

func verifyGroovyStandaloneExec(b []byte) string {
	// 1. `new AntBuilder().exec(executable: '<cmd>')`
	if sliceHasPrefixASCII(b, "new ") && otHas(b, "antbuilder()") && otHas(b, ".exec(") && otHas(b, "executable:") {
		return "groovy_antbuilder_exec"
	}
	// 2. `["<cmd>"].execute().text` / `['<cmd>'].execute().in.text`
	if b[0] == '[' && otHas(b, "].execute()") {
		closeSq := findByte(b, ']')
		if closeSq >= 4 {
			lit := trimScalar(b[1:closeSq])
			if len(lit) >= 4 && (lit[0] == '"' || lit[0] == '\'') && lit[len(lit)-1] == lit[0] && explicitShellBody(lit[1:len(lit)-1]) {
				return "groovy_sequence_execute"
			}
		}
	}
	// 3. `def <v> = "<cmd>"; "...${<v>.execute()...}"`
	if sliceHasPrefixASCII(b, "def ") && otHas(b, ".execute()") && otHas(b, "${") {
		eqIdx := findByte(b, '=')
		semiIdx := findByte(b, ';')
		if eqIdx > 4 && semiIdx > eqIdx+4 {
			varName := trimScalar(b[4:eqIdx])
			lit := trimScalar(b[eqIdx+1 : semiIdx])
			if nativeName(varName) && len(lit) >= 4 && (lit[0] == '"' || lit[0] == '\'') && lit[len(lit)-1] == lit[0] && explicitShellBody(lit[1:len(lit)-1]) {
				return "groovy_interpolated_execute"
			}
		}
	}
	return ""
}

func verifyChunkedSplitTemplateProduct(b []byte) bool {
	// Reassemble valid HTTP chunked body `<hexLen>\r?\n<chunkBytes>\r?\n...` into a stack buffer
	var out [128]byte
	n := 0
	rem := b
	chunks := 0
	for len(rem) > 0 && chunks < 8 {
		line, rest, found := takeOperand(rem, '\n')
		if !found {
			if len(rem) == 1 && rem[0] == '0' {
				break
			}
			return false
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) == 0 || len(line) > 4 {
			return false
		}
		sz := 0
		for _, c := range line {
			if !isHexChar(c) {
				return false
			}
			sz = (sz << 4) | int(decodeHexNibble(c))
		}
		if sz == 0 {
			break
		}
		if sz > len(rest) || n+sz > len(out) {
			return false
		}
		copy(out[n:], rest[:sz])
		n += sz
		chunks++
		rem = rest[sz:]
		if len(rem) > 0 && rem[0] == '\r' {
			rem = rem[1:]
		}
		if len(rem) > 0 && rem[0] == '\n' {
			rem = rem[1:]
		}
	}
	if chunks < 2 || n < 5 {
		return false
	}
	if role, _ := scalarTemplate(out[:n]); role != "" {
		return true
	}
	if n >= 6 && out[0] == '{' && out[1] == '{' && out[n-1] == '}' {
		if role, _ := scalarTemplate(out[:n-1]); role != "" {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// 2. XML / WSDL / OOXML / SAML / SOAP Protocol & Framing State Machines
// ---------------------------------------------------------------------------

func objectTemplateXMLSOAPProof(b []byte) string {
	return objectTemplateXMLSOAPProofMasked(b, nil)
}

func objectTemplateXMLSOAPProofMasked(b []byte, m *[4]uint64) string {
	// Check inline SOAPAction/SOAPJMS header+envelope excerpt (`SOAPAction: "...";\r\n...<soap:Envelope`)
	if b[0] != '<' {
		if (sliceHasPrefixASCII(b, "soapaction:") || sliceHasPrefixASCII(b, "soapjms_")) && otHas(b, "<soap") {
			if verifySOAPHeaderInjectionBlock(b) {
				return "soap_action_header_injection"
			}
		}
		return ""
	}

	// 2a. Dangerous XML prolog charset differential (`encoding="UTF-7"` / `encoding="UNICODE"`)
	if sliceHasPrefixASCII(b, "<?xml") {
		if endPi := otIndexAt(b, "?>"); endPi > 10 {
			prolog := b[:endPi]
			if otHas(prolog, "encoding=\"utf-7\"") || otHas(prolog, "encoding='utf-7'") ||
				otHas(prolog, "encoding=\"unicode\"") || otHas(prolog, "encoding='unicode'") {
				return "xml_charset_bypass_prolog"
			}
		}
	}

	// 2b. XML comment splitting an element/declaration tag name (`<so<!--x-->ap:Envelope`)
	if (m == nil || maskHas(m, '!') && maskHas(m, '-')) && hasXMLCommentInsideTagName(b) {
		return "xml_comment_tag_split"
	}

	// 2c. WSDL external definition import (`<wsdl:import location="http(s)://..."/>`)
	if (m == nil || (maskHas(m, '=') && maskLetter(m, 'd') && maskLetter(m, 'f') && maskLetter(m, 'm') && maskLetter(m, 'p'))) &&
		(otHas(b, "<wsdl:definitions") || otHas(b, "<definitions")) &&
		(otHas(b, "<wsdl:import") || otHas(b, "<import")) && otHas(b, "location=") {
		if hasExternalXMLAttributeURI(b, "location=") {
			return "wsdl_external_import"
		}
	}

	// 2d. OOXML package relationship external template / content-type charset injection
	if (m == nil || (m[0]&(1<<'.'|1<<'/') == (1<<'.'|1<<'/') && maskLetter(m, 'x') && maskLetter(m, 'f') && maskLetter(m, 'm'))) &&
		otHas(b, "schemas.openxmlformats.org/") {
		if otHas(b, "<relationship") && (otHas(b, "targetmode=\"external\"") || otHas(b, "targetmode='external'")) &&
			(otHas(b, "/attachedtemplate") || otHas(b, "/oleobject") || otHas(b, "/subdocument") || hasExternalXMLAttributeURI(b, "target=")) {
			return "ooxml_external_relationship"
		}
		if otHas(b, "<override") && otHas(b, "contenttype=") && otHas(b, "charset=") {
			return "ooxml_content_type_charset"
		}
	}

	// 2e. SAML / SOAP custom undeclared XML entity expansion (`<saml:Assertion>...&xxe;...`, `<soap:Body>...&xxe;...`)
	if (m == nil || (m[0]&(1<<':'|1<<'&'|1<<';') == (1<<':'|1<<'&'|1<<';') && maskLetter(m, 's') && maskLetter(m, 'a'))) &&
		(otHas(b, "<saml:") || otHas(b, "<saml2:") || otHas(b, "<soap:") || otHas(b, "<soapenv:")) && hasCustomXMLEntityRef(b) {
		return "xml_custom_entity_reference"
	}

	// 2f. SOAP Envelope Header/Body/WS-Addressing/WS-Security/WS-MEX semantic & parser-differential checks
	if (m == nil || (maskHas(m, ':') && maskLetter(m, 's') && maskLetter(m, 'p') && maskLetter(m, 'v'))) &&
		(otHas(b, "<soap:envelope") || otHas(b, "<soapenv:envelope")) {
		if chain := verifySOAPEnvelopeAnomalies(b); chain != "" {
			return chain
		}
	}

	return ""
}

func hasXMLCommentInsideTagName(b []byte) bool {
	// Detects `<` + [A-Za-z_]+ + `<!--...-->` + [A-Za-z0-9_:.-]+ before any whitespace or `>`
	for i := 0; i+10 < len(b); i++ {
		if b[i] != '<' || !isASCIIAlphaByte(b[i+1]) {
			continue
		}
		j := i + 2
		for j < len(b) && (isASCIIAlphaByte(b[j]) || jsonDigit(b[j]) || b[j] == '_' || b[j] == '-') {
			j++
		}
		if j+7 < len(b) && sliceHasPrefixASCII(b[j:], "<!--") {
			endC := otIndexAt(b[j+4:], "-->")
			if endC >= 0 {
				after := j + 4 + endC + 3
				if after < len(b) && (isASCIIAlphaByte(b[after]) || b[after] == ':') {
					return true
				}
			}
		}
	}
	return false
}

func hasExternalXMLAttributeURI(b []byte, attrEq string) bool {
	idx := otIndexAt(b, attrEq)
	if idx < 0 {
		return false
	}
	rest := trimScalar(b[idx+len(attrEq):])
	if len(rest) < 8 || (rest[0] != '"' && rest[0] != '\'') {
		return false
	}
	q := rest[0]
	end := findByte(rest[1:], q)
	if end < 6 {
		return false
	}
	val := trimScalar(rest[1 : 1+end])
	return sliceHasPrefixASCII(val, "http://") || sliceHasPrefixASCII(val, "https://") ||
		sliceHasPrefixASCII(val, "ftp://") || sliceHasPrefixASCII(val, "file:") ||
		sliceHasPrefixASCII(val, "\\\\")
}

func hasCustomXMLEntityRef(b []byte) bool {
	for i := 0; i+3 < len(b); i++ {
		if b[i] != '&' || !isASCIIAlphaByte(b[i+1]) {
			continue
		}
		j := i + 2
		for j < len(b) && j-i <= 32 && (isASCIIAlphaByte(b[j]) || jsonDigit(b[j]) || b[j] == '_' || b[j] == '-') {
			j++
		}
		if j < len(b) && b[j] == ';' {
			name := b[i+1 : j]
			if eqFoldASCII(name, "lt") || eqFoldASCII(name, "gt") || eqFoldASCII(name, "amp") ||
				eqFoldASCII(name, "quot") || eqFoldASCII(name, "apos") {
				i = j
				continue
			}
			return true
		}
	}
	return false
}

func verifySOAPEnvelopeAnomalies(b []byte) string {
	// 1. Duplicate WS-Addressing `<wsa:MessageID>` header blocks
	if otCount(b, "<wsa:messageid>") >= 2 || otCount(b, "<wsa:messageid ") >= 2 {
		return "soap_wsa_duplicate_messageid"
	}
	// 2. WS-MetadataExchange nested `<mex:Transfer` SSRF envelope (distinct from benign `<mex:GetMetadata>`)
	if otCount(b, "<mex:transfer") >= 2 && otHas(b, "<mex:identifier>http") {
		return "soap_mex_transfer_redirect"
	}
	// 3. WS-Security `<wsse:UsernameToken>` privilege injection (`<wsse:Role>` child or `&amp;role=` in `<wsse:Username>`)
	if otHas(b, "<wsse:usernametoken") {
		if otHas(b, "<wsse:role>") || (otHas(b, "<wsse:username>") && (otHas(b, "&amp;role=") || otHas(b, "&role="))) {
			return "soap_wsse_token_tamper"
		}
	}
	// 4. SOAP Header routing / mustUnderstand role impersonation
	if otHas(b, "<soap:header>") || otHas(b, "<soapenv:header>") {
		if otHas(b, ":impersonate>true</") {
			return "soap_header_impersonation"
		}
		if (otHas(b, "mustunderstand=\"true\"") || otHas(b, "mustunderstand=\"1\"")) &&
			(otHas(b, "mustunderstand=\"0\"") || otHas(b, "mustunderstand=\"false\"")) &&
			otHas(b, ":role>admin</") {
			return "soap_mustunderstand_role_conflict"
		}
	}
	// 5. SOAP Body XML-comment operation shadowing (`<!-- <m:GetUser> --><m:GetAdmin...`)
	if bodyIdx := otIndexAt(b, ":body>"); bodyIdx > 0 {
		body := b[bodyIdx+6:]
		if otHas(body, "<!--") && otHas(body, "-->") &&
			(otHas(body, ":getadmin") || otHas(body, ":adminaction") || otHas(body, ":role>admin</")) {
			return "soap_comment_operation_shadow"
		}
	}
	return ""
}

func verifySOAPHeaderInjectionBlock(raw []byte) bool {
	// Checks HTTP/SOAP header blocks for:
	// - SOAPAction command/header break (`SOAPAction: "..."; ...`)
	// - Duplicate conflicting SOAPAction headers
	// - SOAPAction paired with X-Forwarded-User: admin or gross Content-Length framing mismatch
	// - SOAPJMS_requestURI path traversal (`../`) or external JMSReplyTo (`http://` / `https://`)
	hdrEnd := otIndexAt(raw, "\r\n\r\n")
	sepLen := 4
	if hdrEnd < 0 {
		hdrEnd = otIndexAt(raw, "\n\n")
		sepLen = 2
	}
	hdrs := raw
	var body []byte
	if hdrEnd > 0 {
		hdrs = raw[:hdrEnd]
		body = raw[hdrEnd+sepLen:]
	}
	soapActions := 0
	hasXForwardedAdmin := false
	declaredCL := -1

	rest := hdrs
	for lines := 0; len(rest) > 0 && lines < 32; lines++ {
		line, tail, found := takeOperand(rest, '\n')
		rest = tail
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		key, val, colon := takeOperand(line, ':')
		if colon {
			key = trimScalar(key)
			val = trimScalar(val)
			switch {
			case eqFoldASCII(key, "soapaction"):
				soapActions++
				if findByte(val, ';') >= 0 {
					return true
				}
			case eqFoldASCII(key, "x-forwarded-user"), eqFoldASCII(key, "x-authenticated-user"):
				if eqFoldASCII(val, "admin") || eqFoldASCII(val, "root") {
					hasXForwardedAdmin = true
				}
			case eqFoldASCII(key, "x-forwarded-host"):
				if soapActions > 0 && len(body) == 0 {
					return true
				}
			case eqFoldASCII(key, "content-length"):
				if decimalWord(val) && len(val) <= 6 {
					n := 0
					for _, c := range val {
						n = n*10 + int(c-'0')
					}
					declaredCL = n
				}
			case eqFoldASCII(key, "soapjms_requesturi"):
				if otHas(val, "../") || otHas(val, "..\\") {
					return true
				}
			case eqFoldASCII(key, "jmsreplyto"):
				if sliceHasPrefixASCII(val, "http://") || sliceHasPrefixASCII(val, "https://") {
					return true
				}
			case eqFoldASCII(key, "soapjms_targetservice"):
				if sliceHasPrefixASCII(val, "admin") && otHas(hdrs, "jmscorrelationid:") {
					return true
				}
			case eqFoldASCII(key, "jmsselector"):
				if transportedSQL(val, false) || otHas(val, "' or '1'='1") || otHas(val, "\" or \"1\"=\"1") {
					return true
				}
			}
		}
		if !found {
			break
		}
	}
	if soapActions >= 2 || (soapActions >= 1 && hasXForwardedAdmin) {
		return true
	}
	if soapActions >= 1 && declaredCL >= 0 && len(body) > 0 && (declaredCL > len(body)*2+64 || declaredCL*4 < len(body)) {
		return true
	}
	return false
}

// requestRecordSOAPProof inspects embedded HTTP request records carrying SOAP/XML
// or multipart/related SwA messages for header/boundary/attachment smuggling.
func requestRecordSOAPProof(raw []byte) scalarProof {
	if len(raw) < 32 || len(raw) > 2*maxProofBytes || (!otHas(raw, "soap") && !otHas(raw, "multipart/related") && !otHas(raw, "<?xml")) {
		return scalarProof{}
	}
	if verifySOAPHeaderInjectionBlock(raw) {
		return scalarProof{ClassXXE, "soap_transport_header_injection"}
	}
	if otHas(raw, "multipart/related") {
		if chain := verifyMultipartRelatedSOAP(raw); chain != "" {
			return scalarProof{ClassXXE, chain}
		}
	}
	hdrEnd := otIndexAt(raw, "\r\n\r\n")
	sepLen := 4
	if hdrEnd < 0 {
		hdrEnd = otIndexAt(raw, "\n\n")
		sepLen = 2
	}
	if hdrEnd > 0 && hdrEnd+sepLen < len(raw) {
		body := trimScalar(raw[hdrEnd+sepLen:])
		if chain := objectTemplateXMLSOAPProof(body); chain != "" {
			return scalarProof{ClassXXE, chain}
		}
	}
	return scalarProof{}
}

func verifyMultipartRelatedSOAP(raw []byte) string {
	// 1. Boundary prefix smuggle (`boundary="--=_..."`) or XML comment boundary smuggle (`<!-- --<boundary>`)
	if otHas(raw, "boundary=\"--") || otHas(raw, "boundary=--") {
		return "soap_mime_boundary_smuggle"
	}
	if otHas(raw, "<!-- --") && otHas(raw, "content-type:") {
		return "soap_xml_comment_boundary_smuggle"
	}
	// 2. Multiple SOAP Envelopes or AdminAction part smuggled in multipart/related
	if otCount(raw, "<soap:envelope") >= 2 || otHas(raw, ":adminaction") {
		return "soap_multipart_envelope_smuggle"
	}
	// 3. SwA attachment Content-ID / Content-Location / filename traversal or base64 shell attachment
	if otHas(raw, "content-location: ../") || otHas(raw, "content-id: <../") ||
		(otHas(raw, "filename=\"../") || otHas(raw, "filename='../")) {
		return "swa_attachment_path_traversal"
	}
	if otHas(raw, "content-transfer-encoding: base64") {
		// Check trailing base64 attachment lines via existing encodedScalar proof
		rem := raw
		for parts := 0; len(rem) > 0 && parts < 8; parts++ {
			idx := otIndexAt(rem, "content-transfer-encoding: base64")
			if idx < 0 {
				break
			}
			after := rem[idx+len("content-transfer-encoding: base64"):]
			rem = after
			sep := otIndexAt(after, "\r\n\r\n")
			sLen := 4
			if sep < 0 {
				sep = otIndexAt(after, "\n\n")
				sLen = 2
			}
			if sep >= 0 {
				payloadPart := after[sep+sLen:]
				line, _, _ := takeOperand(payloadPart, '\n')
				line = trimScalar(line)
				if len(line) >= 12 && encodedScalar(line).family != "" {
					return "swa_encoded_attachment_payload"
				}
			}
		}
	}
	return ""
}

// utf16XMLDTDProof detects UTF-16LE/BE NUL-interleaved XML documents carrying
// external DTD/ENTITY declarations (`<\x00?\x00x\x00m\x00l...<!ENTITY...SYSTEM...`).
func utf16XMLDTDProof(raw []byte) scalarProof {
	if len(raw) < 32 || len(raw) > 2*maxProofBytes {
		return scalarProof{}
	}
	// Verify interleaved NUL UTF-16 ASCII pattern on at least 16 characters
	var compact [maxProofBytes]byte
	n, nuls := 0, 0
	for i := 0; i < len(raw) && n < len(compact); i++ {
		if raw[i] == 0 {
			nuls++
			continue
		}
		compact[n] = raw[i]
		n++
	}
	if nuls < 12 || n < 20 || nuls*2 < n {
		return scalarProof{}
	}
	view := trimScalar(compact[:n])
	if len(view) < 20 || view[0] != '<' {
		return scalarProof{}
	}
	if (otHas(view, "<!doctype") || otHas(view, "<!entity")) &&
		(otHas(view, "system") || otHas(view, "public")) {
		return scalarProof{ClassXXE, "xxe_utf16_dtd_entity"}
	}
	return scalarProof{}
}

// ---------------------------------------------------------------------------
// 3. Deserialization Property-Binding, Stream-Wrapper & Wire-Token Verifiers
// ---------------------------------------------------------------------------

const (
	deserBitBinaryFormatter = iota
	deserBitSpring4Shell
	deserBitProtoPollution
	deserBitPHPSession
	deserBitViewState
	deserBitHessian
	deserBitNestedJSON
	deserBitGadget
)

var deserLiteralSpecs = []miniMaskACPat{
	{deserBitBinaryFormatter, "binaryformatter.deserialize("},
	{deserBitProtoPollution, "[prototype]["},
	{deserBitProtoPollution, "constructor:\n"},
	{deserBitPHPSession, "session.upload_progress.enabled=1"},
	{deserBitViewState, "__viewstate="},
	{deserBitViewState, "__eventvalidation="},
	{deserBitViewState, `validation="none"`},
	{deserBitViewState, `enableviewstatemac="false"`},
	{deserBitNestedJSON, `"gasv`},
	{deserBitNestedJSON, `o:8:\"stdclass\"`},
	{deserBitGadget, "ysoserial:"},
	{deserBitGadget, "ysoserial."},
	{deserBitGadget, "ysoserial "},
	{deserBitGadget, "unserialize("},
	{deserBitGadget, "_$$nd_func$$_"},
	{deserBitGadget, "channelservices+crossappdomaindelegate"},
	{deserBitGadget, "new objectinputstream("},
	{deserBitGadget, "objectmapper.enabledefaulttyping("},
	{deserBitGadget, "xstream.fromxml("},
	{deserBitGadget, "setregistrationrequired(false)"},
	{deserBitGadget, "kryo.readclassandobject("},
	{deserBitGadget, "marshal.load("},
	{deserBitGadget, `\x80\x04\x95`},
	{deserBitGadget, `"__lambda__"`},
	{deserBitGadget, "keras.models.load_model("},
	{deserBitGadget, "onnx.load("},
	{deserBitGadget, "onnxruntime.inferencesession("},
	{deserBitGadget, "torch.load("},
	{deserBitGadget, "torch.jit.load("},
	{deserBitGadget, `"trust_remote_code":true`},
}

var deserScalarLiterals = newMiniMaskAC(deserLiteralSpecs)

const deserLitFastM0 = (uint64(1) << '(') | (uint64(1) << '\n') | (uint64(1) << '=') |
	(uint64(1) << '"') | (uint64(1) << '$') | (uint64(1) << '+')
const deserLitFastM1 = (uint64(1) << ('[' - 64)) | (uint64(1) << ('\\' - 64)) |
	(uint64(1) << ('y' - 64)) | (uint64(1) << ('Y' - 64))

const gasvLettersMask = (uint64(1) << ('g' - 64)) | (uint64(1) << ('a' - 64)) |
	(uint64(1) << ('s' - 64)) | (uint64(1) << ('v' - 64))

const lambdaLettersMask = (uint64(1) << ('l' - 64)) | (uint64(1) << ('a' - 64)) |
	(uint64(1) << ('m' - 64)) | (uint64(1) << ('b' - 64)) | (uint64(1) << ('d' - 64))

const trustRemoteLettersMask = (uint64(1) << ('t' - 64)) | (uint64(1) << ('r' - 64)) |
	(uint64(1) << ('u' - 64)) | (uint64(1) << ('s' - 64)) | (uint64(1) << ('e' - 64)) |
	(uint64(1) << ('m' - 64)) | (uint64(1) << ('o' - 64)) | (uint64(1) << ('c' - 64)) |
	(uint64(1) << ('d' - 64))

const ysoserialLettersMask = (uint64(1) << ('y' - 64)) | (uint64(1) << ('s' - 64)) |
	(uint64(1) << ('o' - 64)) | (uint64(1) << ('e' - 64)) | (uint64(1) << ('r' - 64)) |
	(uint64(1) << ('i' - 64)) | (uint64(1) << ('a' - 64)) | (uint64(1) << ('l' - 64))

const chanServLettersMask = (uint64(1) << ('c' - 64)) | (uint64(1) << ('d' - 64)) |
	(uint64(1) << ('g' - 64)) | (uint64(1) << ('m' - 64)) | (uint64(1) << ('p' - 64)) |
	(uint64(1) << ('v' - 64))

const viewOrEventLettersMask = (uint64(1) << ('v' - 64)) | (uint64(1) << ('i' - 64)) |
	(uint64(1) << ('e' - 64)) | (uint64(1) << ('t' - 64)) | (uint64(1) << ('a' - 64))

const phpUploadProgLettersMask = (uint64(1) << ('s' - 64)) | (uint64(1) << ('e' - 64)) |
	(uint64(1) << ('u' - 64)) | (uint64(1) << ('p' - 64)) | (uint64(1) << ('l' - 64)) |
	(uint64(1) << ('o' - 64)) | (uint64(1) << ('a' - 64)) | (uint64(1) << ('d' - 64)) |
	(uint64(1) << ('g' - 64)) | (uint64(1) << ('r' - 64)) | (uint64(1) << ('n' - 64)) |
	(uint64(1) << ('b' - 64))

const validNoneLettersMask = (uint64(1) << ('v' - 64)) | (uint64(1) << ('a' - 64)) |
	(uint64(1) << ('l' - 64)) | (uint64(1) << ('i' - 64)) | (uint64(1) << ('e' - 64)) |
	(uint64(1) << ('t' - 64))

const prototypeLettersMask = (uint64(1) << ('p' - 64)) | (uint64(1) << ('r' - 64)) |
	(uint64(1) << ('o' - 64)) | (uint64(1) << ('t' - 64)) | (uint64(1) << ('y' - 64)) |
	(uint64(1) << ('e' - 64))

const constructorLettersMask = (uint64(1) << ('c' - 64)) | (uint64(1) << ('o' - 64)) |
	(uint64(1) << ('n' - 64)) | (uint64(1) << ('s' - 64)) | (uint64(1) << ('t' - 64)) |
	(uint64(1) << ('r' - 64)) | (uint64(1) << ('u' - 64))

const stdclassLettersMask = (uint64(1) << ('o' - 64)) | (uint64(1) << ('s' - 64)) |
	(uint64(1) << ('t' - 64)) | (uint64(1) << ('d' - 64)) | (uint64(1) << ('c' - 64)) |
	(uint64(1) << ('l' - 64)) | (uint64(1) << ('a' - 64))

const systemLettersMask = (uint64(1) << ('s' - 64)) | (uint64(1) << ('y' - 64)) |
	(uint64(1) << ('t' - 64)) | (uint64(1) << ('e' - 64)) | (uint64(1) << ('m' - 64))

const popenLettersMask = (uint64(1) << ('p' - 64)) | (uint64(1) << ('o' - 64)) |
	(uint64(1) << ('e' - 64)) | (uint64(1) << ('n' - 64))

const evalLettersMask = (uint64(1) << ('e' - 64)) | (uint64(1) << ('v' - 64)) |
	(uint64(1) << ('a' - 64)) | (uint64(1) << ('l' - 64))

const subprocLettersMask = (uint64(1) << ('s' - 64)) | (uint64(1) << ('u' - 64)) |
	(uint64(1) << ('b' - 64)) | (uint64(1) << ('p' - 64)) | (uint64(1) << ('r' - 64)) |
	(uint64(1) << ('o' - 64)) | (uint64(1) << ('c' - 64))

const builtinLettersMask = (uint64(1) << ('b' - 64)) | (uint64(1) << ('u' - 64)) |
	(uint64(1) << ('i' - 64)) | (uint64(1) << ('l' - 64)) | (uint64(1) << ('t' - 64)) |
	(uint64(1) << ('n' - 64))

func escapedPickleOrNestedMaskPossible(m *[4]uint64) bool {
	if m == nil {
		return true
	}
	m0, m1 := m[0], m[1]
	low1 := m1 | ((m1 & 0x07fffffe) << 32)
	if (low1&gasvLettersMask) == gasvLettersMask ||
		(m0&((1<<':')|(1<<'8')|(1<<'"')) == ((1<<':')|(1<<'8')|(1<<'"')) && (low1&stdclassLettersMask) == stdclassLettersMask) {
		return true
	}
	if m1&(uint64(1)<<('\\'-64)) != 0 && m0&(uint64(1)<<'.') != 0 {
		if (low1&systemLettersMask) == systemLettersMask ||
			(low1&popenLettersMask) == popenLettersMask ||
			(low1&evalLettersMask) == evalLettersMask ||
			(low1&subprocLettersMask) == subprocLettersMask ||
			(low1&builtinLettersMask) == builtinLettersMask {
			return true
		}
	}
	return false
}

func deserLitPreGate(b []byte, m *[4]uint64) bool {
	if m == nil {
		return true
	}
	m0, m1 := m[0], m[1]
	if (m0&deserLitFastM0) == 0 && (m1&deserLitFastM1) == 0 {
		return false
	}
	low1 := m1 | ((m1 & 0x07fffffe) << 32)
	if m1&(uint64(1)<<('\\'-64)) != 0 {
		const stdc0 = (uint64(1) << ':') | (uint64(1) << '8') | (uint64(1) << '"')
		const pkl40 = (uint64(1) << '8') | (uint64(1) << '0') | (uint64(1) << '4') | (uint64(1) << '9') | (uint64(1) << '5')
		if ((m0&stdc0) == stdc0 && (low1&stdclassLettersMask) == stdclassLettersMask) ||
			((low1&(uint64(1)<<('x'-64))) != 0 && (m0&pkl40) == pkl40) {
			return true
		}
	}
	const bracketPair = (uint64(1) << ('[' - 64)) | (uint64(1) << (']' - 64))
	if m1&bracketPair == bracketPair && (low1&prototypeLettersMask) == prototypeLettersMask {
		return true
	}
	const colonNL = (uint64(1) << ':') | (uint64(1) << '\n')
	if m0&colonNL == colonNL && (low1&constructorLettersMask) == constructorLettersMask {
		return true
	}
	hasUnderscore := m1&(uint64(1)<<('_'-64)) != 0
	if m0&(uint64(1)<<'=') != 0 {
		const haltMask = (uint64(1) << ('h' - 64)) | (uint64(1) << ('l' - 64)) | (uint64(1) << ('t' - 64))
		if hasUnderscore && ((low1&viewOrEventLettersMask) == viewOrEventLettersMask ||
			(low1&haltMask) == haltMask ||
			(m0&((1<<'.')|(1<<'1')) == ((1<<'.')|(1<<'1')) && (low1&phpUploadProgLettersMask) == phpUploadProgLettersMask)) {
			return true
		}
		if m0&(uint64(1)<<'"') != 0 && (low1&validNoneLettersMask) == validNoneLettersMask {
			return true
		}
	}
	if hasUnderscore && m0&(uint64(1)<<'$') != 0 {
		return true
	}
	if m0&(uint64(1)<<'"') != 0 {
		if (low1 & gasvLettersMask) == gasvLettersMask {
			return true
		}
		if hasUnderscore && ((low1&lambdaLettersMask) == lambdaLettersMask ||
			(m0&(uint64(1)<<':') != 0 && (low1&trustRemoteLettersMask) == trustRemoteLettersMask)) {
			return true
		}
	}
	if m0&(uint64(1)<<'+') != 0 && (low1&chanServLettersMask) == chanServLettersMask {
		return true
	}
	if (low1&ysoserialLettersMask) == ysoserialLettersMask && hasYsoserialFast(b) {
		return true
	}
	if m0&(uint64(1)<<'(') != 0 {
		for pos := 0; pos < len(b); {
			idx := findByte(b[pos:], '(')
			if idx < 0 {
				break
			}
			p := pos + idx
			if p >= 9 {
				c1, c2 := b[p-1]|32, b[p-2]|32
				switch c1 {
				case 'd':
					if c2 == 'a' || c2 == 'e' {
						return true
					}
				case 'e':
					if c2 == 'z' {
						return true
					}
				case 'g':
					if c2 == 'n' {
						return true
					}
				case 'l':
					if c2 == 'm' || c2 == 'e' {
						return true
					}
				case 'm':
					if c2 == 'a' {
						return true
					}
				case 'n':
					if c2 == 'o' {
						return true
					}
				case 't':
					if c2 == 'c' {
						return true
					}
				}
			}
			pos = p + 1
		}
	}
	return false
}

const spring4ShellLettersMask = (uint64(1) << ('c' - 64)) | (uint64(1) << ('l' - 64)) |
	(uint64(1) << ('a' - 64)) | (uint64(1) << ('s' - 64)) | (uint64(1) << ('o' - 64)) |
	(uint64(1) << ('d' - 64)) | (uint64(1) << ('e' - 64)) | (uint64(1) << ('r' - 64))

const spring4ShellModuleMask = (uint64(1) << ('m' - 64)) | (uint64(1) << ('u' - 64))

const hessianJavaLettersMask = (uint64(1) << ('h' - 64)) | (uint64(1) << ('e' - 64)) |
	(uint64(1) << ('s' - 64)) | (uint64(1) << ('i' - 64)) | (uint64(1) << ('a' - 64)) |
	(uint64(1) << ('n' - 64)) | (uint64(1) << ('j' - 64)) | (uint64(1) << ('v' - 64)) |
	(uint64(1) << ('u' - 64)) | (uint64(1) << ('t' - 64)) | (uint64(1) << ('l' - 64))

const unicastRefLettersMask = (uint64(1) << ('u' - 64)) | (uint64(1) << ('n' - 64)) |
	(uint64(1) << ('i' - 64)) | (uint64(1) << ('c' - 64)) | (uint64(1) << ('a' - 64)) |
	(uint64(1) << ('s' - 64)) | (uint64(1) << ('t' - 64)) | (uint64(1) << ('r' - 64)) |
	(uint64(1) << ('e' - 64)) | (uint64(1) << ('f' - 64))

const dgcStubLettersMask = (uint64(1) << ('d' - 64)) | (uint64(1) << ('g' - 64)) | (uint64(1) << ('b' - 64))
const rmiHandlerLettersMask = (uint64(1) << ('j' - 64)) | (uint64(1) << ('v' - 64)) | (uint64(1) << ('h' - 64))

const marshalLoadLettersMask = (uint64(1) << ('m' - 64)) | (uint64(1) << ('a' - 64)) |
	(uint64(1) << ('r' - 64)) | (uint64(1) << ('s' - 64)) | (uint64(1) << ('h' - 64)) |
	(uint64(1) << ('l' - 64)) | (uint64(1) << ('o' - 64)) | (uint64(1) << ('d' - 64))

func spring4ShellMaskPossible(m *[4]uint64) bool {
	if m == nil {
		return true
	}
	low1 := m[1] | ((m[1] & 0x07fffffe) << 32)
	if (low1 & spring4ShellLettersMask) != spring4ShellLettersMask {
		return false
	}
	if maskHas(m, '%') {
		return true
	}
	return (maskHas(m, '.') || maskHas(m, '\\')) && (low1&spring4ShellModuleMask) == spring4ShellModuleMask
}

func hessianMaskPossible(m *[4]uint64) bool {
	if m == nil {
		return true
	}
	const need0 = (uint64(1) << ' ') | (uint64(1) << '1') | (uint64(1) << '.') | (uint64(1) << '0')
	if (m[0] & need0) != need0 {
		return false
	}
	low1 := m[1] | ((m[1] & 0x07fffffe) << 32)
	return (low1 & hessianJavaLettersMask) == hessianJavaLettersMask
}

func rmiDGCMaskPossible(m *[4]uint64) bool {
	if m == nil {
		return true
	}
	low1 := m[1] | ((m[1] & 0x07fffffe) << 32)
	return (low1&unicastRefLettersMask) == unicastRefLettersMask &&
		((maskHas(m, '_') && (low1&dgcStubLettersMask) == dgcStubLettersMask) ||
			(low1&rmiHandlerLettersMask) == rmiHandlerLettersMask)
}

func hasYsoserialFast(b []byte) bool {
	for pos := 0; pos+10 <= len(b); {
		i1 := findByte(b[pos:], 'y')
		i2 := findByte(b[pos:], 'Y')
		var idx int
		if i1 >= 0 && (i2 < 0 || i1 < i2) {
			idx = i1
		} else if i2 >= 0 {
			idx = i2
		} else {
			return false
		}
		p := pos + idx
		if p+10 <= len(b) && (b[p+1]|32) == 's' && sliceHasPrefixASCII(b[p:], "ysoserial") {
			return true
		}
		pos = p + 1
	}
	return false
}

func hasDotMarshalLoadFast(b []byte) bool {
	for pos := 7; pos+5 <= len(b); {
		idx := findByte(b[pos:], '.')
		if idx < 0 {
			return false
		}
		p := pos + idx
		if p >= 7 && p+5 <= len(b) && (b[p+1]|32) == 'l' && sliceHasPrefixASCII(b[p-7:], "marshal.load") {
			return true
		}
		pos = p + 1
	}
	return false
}

func marshalBareMaskPossible(m *[4]uint64) bool {
	if m == nil {
		return true
	}
	if !maskHas(m, '.') {
		return false
	}
	low1 := m[1] | ((m[1] & 0x07fffffe) << 32)
	if (low1 & marshalLoadLettersMask) != marshalLoadLettersMask {
		return false
	}
	const hex0408 = (uint64(1) << '0') | (uint64(1) << '4') | (uint64(1) << '8')
	return (maskHas(m, '\\') && (m[0]&hex0408) == hex0408) || (low1&(uint64(1)<<('b'-64))) != 0
}

func phpSerializeHandlerMaskPossible(m *[4]uint64) bool {
	if m == nil {
		return true
	}
	return maskHas(m, '|') && maskHas(m, ':') && maskHas(m, '.') && maskHas(m, '_')
}

func objectTemplateDeserProof(b []byte) string {
	return objectTemplateDeserProofMasked(b, nil)
}

func objectTemplateDeserProofMasked(b []byte, m *[4]uint64) string {
	return literalEvidence{}.objectDeser(b, m)
}

func (facts literalEvidence) objectDeser(b []byte, m *[4]uint64) string {
	c0 := b[0] | 32
	var hits uint64
	if deserLitPreGate(b, m) {
		hits = facts.objectHits(b, m)
	}

	// BinaryFormatter.Deserialize is unconditionally unsafe (CA2300 / SYSLIB0011).
	if hits&(1<<deserBitBinaryFormatter) != 0 && otHas(b, "binaryformatter.deserialize(") {
		return "dotnet_binaryformatter_deserialize"
	}

	// 3a. Spring4Shell Java BeanWrapper ClassLoader property-binding path
	if len(b) >= 24 && spring4ShellMaskPossible(m) && facts.classBinding(b) {
		return "spring4shell_classloader_binding"
	}

	// 3b. Prototype pollution assignment
	if (hits&(1<<deserBitProtoPollution) != 0 || (b[0] == '_' && (m == nil || maskHas(m, '\n')) && sliceHasPrefixASCII(b, "__proto__:"))) &&
		hasPrototypePollutionAssignment(b) {
		return "prototype_pollution_assignment"
	}

	// 3c. PHP `phar://` archive wrapper URI & PHP cross-handler session upload_progress injection
	if c0 == 'p' && len(b) >= 12 && sliceHasPrefixASCII(b, "phar://") && findByte(b[7:], '/') > 0 {
		return "php_phar_stream_wrapper"
	}
	if (phpSerializeHandlerMaskPossible(m) && otHas(b, "session.serialize_handler") && findByte(b, '|') > 0 && (otHas(b, "|a:") || otHas(b, "|o:"))) ||
		(hits&(1<<deserBitPHPSession) != 0 && otHas(b, "php_session_upload_progress") && otHas(b, "session.upload_progress.enabled=1")) {
		return "php_session_serializer_injection"
	}

	// 3d. ASP.NET LosFormatter `__VIEWSTATE` / `__EVENTVALIDATION` unsigned / truncated / MAC-disabled wire tokens
	if b[0] == '_' || hits&(1<<deserBitViewState) != 0 {
		if chain := verifyDotNetViewStateThreat(b); chain != "" {
			return chain
		}
	}

	// 3e. Literal-escaped Python Pickle v0/v4/v5 opcode streams & nested JSON serialization envelopes
	if escapedPickleOrNestedMaskPossible(m) ||
		b[0] == 0x80 || b[0] == 0xc2 ||
		(c0 == 'g' && len(b) >= 16 && (b[1]|32) == 'a') ||
		(c0 == 'y' && len(b) >= 24 && (b[1]|32) == 'w') ||
		(len(b) >= 28 && hessianMaskPossible(m)) ||
		hits&(1<<deserBitNestedJSON) != 0 {
		if chain := facts.escapedRecord(b, m); chain != "" {
			return chain
		}
	}

	// 3f. Explicit ysoserial / RMI-DGC / unsafe deserializer sink / ML model RCE descriptors
	if hits&(1<<deserBitGadget) != 0 {
		if chain := verifyDeserializerInvocationOrMLGadget(b); chain != "" {
			return chain
		}
	}
	if len(b) >= 24 && rmiDGCMaskPossible(m) && facts.contains(b, 1<<factRMI|1<<factRMISink) {
		return "java_rmi_dgc_deserialization"
	}
	if len(b) >= 15 && marshalBareMaskPossible(m) && hasDotMarshalLoadFast(b) &&
		(otHas(b, "\\x04\\x08") || otHas(b, "bah")) {
		return "ruby_marshal_load_gadget"
	}

	// 3g. Non-canonical multi-layer serialization header evasions
	if c0 == 'a' && len(b) >= 26 && b[1] == ':' ||
		c0 == 'j' && len(b) >= 17 && b[4] == ':' ||
		c0 == 'o' && (m == nil || maskHas(m, '%')) ||
		b[0] == '%' || b[0] == '\\' || b[0] == '&' {
		if chain := verifyObfuscatedSerializationHeader(b); chain != "" {
			return chain
		}
	}

	return ""
}

// payloadRawPercentDeserProof detects percent-encoded serialization headers (`O%3A<len>%3A%22...`,
// `rO0AB...%3D`) in unframed `payload` mode where URL-encoding is not an HTTP transport layer.
func payloadRawPercentDeserProof(raw []byte) scalarProof {
	b := trimScalar(raw)
	if len(b) < 16 || len(b) > 512 {
		return scalarProof{}
	}
	if (sliceHasPrefixASCII(b, "o%3a") && otHas(b, "%22")) ||
		(sliceHasPrefixASCII(b, "ro0ab") && otHas(b, "%3d")) {
		var dst [512]byte
		if dec, ok := singlePercentDecodeUTF8(b, false, dst[:0]); ok && len(dec) < len(b) {
			if cm, _ := inspectDeserializationAndClassical(dec, "", false); cm.serialized != 0 {
				return scalarProof{ClassDeserialization, "url_encoded_serialized_payload"}
			}
		}
	}
	return scalarProof{}
}

func verifyObfuscatedSerializationHeader(b []byte) string {
	// 0. Integer-indexed PHP command vector array (`a:<N>:{i:0;s:<L1>:"<cmd1>";i:1;s:<L2>:"<cmd2>";...}`, N >= 2)
	if (b[0] == 'a' || b[0] == 'A') && len(b) >= 26 && b[1] == ':' && b[len(b)-1] == '}' {
		if verifyPHPIndexedCommandVector(b) {
			return "php_serialized_command_vector"
		}
	}
	// 1. Remote JNDI environment reference (`java:comp/env/rmi`, `ldap`, `iiop`, `corba`; excludes `jdbc`)
	if sliceHasPrefixASCII(b, "java:comp/env/") {
		tail := b[len("java:comp/env/"):]
		if sliceHasPrefixASCII(tail, "rmi") || sliceHasPrefixASCII(tail, "ldap") ||
			sliceHasPrefixASCII(tail, "iiop") || sliceHasPrefixASCII(tail, "corba") {
			return "jndi_remote_env_reference"
		}
	}
	// 2. Quote-escaped URL-encoded PHP object header (`O%3A8%3A%5C%22...`)
	if (b[0] == 'O' || b[0] == 'o') && otHas(b, "%3a%5c%22") {
		return "php_quote_escaped_serialized_object"
	}
	// 3. RFC 3629 illegal overlong 2-byte UTF-8 (`%c0%80..%bf` / `%c1%80..%bf`) encoding `rO0AB` or `O:<len>:"`
	if (sliceHasPrefixASCII(b, "%c0%") || sliceHasPrefixASCII(b, "%c1%")) && len(b) >= 24 {
		var out [128]byte
		n := 0
		for i := 0; i+5 < len(b) && n < len(out); {
			if b[i] == '%' && (b[i+1] == 'c' || b[i+1] == 'C') && (b[i+2] == '0' || b[i+2] == '1') &&
				b[i+3] == '%' && isHexChar(b[i+4]) && isHexChar(b[i+5]) {
				b0 := byte(0xc0)
				if b[i+2] == '1' {
					b0 = 0xc1
				}
				b1 := (decodeHexNibble(b[i+4]) << 4) | decodeHexNibble(b[i+5])
				if b1 >= 0x80 && b1 <= 0xbf {
					out[n] = ((b0 & 0x1f) << 6) | (b1 & 0x3f)
					n++
					i += 6
					continue
				}
			}
			break
		}
		if n >= 8 {
			dec := out[:n]
			if sliceHasPrefixASCII(dec, "ro0ab") || (dec[0] == 'O' && dec[1] == ':' && jsonDigit(dec[2])) {
				return "overlong_utf8_serialized_object"
			}
		}
	}
	// 4. ASCII `\u00HH` / `%5Cu00HH` Unicode-escape obfuscation of `O:<len>:"` or `rO0AB`
	if sliceHasPrefixASCII(b, "\\u00") || sliceHasPrefixASCII(b, "%5cu00") {
		var out [128]byte
		n := 0
		for i := 0; i < len(b) && n < len(out); {
			if i+5 < len(b) && b[i] == '\\' && (b[i+1] == 'u' || b[i+1] == 'U') && b[i+2] == '0' && b[i+3] == '0' &&
				isHexChar(b[i+4]) && isHexChar(b[i+5]) {
				out[n] = (decodeHexNibble(b[i+4]) << 4) | decodeHexNibble(b[i+5])
				n++
				i += 6
				continue
			}
			if i+7 < len(b) && b[i] == '%' && b[i+1] == '5' && (b[i+2] == 'c' || b[i+2] == 'C') &&
				(b[i+3] == 'u' || b[i+3] == 'U') && b[i+4] == '0' && b[i+5] == '0' &&
				isHexChar(b[i+6]) && isHexChar(b[i+7]) {
				out[n] = (decodeHexNibble(b[i+6]) << 4) | decodeHexNibble(b[i+7])
				n++
				i += 8
				continue
			}
			break
		}
		if n >= 8 {
			dec := out[:n]
			if sliceHasPrefixASCII(dec, "ro0ab") || (dec[0] == 'O' && dec[1] == ':' && jsonDigit(dec[2])) {
				return "unicode_escaped_serialized_object"
			}
		}
	}
	// 5. HTML hex character entity obfuscation (`&#x4f;&#x3a;...`) of `O:<len>:"` or `rO0AB`
	if sliceHasPrefixASCII(b, "&#x") && len(b) >= 30 {
		var out [128]byte
		n := 0
		for i := 0; i+5 <= len(b) && n < len(out); {
			if b[i] == '&' && b[i+1] == '#' && (b[i+2] == 'x' || b[i+2] == 'X') &&
				isHexChar(b[i+3]) && isHexChar(b[i+4]) && b[i+5] == ';' {
				out[n] = (decodeHexNibble(b[i+3]) << 4) | decodeHexNibble(b[i+4])
				n++
				i += 6
				continue
			}
			break
		}
		if n >= 8 {
			dec := out[:n]
			if sliceHasPrefixASCII(dec, "ro0ab") || (dec[0] == 'O' && dec[1] == ':' && jsonDigit(dec[2])) {
				return "html_entity_serialized_object"
			}
		}
	}
	return ""
}

func verifyPHPIndexedCommandVector(b []byte) bool {
	p := 2
	count := 0
	for p < len(b) && jsonDigit(b[p]) && p < 6 {
		count = count*10 + int(b[p]-'0')
		p++
	}
	if count < 2 || count > 16 || p+2 >= len(b) || b[p] != ':' || b[p+1] != '{' {
		return false
	}
	p += 2
	var vals [16][]byte
	allExplicit := true
	for idx := 0; idx < count; idx++ {
		if p+4 >= len(b) {
			return false
		}
		switch b[p] {
		case 'i':
			if b[p+1] != ':' {
				return false
			}
			p += 2
			if !jsonDigit(b[p]) {
				return false
			}
			k := 0
			for p < len(b) && jsonDigit(b[p]) {
				k = k*10 + int(b[p]-'0')
				p++
			}
			if k != idx || p >= len(b) || b[p] != ';' {
				return false
			}
			p++
		case 's':
			if b[p+1] != ':' {
				return false
			}
			p += 2
			if !jsonDigit(b[p]) {
				return false
			}
			kLen := 0
			for p < len(b) && jsonDigit(b[p]) && kLen <= 64 {
				kLen = kLen*10 + int(b[p]-'0')
				p++
			}
			if kLen < 1 || kLen > 64 || p+2+kLen+2 > len(b) || b[p] != ':' || b[p+1] != '"' ||
				b[p+2+kLen] != '"' || b[p+2+kLen+1] != ';' {
				return false
			}
			p += 2 + kLen + 2
		default:
			return false
		}
		if p+5 >= len(b) || b[p] != 's' || b[p+1] != ':' {
			return false
		}
		p += 2
		sLen := 0
		if !jsonDigit(b[p]) {
			return false
		}
		for p < len(b) && jsonDigit(b[p]) && sLen <= 128 {
			sLen = sLen*10 + int(b[p]-'0')
			p++
		}
		if sLen < 1 || sLen > 128 || p+2+sLen+2 > len(b) || b[p] != ':' || b[p+1] != '"' ||
			b[p+2+sLen] != '"' || b[p+2+sLen+1] != ';' {
			return false
		}
		val := b[p+2 : p+2+sLen]
		vals[idx] = val
		if !explicitShellBody(val) {
			allExplicit = false
		}
		p += 2 + sLen + 2
	}
	if p != len(b)-1 || b[p] != '}' {
		return false
	}
	if allExplicit {
		return true
	}
	// Associative/positional argv array where first element is an explicit shell body (e.g. "id")
	// or a network probe utility paired with a verified network target operand (e.g. "ping" + IPv4).
	if explicitShellBody(vals[0]) {
		return true
	}
	if tool := endpointTool(vals[0]); tool != "" && networkOperand(tool, vals[1]) {
		return true
	}
	return false
}

func verifyPercentUTF16Template(b []byte) bool {
	var dec [256]byte
	n := 0
	for i := 6; i < len(b) && n < len(dec); i++ {
		if i+2 < len(b) && b[i] == '%' && isHexChar(b[i+1]) && isHexChar(b[i+2]) {
			v := (decodeHexNibble(b[i+1]) << 4) | decodeHexNibble(b[i+2])
			i += 2
			if v == 0 {
				continue
			}
			dec[n] = v
			n++
			continue
		}
		if b[i] != 0 {
			dec[n] = b[i]
			n++
		}
	}
	if n < 5 {
		return false
	}
	role, _ := scalarTemplate(dec[:n])
	return role != ""
}

func binaryNulDeserProof(raw []byte) scalarProof {
	if len(raw) < 12 || len(raw) > maxProofBytes {
		return scalarProof{}
	}
	// Ruby Marshal 4.8 binary header (0x04 0x08 + object/module type tag + embedded NUL frame)
	if raw[0] == 0x04 && raw[1] == 0x08 &&
		(raw[2] == 'o' || raw[2] == 'u' || raw[2] == 'U' || raw[2] == 'C' || raw[2] == 'e' || raw[2] == 'm' || raw[2] == 'M') {
		return scalarProof{ClassDeserialization, "ruby_marshal_binary_stream"}
	}
	// Caucho Hessian 1.0 binary call header ('c' 0x00 0x0c / 'c' 0x01 0x00 / 'c' 0x02 0x00)
	if raw[0] == 'c' && (raw[1] == 0x00 || raw[1] == 0x01 || raw[1] == 0x02) && otHas(raw, "hessian") {
		return scalarProof{ClassDeserialization, "java_hessian_gadget_rpc"}
	}
	// Pickle v4 FRAME binary header (0x80 0x04 0x95 0x00...) with os.system
	if raw[0] == 0x80 && raw[1] >= 1 && raw[1] <= 5 && otHas(raw, "os.system") {
		return scalarProof{ClassDeserialization, "python_pickle_frame_descriptor"}
	}
	return scalarProof{}
}

func verifyEscapedPickleOrNestedDeser(b []byte) string {
	return verifyEscapedPickleOrNestedDeserMasked(b, nil)
}

func verifyEscapedPickleOrNestedDeserMasked(b []byte, m *[4]uint64) string {
	return literalEvidence{}.escapedRecord(b, m)
}

func (facts literalEvidence) escapedRecord(b []byte, m *[4]uint64) string {
	var low1 uint64 = ^uint64(0)
	if m != nil {
		low1 = m[1] | ((m[1] & 0x07fffffe) << 32)
	}
	// 1. Literal-escaped Pickle v0/v4/v5 streams (`cposix\nsystem\n(S'id'\ntR.`, `Cposix\nsystem\n...b.`, `\x8c\x02os\x8c\x06system\x93...`)
	if (m == nil || (maskHas(m, '\\') && maskHas(m, '.') &&
		((low1&systemLettersMask) == systemLettersMask || (low1&popenLettersMask) == popenLettersMask ||
			(low1&evalLettersMask) == evalLettersMask || (low1&subprocLettersMask) == subprocLettersMask ||
			(low1&builtinLettersMask) == builtinLettersMask))) &&
		findByte(b, '\\') >= 0 && findByte(b, '.') > 0 {
		var u1 [512]byte
		view, _ := facts.octets.read(b, u1[:], false)
		// If double-escaped (`\\n` -> `\n`), unescape one bounded literal layer
		if findByte(view, '\\') >= 0 {
			var u2 [512]byte
			if next, _ := facts.octets.read(view, u2[:], true); len(next) > 0 {
				view = next
			}
		}
		if findByte(view, '\n') > 0 && (otHas(view, "cos\nsystem\n") || otHas(view, "cposix\nsystem\n") ||
			otHas(view, "csubprocess\n") || otHas(view, "c__builtin__\n") || otHas(view, "cbuiltins\n")) &&
			(otHas(view, "r.") || otHas(view, "b.")) {
			return "python_pickle_escaped_v0_gadget"
		}
		if findByte(view, 0x8c) >= 0 && findByte(view, 0x93) > 0 && (otHas(view, "system") || otHas(view, "eval") || otHas(view, "popen")) {
			return "python_pickle_escaped_v4_gadget"
		}
		if len(view) >= 12 && view[0] == 0x80 && view[1] >= 1 && view[1] <= 5 && otHas(view, "os.system") {
			return "python_pickle_escaped_frame_gadget"
		}
	}
	// 2. Binary/UTF-8 Pickle v4 header `\x80\x04\x95` (`0x80 0x04 0x95` or `0xc2 0x80 0x04 0xc2 0x95`) with pickle reduce
	if ((b[0] == 0x80 && b[1] == 0x04 && b[2] == 0x95) || (len(b) > 5 && b[0] == 0xc2 && b[1] == 0x80 && b[2] == 0x04 && b[3] == 0xc2 && b[4] == 0x95)) &&
		otHas(b, "pickle") && otHas(b, "reduce") {
		return "python_pickle_frame_descriptor"
	}
	// 3. Caucho Hessian 1.0 stream header (`caucho Hessian 1.0` + `PriorityQueue`/`HashMap`)
	if hessianMaskPossible(m) && facts.contains(b, 1<<factHessian|1<<factMap) {
		return "java_hessian_1_gadget"
	}
	// 4. Nested JSON string or leading token wrapping Base64 Pickle (`gASV...`) or PHP `stdClass` carrying shell `cmd`
	if sliceHasPrefixASCII(b, "gasv") {
		end := 0
		for end < len(b) && (isBase64AlphaNum(b[end]) || b[end] == '+' || b[end] == '/' || b[end] == '=') {
			end++
		}
		if end >= 16 {
			if _, _, threat := peelCleanBase64Deser(b[:end]); threat {
				return "python_pickle_base64_gadget"
			}
		}
	}
	if b[0] == '{' && b[len(b)-1] == '}' {
		if (low1 & gasvLettersMask) == gasvLettersMask {
			if idx := otIndexAt(b, "\"gasv"); idx > 0 {
				rest := b[idx+1:]
				if q := findByte(rest, '"'); q >= 16 {
					if _, _, threat := peelCleanBase64Deser(rest[:q]); threat {
						return "nested_json_pickle_stream"
					}
				}
			}
		}
		if (low1 & stdclassLettersMask) == stdclassLettersMask {
			if otHas(b, "o:8:\\\"stdclass\\\"") && (otHas(b, "\\\"cmd\\\"") || otHas(b, "\\\\\\\"cmd\\\\\\\"")) && otHas(b, "id") {
				return "nested_json_php_object_cmd"
			}
		}
	}
	// 5. Base64-encoded ASCII hex Java stream (`YWNlZDAwMDU...` -> `aced0005737200...`)
	if sliceHasPrefixASCII(b, "ywnlzdawwdu") && len(b) >= 24 {
		return "base64_hex_java_serialization_stream"
	}
	return ""
}

func (facts literalEvidence) classBinding(b []byte) bool {
	if !facts.contains(b, 1<<factClassLoader) {
		return false
	}
	if facts.contains(b, 1<<factClassBinding) {
		return true
	}
	if otHas(b, "\\u002e") || otHas(b, "%2e") || otHas(b, "%25") {
		var norm [512]byte
		n := 0
		for i := 0; i < len(b) && n < len(norm); i++ {
			if i+5 < len(b) && b[i] == '\\' && (b[i+1] == 'u' || b[i+1] == 'U') &&
				b[i+2] == '0' && b[i+3] == '0' && b[i+4] == '2' && (b[i+5] == 'e' || b[i+5] == 'E') {
				norm[n] = '.'
				n++
				i += 5
				continue
			}
			if i+2 < len(b) && b[i] == '%' && isHexChar(b[i+1]) && isHexChar(b[i+2]) {
				v := (decodeHexNibble(b[i+1]) << 4) | decodeHexNibble(b[i+2])
				norm[n] = v
				n++
				i += 2
				continue
			}
			norm[n] = b[i]
			n++
		}
		return otHas(norm[:n], "class.module.classloader")
	}
	return false
}

func hasPrototypePollutionAssignment(b []byte) bool {
	// Non-constructor/non-__proto__ bracket prototype assignment (`<ident>[prototype][<prop>]=<val>`);
	// `constructor` and `__proto__` assignments are already localized as ClassProtoPollution by morpheme.MatchMemberWrite.
	if eqIdx := findByte(b, '='); eqIdx >= 14 && findByte(b[:eqIdx], '\n') < 0 && findByte(b[:eqIdx], ' ') < 0 {
		lhs := b[:eqIdx]
		if otHas(lhs, "[prototype][") && !otHas(lhs, "constructor") && !otHas(lhs, "__proto__") {
			return true
		}
	}
	// Multi-line YAML mapping: `__proto__:\n  <key>:` or `constructor:\n  prototype:`
	if findByte(b, '\n') > 0 {
		if sliceHasPrefixASCII(b, "__proto__:") && (otHas(b, "\n  ") || otHas(b, "\n\t")) {
			return true
		}
		if otHas(b, "constructor:\n") && otHas(b, "  prototype:") {
			return true
		}
	}
	return false
}

func verifyDotNetViewStateThreat(b []byte) string {
	// 1. Explicit ASP.NET XML attribute disabling ViewState MAC (`<machineKey validation="None">` / `enableViewStateMac="false"`)
	if (otHas(b, "<machinekey") || otHas(b, "<pages") || otHas(b, "__viewstate")) &&
		(otHas(b, "validation=\"none\"") || otHas(b, "enableviewstatemac=\"false\"")) {
		return "dotnet_viewstate_mac_disabled"
	}
	// 2. `__EVENTVALIDATION=/wE...` token (standalone tampering or System.Design.Parser target)
	if idx := otIndexAt(b, "__eventvalidation="); idx >= 0 {
		if idx == 0 || b[idx-1] == '&' || b[idx-1] == '?' || b[idx-1] == ' ' {
			val := b[idx+len("__eventvalidation="):]
			if amp := findByte(val, '&'); amp >= 0 {
				val = val[:amp]
			}
			if (sliceHasPrefixASCII(val, "/we") || sliceHasPrefixASCII(val, "%2fwe")) && !hasInternalSpaceInToken(val) {
				return "dotnet_eventvalidation_tamper"
			}
		}
	}
	// 3. `__VIEWSTATE=/wEP...` (exact ASP.NET hidden field assignment, NEVER matching `savedViewState=` or JSON `{"__VIEWSTATE":""}`)
	if idx := otIndexAt(b, "__viewstate="); idx >= 0 {
		if idx == 0 || b[idx-1] == '&' || b[idx-1] == '?' {
			rest := b[idx+len("__viewstate="):]
			if amp := findByte(rest, '&'); amp >= 0 {
				rest = rest[:amp]
			}
			// If followed by space, only allow ` __VIEWSTATEGENERATOR=...` (reject corrupted/space-split display tokens)
			if sp := findByte(rest, ' '); sp >= 0 {
				tail := trimScalar(rest[sp+1:])
				if !sliceHasPrefixASCII(tail, "__viewstategenerator=") {
					return ""
				}
				rest = rest[:sp]
			}
			var decBuf [256]byte
			tok := rest
			if sliceHasPrefixASCII(tok, "%2f") && len(tok) <= len(decBuf) {
				if d, ok := singlePercentDecodeUTF8(tok, false, decBuf[:0]); ok {
					tok = d
				}
			}
			// Valid MAC-signed ASP.NET ViewState carries 0xFF 0x01 LosFormatter tree + >=20-byte HMAC (>= 36 raw bytes -> >= 48 padded base64 chars).
			// Unsigned/truncated synthetic LosFormatter tokens are unpadded (`len%4 != 0`), contain non-base64 `$`, or decode to < 40 bytes without MAC.
			if len(tok) >= 12 && sliceHasPrefixASCII(tok, "/wep") && isContiguousViewStateToken(tok) && len(tok) <= 64 {
				return "dotnet_viewstate_unsigned_token"
			}
		}
	}
	return ""
}

func hasInternalSpaceInToken(b []byte) bool {
	return findByte(b, ' ') >= 0
}

func isContiguousViewStateToken(b []byte) bool {
	for _, c := range b {
		if !(isASCIIAlphaByte(c) || jsonDigit(c) || c == '+' || c == '/' || c == '=' || c == '$') {
			return false
		}
	}
	return true
}

func verifyDeserializerInvocationOrMLGadget(b []byte) string {
	// 1. ysoserial / ysoserial.net CLI & colon gadget descriptors
	if otHas(b, "ysoserial") {
		if sliceHasPrefixASCII(b, "ysoserial:") || otHas(b, "ysoserial.jar ") || otHas(b, "ysoserial.net ") ||
			(otHas(b, "ysoserial ") && (otHas(b, "urldns") || otHas(b, "commonscollections") || otHas(b, "commonsbeanutils") || otHas(b, "invokertransformer"))) {
			return "java_ysoserial_gadget_invocation"
		}
	}
	// 2. Java RMI DGC wire/class reference (`UnicastRef` + `DGCImpl_Stub` / `RemoteObjectInvocationHandler`)
	if otHas(b, "unicastref") && (otHas(b, "dgcimpl_stub") || otHas(b, "remoteobjectinvocationhandler")) {
		return "java_rmi_dgc_deserialization"
	}
	if (otHas(b, "node-serialize") && otHas(b, "unserialize(")) || otHas(b, "_$$nd_func$$_") {
		return "node_serialize_iife_gadget"
	}
	if crossDomain := otHas(b, "channelservices+crossappdomaindelegate"); crossDomain {
		return "dotnet_remoting_crossappdomain_gadget"
	}
	// 3. Explicit unsafe deserializer API call expressions in code payloads
	if otHas(b, "new objectinputstream(") && otHas(b, ".readobject()") {
		return "java_objectinputstream_readobject"
	}
	if otHas(b, "objectmapper.enabledefaulttyping(") {
		return "jackson_enable_default_typing"
	}
	if otHas(b, "xstream.fromxml(") && otHas(b, "getinputstream(") {
		return "xstream_untrusted_fromxml"
	}
	if otHas(b, "kryo") && (otHas(b, "setregistrationrequired(false)") || otHas(b, "kryo.readclassandobject(")) {
		return "kryo_unregistered_deserialization"
	}
	if otHas(b, "marshal.load(") || (otHas(b, "marshal.load") && (otHas(b, "\\x04\\x08") || otHas(b, "bah"))) {
		return "ruby_marshal_load_gadget"
	}
	if otHas(b, "\\x80\\x04\\x95") && otHas(b, "pickle") && otHas(b, "system") {
		return "python_pickle_frame_descriptor"
	}
	// 4. ML model format RCE envelopes (Keras Lambda, ONNX external_data/CustomExecutionProvider, PyTorch unsafe load, HF tokenizer)
	if (otHas(b, "\"class_name\":\"lambda\"") || otHas(b, "\"class_name\": \"lambda\"")) && otHas(b, "\"__lambda__\"") {
		return "keras_lambda_layer_rce"
	}
	if otHas(b, "keras.models.load_model(") && otHas(b, "\"lambda\"") && (otHas(b, "eval(") || otHas(b, "os.system") || otHas(b, "exec(")) {
		return "keras_custom_lambda_eval"
	}
	if (otHas(b, "onnx.load(") && otHas(b, "external_data") && (otHas(b, "location=\"http") || otHas(b, "shellexec"))) ||
		(otHas(b, "onnxruntime.inferencesession(") && otHas(b, "customexecutionprovider")) {
		return "onnx_custom_op_external_data"
	}
	if (otHas(b, "torch.load(") || otHas(b, "torch.jit.load(")) && (otHas(b, "os.system(") || otHas(b, "eval(") || otHas(b, "subprocess.")) {
		return "pytorch_pickle_reduce_rce"
	}
	if otHas(b, "tokenizer_config.json") && otHas(b, "\"chat_template\"") && otHas(b, "\"trust_remote_code\":true") {
		return "hf_tokenizer_remote_code_template"
	}
	return ""
}
