package vecplan

import "github.com/yaklang/minirehs/ragel"

const (
	conPHP = iota
	conType
	conPrototype
	conConstructor
	conProperty
	conFactory
	conYAML
	conXML
	conComment
	conEscape
	conBreak
	conQuote
	conSerial
	conExternal
	conClass
	_ // former unscoped address term group
	conCompiler
	conScheme
	conPercentScheme
	conDescriptor
	conEscapedObject
	conRuntimeTail

	conDTDExternal
	conEntity
	conScriptType
	conRuby
	conYAMLBinding

	conSchemeShort
	conBind
	conBindColumn
	conEncodedOpener
	conExpressionChange
	conHeadToken
	conJavaRoot
	conTypeNames
	conEndpointNames
	conElementDescriptor
	conJavaAction
	conJavaBinding
	conOpenExpression
	conSpelledByte
	conExpressionTerm
	conDoc
	conCatalog
	conCatalogDomain
	conNonCatalog
	conDotEscape
	conClassModule
	conSchemeFour
	conSchemeFive
	conSchemeSix
	conLatinHeader
	conAssembly
	conFramework
	conXStream
	conTypeAttribute
	conScripting
	conContainerField
	conEscapedConcat
	conAllowedPair
	conCustom
	conBuiltin
)

var containerMask = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	add := func(id int, terms ...string) {
		for _, s := range terms {
			spec = append(spec, ragel.LiteralBit{Bit: id, Text: s})
		}
	}
	add(conPHP, "o:", "c:")
	add(conCustom, "c:")
	add(conBuiltin, "&amp;", "&lt;", "&gt;", "&apos;", "&quot;")
	add(conType, "\"$type\"", "\"__type\"", "\"@type\"", "\"@class\"")
	add(conPrototype, "\"__proto__\"")
	add(conConstructor, "\"constructor\"")
	add(conProperty, "\"prototype\"")
	add(conFactory, "runtime.invokertransformer", "functors.invokertransformer", "functors.instantiatefactory")
	add(conYAML, "!!", "!ruby/", "!<tag:yaml.org,2002:")
	add(conTypeNames, TypeNames()...)
	add(conEndpointNames, EndpointNames()...)
	add(conElementDescriptor, "<[", "<L")
	add(conJavaRoot, "<java")
	add(conJavaAction, "<object", "<new", "xmldecoder")
	add(conJavaBinding, "class=", "<void")
	add(conOpenExpression, "{{", "{%", "#{", "%{", "$"+"{")
	add(conSpelledByte, "\\x", "\\u00", "\\0", "\\1", "\\2", "\\3", "\\4", "\\5", "\\6", "\\7")
	add(conExpressionTerm, ExpressionTerms()...)
	add(conXML, "<bean", "<dynamic-proxy", "<event-handler", "<sorted-set")
	add(conComment, "<!--")
	add(conEscape, "\\u00", "\\x")
	add(conDescriptor, "\"[", "'[", "<[", "\"L", "'L", "<L")
	add(conEscapedObject, "__proto__", "constructor", "@type", "@class", "$type", "__type", "!ruby", "o:", "c:")
	add(conBreak, "\\n")
	add(conQuote, "\\\"")
	add(conSerial, "ro0ab")
	add(conExternal, "@deserialize:")
	add(conClass, "class")
	add(conTypeAttribute, "class=", "type=")
	add(conScripting, "python/object", "python/name", "python/module")
	add(conFramework, CLRStreamNames()...)
	add(conAssembly, "\"$type\"", "\"__type\"")
	add(conXStream, "<dynamic-proxy", "<event-handler")
	add(conContainerField, "<bean")
	add(conEscapedConcat, "\\_", "\\#", "\\x", "\\u00")
	add(conCompiler, "__halt_compiler")
	add(conScheme, "://")
	add(conPercentScheme, "%3a%2f%2f")
	add(conRuntimeTail, runtimeNames[:]...)

	add(conDTDExternal, "system", "public")
	add(conEntity, "<!entity")
	add(conLatinHeader, "\xc2\xac\xc3\xad\x00\x05")
	for _, pair := range stackOperands().Pairs {
		add(conAllowedPair, "c"+pair[0]+"\n"+pair[1]+"\n")
	}
	add(conDoc, "<!doctype")
	add(conCatalog, "-//w3c//", "-//apple//", "-//sun microsystems//", "-//apache", "-//oasis//", "-//hibernate//", "-//mybatis.org//", "-//spring//", "-//jboss//", "-//ietf//", "-//wapforum//", "-//netscape//", "-//freedesktop//")
	add(conCatalogDomain, "w3.org/", "apple.com/", "java.sun.com/", "oracle.com/", "apache.org/", "oasis-open.org/", "hibernate.org/", "mybatis.org/", "springframework.org/", "jboss.org/", "freedesktop.org/")
	add(conNonCatalog, "file:", "ftp://", "php:", "expect:", "jar:", "netdoc:", "gopher:")
	add(conDotEscape, "\\u002e", "%2e", "%25")
	add(conClassModule, "class.module.classloader")
	add(conScriptType, "scriptengine")
	add(conRuby, "!ruby")
	add(conYAMLBinding, "php/object", "python/object", "python/name", "python/module")

	add(conSchemeShort, "rmi://")
	add(conSchemeFour, "http://", "dict://", "ldap://", "tftp://")
	add(conSchemeFive, "https://", "ldaps://")
	add(conSchemeSix, "gopher://", "netdoc://")
	add(conBind, "*)(", ")(|(", ")(&(")
	add(conBindColumn, "uid=", "cn=", "mail=", "objectclass=", "userpassword", "samaccountname", "memberof=", "=*)")
	add(conEncodedOpener, "%7b%7b", "%7b%25", "%23%7b", "%24%7b", "%25%7b")
	add(conExpressionChange, "\\_", "\\#", "\\x", "\\u00", "\\0", "\\1", "\\2", "\\3", "\\4", "\\5", "\\6", "\\7", "'~", "\"~", "'+", "\"+", "' ~", "\" ~", "' +", "\" +")
	add(conHeadToken, "eyj")
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}()

// ContainerFacts borrows no input. The same language output supplies
// preconditions and committed grammar events. No auxiliary search program
// runs in the model's action alphabet.
type ContainerFacts struct {
	terms, forms                            uint64
	namedTag, signature, token, binary, hex bool
}

func Containers(a ragel.FlowActions, t ragel.TrackKind) (ContainerFacts, bool) {
	src, ok := a.Language(t, spellingSource)
	if !ok {
		return ContainerFacts{}, false
	}
	return ContainerFacts{
		terms: src.Terms[0], forms: src.Forms, namedTag: src.Scoped[0]&(1<<conTypeNames) != 0,
		signature: encodedSpan(src), token: pendingIdentity(src.Radix), binary: directSpelling(src), hex: src.HexRun,
	}, true
}

func (f ContainerFacts) has(i int) bool { return f.terms&(1<<i) != 0 }
func (f ContainerFacts) Compiler() bool { return f.has(conCompiler) }

// Text asks whether any of the text grammars can affect the vector.
// The classifier may still need non-threatening metadata in other modes.
func (f ContainerFacts) Text(a ragel.FlowActions, tr ragel.TrackKind, m *[4]uint64, direct, quotedEscape bool) bool {
	has := func(c byte) bool { return m[c>>6]&(uint64(1)<<(c&63)) != 0 }
	dot := has('.')
	javaTerms := f.has(conTypeNames) || f.has(conEndpointNames)
	java := javaTerms || f.has(conDescriptor) && (has('[') || has(';'))
	php := has('"') && has(':') && m[0]&(0x3ff<<'0') != 0 && f.has(conPHP) && f.forms&formPHP != 0
	if direct && (f.has(conType) || f.has(conPrototype) || f.has(conConstructor) && f.has(conProperty) || f.has(conFactory) || php) {
		return true
	}
	element := f.namedTag || f.has(conEndpointNames) || f.has(conElementDescriptor)
	if has('<') && (xmlNodes(f.terms) || f.has(conComment) && xmlSpelling(a, tr, spellingPlainXML) || element && f.forms&formElement != 0 || java && f.has(conClass) && f.forms&formAttribute != 0) {
		return true
	}
	if f.has(conEscape) || f.has(conBreak) || quotedEscape && f.has(conQuote) {
		if f.escapedText(a, tr) {
			return true
		}
	}
	return has(0xc2) && has(0xc3) && has(5) || f.has(conYAML) && (javaTerms || f.has(conRuby) || f.has(conYAMLBinding) || f.has(conScriptType)) || java && has('[') && has(',') && dot && f.forms&formTuple != 0 || f.has(conExternal) && f.has(conSerial) || f.hex
}

func (f ContainerFacts) EncodedForm() bool { return f.signature }
func (f ContainerFacts) Expression(a ragel.FlowActions, tr ragel.TrackKind) bool {
	raw, joined := spellingSource, spellingJoined
	if !f.has(conOpenExpression) {
		if !f.has(conEncodedOpener) {
			return false
		}
		raw, joined = spellingForm, spellingJoinedForm
	}
	m, ok := a.Language(tr, raw)
	if !ok {
		return true
	}
	if m.Terms[0]&(1<<conOpenExpression) == 0 || m.Terms[0]&(1<<conExpressionChange) == 0 {
		return false
	}
	if m.Terms[0]&(1<<conSpelledByte) != 0 {
		return true
	}
	// Quote concatenation and protected underscores can remove only
	// separators. None of those separators belongs to a required word.
	g, ok := a.Language(tr, joined)
	return !ok || g.Terms[0]&(1<<conExpressionTerm) != 0
}
func (f ContainerFacts) MarkupIdentity() bool {
	return f.has(conHeadToken) && f.token || f.has(conBind) && f.has(conBindColumn)
}
func (f ContainerFacts) RuntimeTail() bool { return f.has(conRuntimeTail) }
func (f ContainerFacts) SubsetDeclaration() bool {
	return f.has(conEntity) || f.has(conDTDExternal) || f.has(conComment)
}
func (f ContainerFacts) Binary() bool { return f.binary }
