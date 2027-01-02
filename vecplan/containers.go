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
	conTagLead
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
	_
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
	conEscapeUnicode
	conAllowedPair
	conCustom
	conBuiltin
	conPercentMarker
	conAmpMarker
)

// The second word refines the independent tags from the first.
// No additional text matcher is needed for these role distinctions.
const (
	detailFast = 64 + iota
	detailClass
	detailPython
	detailPHP
	detailProxy
	detailHandler
	detailBean
	detailDescriptor
	detailRestricted
	detailExpansion
	detailRubyBinding
	detailInvocation
	detailClose
	_ // reserved
	detailPHPKey
	detailPHPValue
	detailXMLExec
	detailNativeLibrary
	detailWrappedStack
	detailLongName
	detailModule
)

var containerMask = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	add := func(id int, terms ...string) {
		for _, s := range terms {
			spec = append(spec, ragel.LiteralBit{Bit: id, Text: s})
		}
	}
	add(detailNativeLibrary, JavaStreamNames()...)
	for i := byte(1); i <= 5; i++ {
		add(detailWrappedStack, "\xc2\x80"+string([]byte{i}))
	}
	add(detailLongName, "os.system", "posix.system", "subprocess.popen", "builtins.eval", "builtins.exec", "__builtin__.eval")
	add(detailModule, "os", "posix", "nt", "subprocess", "builtins", "__builtin__", "importlib", "commands", "pty", "marshal", "codecs")
	add(detailFast, "\"@type\"")
	add(detailClass, "\"@class\"")
	add(detailPython, "!!python/object", "!!python/name", "!!python/module", "!<tag:yaml.org,2002:python/object", "!<tag:yaml.org,2002:python/name", "!<tag:yaml.org,2002:python/module")
	add(detailPHP, "!!php/object", "!<tag:yaml.org,2002:php/object")
	add(detailProxy, "<dynamic-proxy", "<sorted-set", "<event-handler")
	add(detailHandler, "<handler", "<interface>", "processbuilder", "eventhandler")
	add(detailXMLExec, "processbuilder", "runtime", "exec", "socket", "urlclassloader", "fileoutputstream", "jndi")
	add(detailPHPKey, "\"cmd\"", "\"command\"", "\"exec\"", "\"shell\"")
	add(detailPHPValue, "\"id\"", "\"whoami\"", "\"uname\"", "\"ls\"")
	add(detailBean, "<bean")
	add(detailDescriptor, "<java", "<object")
	add(detailRestricted, "java.util.PriorityQueue", "java.lang.Class", "java.lang.Thread", "java.lang.System", "sun.", "jdk.", "javax.management.", "javax.naming.", "javax.script.", "javax.xml.transform.", "java.rmi.", "java.security.", "java.lang.reflect.", "java.lang.invoke.", "org.apache.shiro.crypto.", "org.apache.shiro.auth", "org.springframework.aop.", "org.springframework.beans.", "org.springframework.context.", "org.springframework.expression.", "weblogic.", "jboss.", "bsh.", "ognl.", "freemarker.", "org.apache.velocity.")
	add(detailRubyBinding, "gem::", "erb", "deprecatedinstancevariableproxy", "activesupport::", "net::writeadapter", "net::bufferedio", "webrick", "drb::", "open3", "kernel", "tempfile", "rack::")
	add(detailInvocation, "apply:", "new:", "os.", "posix.", "subprocess.", "builtins.", "eval", "exec", "os.system", "subprocess", "popen")
	add(detailClose, "</")
	add(detailExpansion, "&#x25;", "&#37;")
	add(conTagLead, "<")
	add(conPercentMarker, "%")
	add(conAmpMarker, "&")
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
	add(conExpressionTerm, ExpressionTerms()...)
	add(conXML, "<bean", "<dynamic-proxy", "<event-handler", "<sorted-set")
	add(conComment, "<!--")
	add(conEscape, "\\u00", "\\x")
	add(conEscapeUnicode, "\\u")
	add(conDescriptor, "\"[", "'[", "<[", "\"L", "'L", "<L")
	add(conEscapedObject, "__proto__", "constructor", "@type", "@class", "$type", "__type", "!ruby", "o:", "c:")
	add(conBreak, "\\n")
	add(conQuote, "\\\"")
	add(conSerial, "ro0ab")
	add(conExternal, "@deserialize:")
	add(conClass, "class")
	add(conTypeAttribute, " class", "\tclass", "\nclass", "\rclass")
	add(conScripting, "python/object", "python/name", "python/module")
	add(conFramework, CLRStreamNames()...)
	add(conAssembly, "\"$type\"", "\"__type\"")
	add(conXStream, "<dynamic-proxy", "<event-handler")
	add(conContainerField, "<bean")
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
	add(conExpressionChange, "\\", "'~", "\"~", "'+", "\"+", "' ~", "\" ~", "' +", "\" +")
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
	hit, known := f.ExpressionRecord(a, tr)
	return hit || !known
}

func (f ContainerFacts) MarkupIdentity() bool {
	return f.has(conHeadToken) && f.token || f.has(conBind) && f.has(conBindColumn)
}
func (f ContainerFacts) RuntimeTail() bool { return f.has(conRuntimeTail) }
func (f ContainerFacts) SubsetDeclaration() bool {
	return f.has(conEntity) || f.has(conDTDExternal) || f.has(conComment)
}
func (f ContainerFacts) Binary() bool { return f.binary }
