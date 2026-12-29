//go:build minirehs_regions

package vecplan

import "github.com/yaklang/minirehs/ragel"

// fieldEnvelopes declares all security/serialization container framing
// signatures (Java, .NET BinaryFormatter/ViewState, PHP serialize, Python
// Pickle, Ruby Marshal, Hessian, XML, YAML, and Base64/Hex embedded envelopes)
// outside Minirehs so package ragel remains 100% domain-pure.
var fieldEnvelopes = ragel.WireContainerSpec{
	BinaryRules: []ragel.WireBinaryRule{
		{
			Format: ragel.WireFmtJava,
			MinLen: 4,
			Prefix: []byte{0xac, 0xed, 0x00, 0x05},
		},
		{
			Format: ragel.WireFmtDotNet,
			MinLen: 17,
			Prefix: []byte{0x00, 0x01, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff},
		},
		{
			Format: ragel.WireFmtDotNet,
			MinLen: 8,
			Prefix: []byte{0xff, 0x01},
		},
		{
			Format:  ragel.WireFmtPickle,
			MinLen:  4,
			Prefix:  []byte{0x80},
			ByteAt:  1,
			ByteMin: 0x02,
			ByteMax: 0x05,
		},
		{
			Format:  ragel.WireFmtRuby,
			MinLen:  4,
			Prefix:  []byte{0x04, 0x08},
			ByteAt:  2,
			ByteSet: ragel.BuildByteSetMask(`ouUc[{IeS:/Cl"`),
		},
		{
			Format:    ragel.WireFmtHessian,
			MinLen:    12,
			LeadSet:   ragel.BuildByteSetMask("HCc"),
			PrefixOff: 1,
			Prefix:    []byte{0x02, 0x00},
		},
	},
	HexRules: []ragel.WireHexRule{
		{
			Format:        ragel.WireFmtJava,
			MinLen:        8,
			LeadSet:       ragel.BuildByteSetMask(`aA\`),
			DecodedPrefix: []byte{0xac, 0xed, 0x00, 0x05},
		},
	},
	TextRules: []ragel.WireTextRule{
		{
			Kind:          ragel.WireTextColonLenQuoted,
			Format:        ragel.WireFmtPHP,
			CheckUnpacked: true,
			AllowPlus:     true,
			LeadSet:       ragel.BuildByteSetMask("OoCc"),
		},
		{
			Kind:          ragel.WireTextColonLenBraced,
			Format:        ragel.WireFmtPHPArray,
			SkipIfFormats: ragel.WireFmtPHP,
			CheckUnpacked: true,
			LeadSet:       ragel.BuildByteSetMask("a"),
		},
		{
			Kind:           ragel.WireTextEmbeddedColonLenQuoted,
			Format:         ragel.WireFmtPHP,
			SkipIfFormats:  ragel.WireFmtPHP | ragel.WireFmtPHPArray,
			AllowPlus:      true,
			NeedByte:       '{',
			LeadSet:        ragel.BuildByteSetMask("OoCc"),
			PreBoundarySet: ragel.BuildByteSetMask(`{;"' =`),
		},
		{
			Kind:         ragel.WireTextAngleMarkup,
			Format:       ragel.WireFmtXML,
			FoldPrefixes: []string{"<?xml", "<!doctype"},
		},
		{
			Kind:     ragel.WireTextMarkerSet,
			Format:   ragel.WireFmtYAML,
			NeedByte: '!',
			Markers:  []string{"!!", "!ruby/"},
		},
		{
			Kind:     ragel.WireTextLeadWithByte,
			Format:   ragel.WireFmtPickle,
			LeadSet:  ragel.BuildByteSetMask("c("),
			NeedByte: '\n',
		},
	},
	EncodedPrefixes:       []string{"rO0AB", "H4sI", "eJx", "Tzo", "YTo", "gASV", "BAh", "/wEP", "/wEY"},
	SkipPureBase64Formats: ragel.WireFmtXML | ragel.WireFmtYAML | ragel.WireFmtCompactJWS,
	EnableCompactJWS:      true,
}

const (
	SlotJavaDanger = iota
	SlotJavaBenign
	SlotDotNetDanger
	SlotDotNetBenign
	SlotPHPDanger
	SlotPHPBenign
	SlotPickleDanger
	SlotPickleBenign
	SlotRubyDanger
	SlotXMLDanger
	SlotXMLBenign
	SlotYAMLExpr
	SlotProtoFactory
)

// ContainerPlan binds format dictionaries to their grammar. The short
// masks are also shared by record-level evidence consumers.
type ContainerPlan struct {
	Formats          *ragel.WireFormatPlan
	KeyJavaDanger    *ragel.LiteralMask
	KeyJavaBenign    *ragel.LiteralMask
	KeyDotNetDanger  *ragel.LiteralMask
	KeyDotNetBenign  *ragel.LiteralMask
	ExprMask         *ragel.LiteralMask
	ProtoFactoryMask *ragel.LiteralMask
}

// CompileContainers declares the field language together with the
// independently shared address grammar. No package init patching.
func CompileContainers(destinationSyntax *ragel.ReferencePlan) ContainerPlan {
	var result ContainerPlan
	mustMask := func(terms ...string) *ragel.LiteralMask {
		bits := make([]ragel.LiteralBit, len(terms))
		for i, t := range terms {
			bits[i] = ragel.LiteralBit{Bit: i % 64, Text: t}
		}
		m, err := ragel.CompileLiteralMask(bits)
		if err != nil {
			panic(err)
		}
		return m
	}
	javaDanger := mustMask(
		"invokertransformer", "chainedtransformer", "constanttransformer", "annotationinvocationhandler",
		"badattributevalueexpexception", "templatesimpl", "jdbcrosetimpl", "jdbcrowsetimpl",
		"com.sun.rowset.", "org.apache.commons.collections", "org.apache.commons.beanutils",
		"beancomparator", "org.apache.xalan.", "javax.management.",
		"java.lang.runtime", "java.lang.processbuilder", "javax.script.scriptengine",
		"org.springframework.beans.", "org.springframework.context.", "com.mchange.v2.",
		"com.caucho.", "com.zaxxer.hikari.", "ysoserial", "bcel.util.classloader", "jndidatasourcefactory", "rmi.server.",
		"remoteobjectinvocationhandler", "dgcimpl_stub", "unicastref", "priorityqueue",
	)
	javaBenign := mustMask(
		"java.lang.string", "java.lang.integer", "java.lang.long", "java.lang.boolean",
		"java.lang.double", "java.lang.object", "java.util.arraylist", "java.util.hashmap",
		"java.util.linkedhashmap", "java.util.linkedlist", "java.util.date", "java.util.uuid",
		"java.util.locale", "java.math.bigdecimal", "java.time.", "com.example.", "org.example.",
		"org.apache.commons.pool2.", "com.acme.", "poolconfig",
	)
	dotnetDanger := mustMask(
		"objectdataprovider", "typeconfusedelegate", "windowsidentity", "activitysurrogateselector",
		"textformattingrunproperties", "expandedwrapper", "system.diagnostics.process",
		"system.web.ui.losformatter", "system.management.automation", "psobject",
		"assemblyinstaller", "xamlreader", "dataset", "datatable",
	)
	dotnetBenign := mustMask(
		"system.string", "system.int32", "system.int64", "system.boolean", "system.guid",
		"system.datetime", "system.decimal", "system.collections.generic.list",
	)
	phpDanger := mustMask(
		"__wakeup", "__destruct", "__tostring", "guzzlehttp", "monolog", "symfony",
		"laravel", "illuminate", "zend", "swift_", "phpunit", "dompdf", "tcpdf",
		"phar://", "system", "passthru", "shell_exec", "eval", "popen", "proc_open",
	)
	phpBenign := mustMask(`o:8:"stdclass":`, `o:8:"datetime":`, `o:17:"datetimeimmutable":`, `o:12:"dateinterval":`, `o:12:"datetimezone":`)
	pickleDanger := mustMask(
		"os\nsystem", "posix\nsystem", "nt\nsystem", "subprocess", "builtins\neval",
		"builtins\nexec", "__builtin__", "eval", "exec", "popen", "commands", "webbrowser",
		"\x8c\x02os", "\x8c\x05posix", "\x8c\x06system", "os\x8c\x06system", "posix\x8c\x06system",
	)
	pickleBenign := mustMask(
		"datetime\ndate", "datetime\ntime", "datetime\ndatetime", "datetime\ntimedelta",
		"decimal\ndecimal", "builtins\nset", "builtins\nfrozenset", "collections\nordereddict",
		"\x8c\x08datetime", "\x8c\x07decimal", "datetime",
	)
	rubyDanger := mustMask(
		"gem::installer", "gem::specfetcher", "gem::requirement", "activesupport::deprecation",
		"::erb", "\x03erb", "net::writeadapter", "open3",
	)
	xmlDanger := mustMask(
		"<!entity", "xi:include", "<esi:include", "xsl:stylesheet",
		"<!--#exec", "<!--#include", "<java version=", "java.beans.xmldecoder",
		"<dynamic-proxy", "class=\"java.lang.processbuilder",
		"com.alibaba.druid.pool.druiddatasource", "classpathxmlapplicationcontext", "filesystemxmlapplicationcontext",
		"jnditemplate", "org.springframework.context.support.",
	)
	xmlBenign := mustMask(
		"<groovy.util.mapentry>", "<map><entry>", "<linked-hash-map>", "<java.util.hashmap>",
	)
	// The standalone expression check needs only bit 1. Keeping these
	// terms separate also bounds its packed literal plan to 64 bytes.
	expressions := []ragel.LiteralBit{
		{Bit: 1, Text: "${jndi:"}, {Bit: 1, Text: "${java:"}, {Bit: 1, Text: "${env:"},
		{Bit: 1, Text: "${sys:"}, {Bit: 1, Text: "#{t(java."}, {Bit: 1, Text: "${t(java."},
		{Bit: 1, Text: `\u0024{`}, {Bit: 1, Text: `\x24{`},
	}
	exprOnly, err := ragel.CompileLiteralMask(expressions)
	if err != nil {
		panic(err)
	}
	yamlExpr, err := ragel.CompileLiteralMask(append([]ragel.LiteralBit{
		{Bit: 0, Text: "!!javax."}, {Bit: 0, Text: "!!java."}, {Bit: 0, Text: "!ruby/object:"},
		{Bit: 0, Text: "!!python/object"}, {Bit: 0, Text: "!!python/name:"},
		{Bit: 0, Text: "!!com.sun."}, {Bit: 0, Text: "!!org.springframework."}, {Bit: 0, Text: "!!org.apache."},
	}, expressions...))
	if err != nil {
		panic(err)
	}
	protoFactory, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: `"__proto__"`}, {Bit: 0, Text: `'__proto__'`}, {Bit: 0, Text: `.__proto__`},
		{Bit: 0, Text: `__proto__[`}, {Bit: 0, Text: `__proto__.`},
		{Bit: 0, Text: "constructor.prototype"}, {Bit: 0, Text: "prototype.pollut"}, {Bit: 0, Text: "class.module.classloader"},
		{Bit: 1, Text: "javax.naming.initialcontext"}, {Bit: 1, Text: "java.lang.runtime"},
		{Bit: 1, Text: "scriptenginemanager"}, {Bit: 1, Text: "javax.el.elprocessor"},
	})
	if err != nil {
		panic(err)
	}
	jwtKidDanger := mustMask("../", `..\`, ";", "|", "/etc/", "/proc/", "/dev/null", "' union ", `" union `)
	jwtURL := mustMask("http://", "file://", "gopher://", "127.0.0.1", "169.254.", "localhost", "oast", "attacker", "evil.", "burpcollaborator")
	jwtReinf := mustMask(`"admin"`, `"superuser"`, `"root"`, `"role":"admin"`, `"is_admin":true`, `"admin":true`)

	result.KeyJavaDanger = javaDanger
	result.KeyJavaBenign = javaBenign
	result.KeyDotNetDanger = dotnetDanger
	result.KeyDotNetBenign = dotnetBenign
	result.ExprMask = exprOnly
	result.ProtoFactoryMask = protoFactory

	p, err := ragel.CompileWireFormatPlan(ragel.WireFormatSpec{
		Containers: fieldEnvelopes,
		Masks: [ragel.WireFormatMaxMasks]*ragel.LiteralMask{
			SlotJavaDanger:   javaDanger,
			SlotJavaBenign:   javaBenign,
			SlotDotNetDanger: dotnetDanger,
			SlotDotNetBenign: dotnetBenign,
			SlotPHPDanger:    phpDanger,
			SlotPHPBenign:    phpBenign,
			SlotPickleDanger: pickleDanger,
			SlotPickleBenign: pickleBenign,
			SlotRubyDanger:   rubyDanger,
			SlotXMLDanger:    xmlDanger,
			SlotXMLBenign:    xmlBenign,
			SlotYAMLExpr:     yamlExpr,
			SlotProtoFactory: protoFactory,
		},
		MaskFormatGate: [ragel.WireFormatMaxMasks]ragel.WireFormatBits{
			SlotJavaDanger:   ragel.WireFmtJava | ragel.WireFmtHessian,
			SlotJavaBenign:   ragel.WireFmtJava | ragel.WireFmtHessian,
			SlotDotNetDanger: ragel.WireFmtDotNet,
			SlotDotNetBenign: ragel.WireFmtDotNet,
			SlotPHPDanger:    ragel.WireFmtPHP | ragel.WireFmtPHPArray,
			SlotPHPBenign:    ragel.WireFmtPHP,
			SlotPickleDanger: ragel.WireFmtPickle,
			SlotPickleBenign: ragel.WireFmtPickle,
			SlotRubyDanger:   ragel.WireFmtRuby,
			SlotXMLDanger:    ragel.WireFmtXML,
			SlotXMLBenign:    ragel.WireFmtXML,
			SlotYAMLExpr:     ragel.WireFmtYAML,
			SlotProtoFactory: ragel.WireFmtJava | ragel.WireFmtXML | ragel.WireFmtYAML,
		},
		JWSKeyIDMask:   jwtKidDanger,
		JWSURLMask:     jwtURL,
		JWSSampleMask:  jwtReinf,
		Reference:      destinationSyntax,
		MaxDecompBytes: 16384,
	})
	if err != nil {
		panic(err)
	}
	result.Formats = p
	return result
}
