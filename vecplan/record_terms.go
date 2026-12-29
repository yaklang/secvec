//go:build minirehs_regions

package vecplan

import "github.com/yaklang/minirehs/ragel"

// RecordTerms declares one union of independent record vocabularies.
// Bits are local to a track and are evidence for a structural consumer.
const (
	RecordJavaDanger = iota
	RecordJavaBenign
	RecordDotNetDanger
	RecordDotNetBenign
	RecordYAMLExpr0
	RecordYAMLExpr1
	RecordProto0
	RecordProto1
)

var recordTerms = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	add := func(bit int, terms ...string) {
		for _, t := range terms {
			spec = append(spec, ragel.LiteralBit{Bit: bit, Text: t})
		}
	}
	add(RecordJavaDanger,
		"invokertransformer", "chainedtransformer", "constanttransformer", "annotationinvocationhandler",
		"badattributevalueexpexception", "templatesimpl", "jdbcrosetimpl", "jdbcrowsetimpl",
		"com.sun.rowset.", "org.apache.commons.collections", "org.apache.commons.beanutils",
		"beancomparator", "org.apache.xalan.", "javax.management.",
		"java.lang.runtime", "java.lang.processbuilder", "javax.script.scriptengine",
		"org.springframework.beans.", "org.springframework.context.", "com.mchange.v2.",
		"com.caucho.", "com.zaxxer.hikari.", "ysoserial", "bcel.util.classloader", "jndidatasourcefactory", "rmi.server.",
		"remoteobjectinvocationhandler", "dgcimpl_stub", "unicastref", "priorityqueue",
	)
	add(RecordJavaBenign,
		"java.lang.string", "java.lang.integer", "java.lang.long", "java.lang.boolean",
		"java.lang.double", "java.lang.object", "java.util.arraylist", "java.util.hashmap",
		"java.util.linkedhashmap", "java.util.linkedlist", "java.util.date", "java.util.uuid",
		"java.util.locale", "java.math.bigdecimal", "java.time.", "com.example.", "org.example.",
		"org.apache.commons.pool2.", "com.acme.", "poolconfig",
	)
	add(RecordDotNetDanger,
		"objectdataprovider", "typeconfusedelegate", "windowsidentity", "activitysurrogateselector",
		"textformattingrunproperties", "expandedwrapper", "system.diagnostics.process",
		"system.web.ui.losformatter", "system.management.automation", "psobject",
		"assemblyinstaller", "xamlreader", "dataset", "datatable",
	)
	add(RecordDotNetBenign,
		"system.string", "system.int32", "system.int64", "system.boolean", "system.guid",
		"system.datetime", "system.decimal", "system.collections.generic.list",
	)
	add(RecordYAMLExpr0,
		"!!javax.", "!!java.", "!ruby/object:",
		"!!python/object", "!!python/name:",
		"!!com.sun.", "!!org.springframework.", "!!org.apache.",
	)
	add(RecordYAMLExpr1,
		"${jndi:", "${java:", "${env:",
		"${sys:", "#{t(java.", "${t(java.",
		`\u0024{`, `\x24{`,
	)
	add(RecordProto0,
		`"__proto__"`, `'__proto__'`, `.__proto__`,
		`__proto__[`, `__proto__.`,
		"constructor.prototype", "prototype.pollut", "class.module.classloader",
	)
	add(RecordProto1,
		"javax.naming.initialcontext", "java.lang.runtime",
		"scriptenginemanager", "javax.el.elprocessor",
	)
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}()

func RecordTerms() *ragel.LiteralMask { return recordTerms }
