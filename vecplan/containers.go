package vecplan

import "github.com/yaklang/minirehs/ragel"

// ContainerPlan subscribes to necessary lexical shapes, never to the
// spelling of a completed field. A hit requests further grammar evidence.
// It cannot by itself classify a field or decide a model coordinate.
type ContainerPlan struct {
	callable ragel.FlagID

	shape, escape, php, links                       ragel.FlagID
	tuple, dotted, terminal, line, magic, hex, attr ragel.FlagID
}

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
)

var containerMask = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	add := func(id int, terms ...string) {
		for _, s := range terms {
			spec = append(spec, ragel.LiteralBit{Bit: id, Text: s})
		}
	}
	add(conPHP, "o:", "c:")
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
	add(conCompiler, "__halt_compiler")
	add(conScheme, "://")
	add(conPercentScheme, "%3a%2f%2f")
	add(conRuntimeTail, "invokertransformer", "instantiatetransformer", "clonetransformer", "prototypetransformer", "prototypeclonefactory", "prototypeserializationfactory", "instantiatefactory", "chainedtransformer", "constanttransformer")

	add(conDTDExternal, "system", "public")
	add(conEntity, "<!entity")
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

// RegisterContainers shares the action machine's AC dictionary and consumes
// small regular languages in the same transition stream.
func RegisterContainers(b *ragel.Builder) ContainerPlan {

	c := ContainerPlan{tuple: b.ObservationFlag(), dotted: b.ObservationFlag(), terminal: b.ObservationFlag(), line: b.ObservationFlag(), magic: b.ObservationFlag(), hex: b.ObservationFlag(), attr: b.ObservationFlag()}
	c.registerLanguages(b)
	c.registerBinary(b)

	return c
}

type ContainerFacts struct {
	namedTag                   bool
	callable, signature, token bool

	shape, escape, php, links                       bool
	terms                                           uint64
	tuple, dotted, terminal, line, magic, hex, attr bool
}

func (c ContainerPlan) Read(acts ragel.ActionFacts, t ragel.TrackKind, a ragel.FlowActions) (ContainerFacts, bool) {
	src, ok := a.Language(t, spellingSource)
	m := src.Terms
	if !ok || !acts.Available(t) {
		return ContainerFacts{}, false
	}
	return ContainerFacts{src.Scoped[0]&(1<<conTypeNames) != 0, acts.Flag(t, c.callable), encodedSpan(src), pendingIdentity(src.Radix), acts.Flag(t, c.shape), acts.Flag(t, c.escape), acts.Flag(t, c.php), acts.Flag(t, c.links), m[0], acts.Flag(t, c.tuple), acts.Flag(t, c.dotted), acts.Flag(t, c.terminal), acts.Flag(t, c.line), acts.Flag(t, c.magic), acts.Flag(t, c.hex), acts.Flag(t, c.attr)}, true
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
	php := has('"') && has(':') && m[0]&(0x3ff<<'0') != 0 && f.has(conPHP) && f.php
	if direct && (f.has(conType) || f.has(conPrototype) || f.has(conConstructor) && f.has(conProperty) || f.has(conFactory) || php) {
		return true
	}
	element := f.namedTag || f.has(conEndpointNames) || f.has(conElementDescriptor)
	if has('<') && (xmlNodes(f.terms) || f.has(conComment) && xmlSpelling(a, tr, spellingPlainXML) || element && f.dotted || java && f.has(conClass) && f.attr && f.links) {
		return true
	}
	if f.escape || f.has(conBreak) || quotedEscape && f.has(conQuote) {
		if f.escapedText(a, tr) {
			return true
		}
	}
	return has(0xc2) && has(0xc3) && has(5) || f.has(conYAML) && (javaTerms || f.has(conRuby) || f.has(conYAMLBinding) || f.has(conScriptType)) || java && has('[') && has(',') && dot && f.tuple || f.has(conExternal) && f.has(conSerial) || f.hex
}

// Binary covers the small set of consecutive magic bytes or an ASCII
// record whose first two operands are separate identifier lines.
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
func (f ContainerFacts) Binary() bool { return f.magic || f.terminal && f.line }

func (c ContainerPlan) registerBinary(b *ragel.Builder) {
	b.DefineParallelDFA("shape_binary_header", true, func(d *ragel.ParallelDFABuilder) {
		start, ok := d.Start(), d.NewState("observed")
		magic := ragel.EffectSetFlag(c.magic)
		// The checksum header includes a CMF byte and a constrained flag byte.
		// Rejecting an impossible pair needs no materialized field prefix.
		for _, hi := range []byte{0x28, 0x38, 0x48, 0x58, 0x68, 0x78} {
			next := d.NewState("")
			d.OnByte(start, hi, next)
			for lo := 0; lo < 256; lo++ {
				if lo&32 == 0 && (int(hi)*256+lo)%31 == 0 {
					d.OnByte(next, byte(lo), ok, magic)
				}
			}
			if hi == 'H' {
				d.OnRange(next, 1, 2, ok, magic)
			}
		}
		for _, h := range []struct{ hi, a, z byte }{{0xac, 0xed, 0xed}, {0x80, 1, 5}, {0x1f, 0x8b, 0x8b}, {4, 8, 8}, {0, 1, 1}, {0xff, 1, 1}, {'c', 1, 2}, {'M', 't', 't'}} {
			next := d.NewState("")
			d.OnByte(start, h.hi, next)
			d.OnRange(next, h.a, h.z, ok, magic)
		}
	})
	b.DefineParallelDFA("shape_identifier_header", true, func(d *ragel.ParallelDFABuilder) {
		const id = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_."
		op, word, cr, yes := d.NewState("op"), d.NewState("word"), d.NewState("cr"), d.NewState("accepted")
		d.OnSet(d.Start(), "ci", op)
		d.OnByte(d.Start(), '(', yes, ragel.EffectSetFlag(c.terminal))
		d.OnSet(op, id, word)
		d.OnSet(word, id, word)
		for _, k := range []ragel.DFAState{word, cr} {
			d.OnByte(k, '\r', cr)
			d.OnByte(k, '\n', yes, ragel.EffectSetFlag(c.terminal))
		}
	})
	b.DefineParallelDFA("shape_identifier_line", true, func(d *ragel.ParallelDFABuilder) {
		const id = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_."
		s, lf, word, cr := d.Start(), d.NewState("lf"), d.NewState("name"), d.NewState("cr")
		for _, k := range []ragel.DFAState{s, lf, word, cr} {
			d.OnDefault(k, s)
		}
		d.OnSet(lf, id, word)
		d.OnSet(word, id, word)
		d.OnByte(s, '\n', lf)
		d.OnByte(lf, '\n', lf)
		for _, k := range []ragel.DFAState{word, cr} {
			d.OnByte(k, '\r', cr)
			d.OnByte(k, '\n', lf, ragel.EffectSetFlag(c.line))
		}
	})
	// A text stream may separate octets with horizontal whitespace,
	// but cannot split either hex digit from its partner.
	b.DefineParallelDFA("shape_hex_header", true, func(d *ragel.ParallelDFABuilder) {
		s := d.Start()
		first := d.NewState("a")
		d.OnSet(s, "aA", first)
		d.OnDefault(s, s)
		prev := first
		for i, cases := range []string{"cC", "eE", "dD", "0", "0", "0", "5"} {
			d.OnSet(prev, "aA", first)
			d.OnDefault(prev, s)
			if i&1 == 1 {
				d.OnSet(prev, " \t", prev)
			}
			if i == 6 {
				d.OnSet(prev, cases, s, ragel.EffectSetFlag(c.hex))
				break
			}
			next := d.NewState("")
			d.OnSet(prev, cases, next)
			prev = next
		}
	})
}
