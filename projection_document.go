package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

const (
	projectionDisposition uint64 = 1 << iota
	projectionForm
	projectionActive
	projectionDoctype
	projectionPublic
	projectionEmbedded
	projectionEscapeLead
	projectionHexVersion
	projectionClassAuth
	projectionRuntime
	projectionFooter
	projectionFrame
	projectionAuthHost
	projectionExprOpen
	projectionStructLead
	projectionXMLClass
	projectionPctMagic
)

var projectionDocumentTerms = compileTermGroups(buildProjectionDocumentTerms())

func buildProjectionDocumentTerms() [][]string {
	structLeads := []string{
		"@type", "@class", "$type", "__type", "__proto__", "\"constructor",
		"invokertransformer", "instantiatefactory",
		"!!", "!ruby", "tag:yaml.org",
		"<java", "<bean", "<dynamic-proxy", "<event-handler", "<sorted-set", "<object", "<new", "<!--",
		"@deserialize:", "ro0ab", "\xc2\xac\xc3\xad",
		"\\u", "\\x",
		"o:+", "c:+",
	}
	for d := byte('0'); d <= '9'; d++ {
		structLeads = append(structLeads, string([]byte{'o', ':', d}), string([]byte{'c', ':', d}))
	}
	return [][]string{
		{"content-disposition:"}, {"form-data"},
		{"set-cookie:", "location:", "http/1.1 ", "http/1.0 ", "access-control-allow-origin:", "x-xss-protection:", "refresh:"},
		{"<!doctype"}, {`public "-//`},
		{"<!entity", "xi:include", "file:", "gopher:", "php:", "expect:", "jar:", "netdoc:"},
		{"\\u", "%u", "%25u", "%c", "%d", "%e", "%f", "%25c", "%25d", "%25e", "%25f", "&#"},
		{"0005"},
		{"eyJ", "*)(", ")(|(", ")(&("},
		{"runtime.", "org.apache.commons.collections"},
		{"GBMB", "__halt_compiler"},
		{"<iframe"},
		{"localhost", "metadata", "kubernetes", "instance-data", "localtest.me", "lvh.me", "vcap.me", "nip.io", "xip.io", "sslip.io", "%3a%2f%2f"},
		{"{{", "{%", "#{", "%{", "${", "%7b%7b", "%7b%25", "%23%7b", "%24%7b", "%25%7b"},
		structLeads,
		{"class=", " class", "\tclass", "\nclass", "\rclass"},
		{"%0", "%1", "%2f", "%2b", "%4", "%5", "%6", "%7", "%8", "%a", "%f", "%30", "%31", "%32", "%33", "%34", "%35", "%36", "%37", "%38", "%39"},
	}
}

// The MIME wire grammar trims exactly SP, HTAB, CR and LF. A candidate
// must have a non-padding byte at offset >=31 from its first dash.
// The automaton dies on the first incompatible byte. It has no EOF
// replay, bounded or otherwise, even for a long run of leading padding.
func registerProjectionDocuments(b *ragel.Builder, f *payloadFlagIDs) {
	b.ObserveMasks(projectionDocumentTerms.LiteralMask)
	f.multipartSpan = b.ObservationFlag()
	f.encodedLead = b.ObservationFlag()
	f.tupleLead = b.ObservationFlag()
	f.xmlFQCN = b.ObservationFlag()
	f.authRiskLead = b.ObservationFlag()
	f.escPickleLead = b.ObservationFlag()
	f.hexMagicLead = b.ObservationFlag()

	// Case-sensitive Base64/serialization transport prefixes derived directly
	// from fieldplan.EncodedPrefixes and fieldplan.EncodedRanges (zero magic).
	for _, p := range fieldplan.EncodedPrefixes() {
		b.RuleFlag(f.encodedLead, b.Lit(string(p)))
	}
	for _, r := range fieldplan.EncodedRanges() {
		for c := r.Lo; c <= r.Hi; c++ {
			b.RuleFlag(f.encodedLead, b.Lit(string([]byte{r.First, r.Second, c})))
		}
	}

	// Event-triggered, self-extinguishing 3-state RFC-3986 URL authority grammar
	// automaton: zero cost until "://" occurs; dies immediately on the first stop
	// char (/ ? " ' > or whitespace/control) or when firing authRiskLead.
	authDFA := b.DefineParallelDFA("projection_url_authority", false, func(d *ragel.ParallelDFABuilder) {
		const (
			stops    = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f /?\"'>"
			pad      = " \t\r\n"
			leadRisk = "0123456789[:@\\%#"
			midRisk  = "@\\%#"
		)
		s3 := d.Start()
		s4 := d.NewState("auth_dns")
		s5 := d.NewState("auth_colon")

		d.OnSet(s3, pad, s3)
		d.OnSet(s3, leadRisk, ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))
		d.OnRange(s3, 0x80, 0xff, ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))
		d.OnSet(s3, stops, ragel.DeadDFAState)
		d.OnDefault(s3, s4)

		d.OnSet(s4, midRisk, ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))
		d.OnRange(s4, 0x80, 0xff, ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))
		d.OnByte(s4, ':', s5)
		d.OnSet(s4, stops, ragel.DeadDFAState)
		d.OnDefault(s4, s4)

		d.OnSet(s5, midRisk+":", ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))
		d.OnRange(s5, 0x80, 0xff, ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))
		d.OnSet(s5, stops, ragel.DeadDFAState)
		d.OnDefault(s5, s5)
	})
	b.RuleRestartDFA(authDFA, b.Lit("://"))

	// Event-triggered 3-state escaped Pickle v0 call grammar: only activates on
	// an escaped "\n" immediately preceded by an identifier char, and dies on
	// the first non-identifier byte (zero cost on ordinary JSON strings).
	const argChar = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_."
	escPickleDFA := b.DefineParallelDFA("projection_esc_pickle", false, func(d *ragel.ParallelDFABuilder) {
		a2Lead := d.Start()
		a2 := d.NewState("arg2")
		bs2 := d.NewState("bs2")

		d.OnSet(a2Lead, argChar, a2)
		d.OnDefault(a2Lead, ragel.DeadDFAState)

		d.OnSet(a2, argChar, a2)
		d.OnByte(a2, '\\', bs2)
		d.OnDefault(a2, ragel.DeadDFAState)

		d.OnByte(bs2, 'n', ragel.DeadDFAState, ragel.EffectSetFlag(f.escPickleLead))
		d.OnByte(bs2, 'r', a2)
		d.OnByte(bs2, '\\', bs2)
		d.OnDefault(bs2, ragel.DeadDFAState)
	})
	b.RuleRestartDFA(escPickleDFA, b.GuardPrevInSet(ragel.BuildByteSetMask(argChar+"\\"), b.Lit("\\n")))

	// Event-triggered 6-state DFA for hex-encoded Java stream magic (\xac\xed\x00\x05)
	// matching ragel.OctetSeries exact Spaces=" \t" grammar. Zero cost until "ac" appears.
	hexMagicDFA := b.DefineParallelDFA("projection_hex_magic", false, func(d *ragel.ParallelDFABuilder) {
		const sp = " \t"
		sED0 := d.Start()
		sED1 := d.NewState("ed1")
		s000 := d.NewState("z00")
		s001 := d.NewState("z01")
		s050 := d.NewState("z50")
		s051 := d.NewState("z51")
		d.OnSet(sED0, sp, sED0)
		d.OnSet(sED0, "eE", sED1)
		d.OnDefault(sED0, ragel.DeadDFAState)
		d.OnSet(sED1, "dD", s000)
		d.OnDefault(sED1, ragel.DeadDFAState)
		d.OnSet(s000, sp, s000)
		d.OnByte(s000, '0', s001)
		d.OnDefault(s000, ragel.DeadDFAState)
		d.OnByte(s001, '0', s050)
		d.OnDefault(s001, ragel.DeadDFAState)
		d.OnSet(s050, sp, s050)
		d.OnByte(s050, '0', s051)
		d.OnDefault(s050, ragel.DeadDFAState)
		d.OnByte(s051, '5', ragel.DeadDFAState, ragel.EffectSetFlag(f.hexMagicLead))
		d.OnDefault(s051, ragel.DeadDFAState)
	})
	b.RuleRestartDFA(hexMagicDFA, b.LitI("ac"))

	// Single 9-state grammar automaton recognizing polymorphic JSON tuples
	// (["pkg.sub.Type"... / [\"pkg.sub.Type\"...) and XML FQCN elements
	// (<pkg.sub.Type...) in the same C99 pass without swallowing nested '['.
	b.DefineParallelDFA("projection_struct_syntax", true, func(d *ragel.ParallelDFABuilder) {
		const (
			ws     = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f "
			idChar = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$"
			sep    = "./"
		)
		s0 := d.Start()
		tOpen := d.NewState("t_open")
		tEsc := d.NewState("t_esc")
		tLead := d.NewState("t_lead")
		tSeg1 := d.NewState("t_seg1")
		tSeg2 := d.NewState("t_seg2")
		xLead := d.NewState("x_lead")
		xSeg1 := d.NewState("x_seg1")
		xSeg2 := d.NewState("x_seg2")

		d.OnByte(s0, '[', tOpen)
		d.OnByte(s0, '<', xLead)
		d.OnDefault(s0, s0)

		d.OnSet(tOpen, ws, tOpen)
		d.OnByte(tOpen, '"', tLead)
		d.OnByte(tOpen, '\\', tEsc)
		d.OnByte(tOpen, '[', tOpen)
		d.OnByte(tOpen, '<', xLead)
		d.OnDefault(tOpen, s0)

		d.OnByte(tEsc, '"', tLead)
		d.OnByte(tEsc, '[', tOpen)
		d.OnByte(tEsc, '<', xLead)
		d.OnDefault(tEsc, s0)

		// Optional leading '[' for JVM array descriptors like ["[Lcom.foo.Bar;".
		// After the first byte, '[' starts a new tOpen rather than being swallowed.
		d.OnSet(tLead, idChar, tSeg1)
		d.OnByte(tLead, '[', tSeg1)
		d.OnByte(tLead, '<', xLead)
		d.OnDefault(tLead, s0)

		d.OnSet(tSeg1, idChar, tSeg1)
		d.OnSet(tSeg1, sep, tSeg2)
		d.OnByte(tSeg1, '[', tOpen)
		d.OnByte(tSeg1, '<', xLead)
		d.OnDefault(tSeg1, s0)

		d.OnSet(tSeg2, idChar, tSeg2)
		d.OnSet(tSeg2, sep, s0, ragel.EffectSetFlag(f.tupleLead))
		d.OnByte(tSeg2, '[', tOpen)
		d.OnByte(tSeg2, '<', xLead)
		d.OnDefault(tSeg2, s0)

		d.OnSet(xLead, idChar, xSeg1)
		d.OnByte(xLead, '[', xSeg1)
		d.OnByte(xLead, '<', xLead)
		d.OnDefault(xLead, s0)

		d.OnSet(xSeg1, idChar, xSeg1)
		d.OnSet(xSeg1, sep, xSeg2)
		d.OnByte(xSeg1, '[', tOpen)
		d.OnByte(xSeg1, '<', xLead)
		d.OnDefault(xSeg1, s0)

		d.OnSet(xSeg2, idChar, xSeg2)
		d.OnSet(xSeg2, sep, s0, ragel.EffectSetFlag(f.xmlFQCN))
		d.OnByte(xSeg2, '<', xLead)
		d.OnByte(xSeg2, '[', tOpen)
		d.OnDefault(xSeg2, s0)
	})

	b.DefineParallelDFA("projection_mime_wire", true, func(d *ragel.ParallelDFABuilder) {
		const padding = " \t\r\n"
		first := d.Start()
		second := d.NewState("dash")
		d.OnSet(first, padding, first)
		d.OnByte(first, '-', second)
		at := d.NewState("wire")
		d.OnByte(second, '-', at)
		for width := 2; width < 31; width++ {
			next := d.NewState("")
			d.OnAny(at, next)
			at = next
		}
		d.OnSet(at, padding, at)
		accepted := d.NewState("complete")
		d.OnDefault(at, accepted, ragel.EffectSetFlag(f.multipartSpan))
	})
}

type projectionDocument struct {
	multipart, publicType bool
}

func projectedDocument(term uint64, span bool) projectionDocument {
	return projectionDocument{
		multipart:  span && term&(projectionDisposition|projectionForm|projectionActive) == projectionDisposition|projectionForm,
		publicType: term&(projectionDoctype|projectionPublic|projectionEmbedded) == projectionDoctype|projectionPublic,
	}
}
