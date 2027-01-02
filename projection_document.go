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
	projectionJWTHead
	projectionLDAPBind
	projectionRuntime
	projectionFooter
	projectionFrame
	projectionAuthHost
	projectionScheme
	projectionExprOpenRaw
	projectionExprOpenEnc
	projectionExprChange
	projectionStructLead
	projectionEscBreak
	projectionEscQuote
	projectionXMLClass
	projectionPctMagic
	projectionEscHex
	projectionPctScheme
	projectionClassWord
	projectionEscCR
	projectionEscTab
	projectionAuthResExtra
	projectionPHPLead
	projectionSubsetCue
	projectionYAMLTag
)

var projectionDocumentTerms = compileTermGroups(buildProjectionDocumentTerms())

func buildProjectionDocumentTerms() [][]string {
	structLeads := []string{
		"@type", "@class", "$type", "__type", "__proto__", "\"constructor",
		"invokertransformer", "instantiatefactory",
		"!ruby", "tag:yaml.org",
		"<java", "<bean", "<dynamic-proxy", "<event-handler", "<sorted-set", "<object", "<new", "<!--",
		"@deserialize:", "ro0ab", "\xc2\xac\xc3\xad",
	}
	phpLeads := []string{"o:+", "c:+"}
	for d := byte('0'); d <= '9'; d++ {
		phpLeads = append(phpLeads, string([]byte{'o', ':', d}), string([]byte{'c', ':', d}))
	}
	return [][]string{
		{"content-disposition:"}, {"form-data"},
		{"set-cookie:", "location:", "http/1.1 ", "http/1.0 ", "access-control-allow-origin:", "x-xss-protection:", "refresh:"},
		{"<!doctype"}, {`public "-//`},
		{"<!entity", "xi:include", "file:", "gopher:", "php:", "expect:", "jar:", "netdoc:"},
		{"\\u", "%u", "%25u", "%c", "%d", "%e", "%f", "%25c", "%25d", "%25e", "%25f", "&#"},
		{"0005"},
		{"eyJ"},
		{"*)(", ")(|(", ")(&("},
		{"runtime.", "org.apache.commons.collections"},
		{"GBMB", "__halt_compiler"},
		{"<iframe"},
		{"localhost", "metadata.google.internal", "metadata:", "metadata%3a", "kubernetes", "instance-data", "localtest.me", "lvh.me", "vcap.me", "nip.io", "xip.io", "sslip.io"},
		{"rmi://", "http://", "dict://", "ldap://", "tftp://", "https://", "ldaps://", "gopher://", "netdoc://", "%3a%2f%2f"},
		{"{{", "{%", "#{", "%{", "${"},
		{"%7b%7b", "%7b%25", "%23%7b", "%24%7b", "%25%7b"},
		{"'~", "\"~", "'+", "\"+", "' ~", "\" ~", "' +", "\" +"},
		structLeads,
		{"\\n"},
		{"\\\""},
		{"class=", " class", "\tclass", "\nclass", "\rclass"},
		{"%0", "%1", "%2f", "%2b", "%4", "%5", "%6", "%7", "%8", "%a", "%f", "%30", "%31", "%32", "%33", "%34", "%35", "%36", "%37", "%38", "%39"},
		{"\\u00", "\\x"},
		{"%3a%2f%2f"},
		{"class"},
		{"\\r"},
		{"\\t"},
		{"ip6-loopback", ".cluster.local", ".internal", "metadata.goog"},
		phpLeads,
		{"system", "public", "<!--"},
		{"!!"},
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
	f.encodedEdge = b.ObservationFlag()
	boundary := ragel.BuildByteSetMask("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
	for i := range boundary {
		boundary[i] = ^boundary[i]
	}
	prefix := func(v []byte) {
		b.RuleFlag(f.encodedLead, b.Lit(string(v)))
		b.RuleFlag(f.encodedEdge, b.GuardPrevBoundary(boundary, b.Lit(string(v))))
	}
	f.tupleLead = b.ObservationFlag()
	f.xmlFQCN = b.ObservationFlag()
	f.authRiskLead = b.ObservationFlag()
	f.hexMagicLead = b.ObservationFlag()
	f.jwtHeadLead = b.ObservationFlag()
	f.binHeadLead = b.ObservationFlag()
	b.RuleFlag(f.jwtHeadLead, b.GuardPrevBoundary(boundary, b.Lit("eyJ")))

	// Start-anchored 2-byte exact binary transport header prefix trie matching
	// vecplan/spellings.go Head[0]&(Head[1]>>32) via PrefixSOI (zero ParallelDFA
	// product-state budget cost).
	binHeads := []string{
		"\xac\xed", "\x80\x01", "\x80\x02", "\x80\x03", "\x80\x04", "\x80\x05",
		"\x04\x08", "\x00\x01", "\xff\x01",
		"c\x00", "c\x01", "c\x02", "H\x01", "H\x02", "Mt", "\x1f\x8b",
	}
	for i := 0; i < 6; i++ {
		hi := byte(0x28 + i*16)
		for lo := 0; lo < 256; lo++ {
			if lo&32 == 0 && (int(hi)*256+lo)%31 == 0 {
				binHeads = append(binHeads, string([]byte{hi, byte(lo)}))
			}
		}
	}
	b.PrefixFlag(ragel.PrefixSOI, false, f.binHeadLead, binHeads...)

	// Case-sensitive Base64/serialization transport prefixes derived directly
	// from fieldplan.EncodedPrefixes and fieldplan.EncodedRanges (zero magic).
	for _, p := range fieldplan.EncodedPrefixes() {
		prefix(p)
	}
	for _, r := range fieldplan.EncodedRanges() {
		for c := r.Lo; c <= r.Hi; c++ {
			prefix([]byte{r.First, r.Second, c})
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
		d.OnSet(s3, "/\t", ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))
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

	// Event-triggered percent-encoded URL authority automaton: zero cost until
	// "%3a%2f%2f" occurs. Recognizes percent-encoded RFC-3986 stop delimiters
	// (%00-%1f, %20, %22, %27, %2f, %3e, %3f) and port separator (%3a) while
	// conservatively firing authRiskLead on any other %xx, numeric/IP lead,
	// authority split, second colon, or non-ASCII byte.
	pctAuthDFA := b.DefineParallelDFA("projection_pct_url_authority", false, func(d *ragel.ParallelDFABuilder) {
		const (
			stops    = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f /?\"'>"
			pad      = " \t\r\n"
			leadRisk = "0123456789[:@\\%#"
			midRisk  = "@\\#"
			hexDig   = "0123456789abcdefABCDEF"
		)
		s3 := d.Start()
		s4 := d.NewState("pauth_dns")
		s5 := d.NewState("pauth_colon")
		sPct := d.NewState("pauth_pct")
		sPctC := d.NewState("pauth_pct_colon")
		sPctCtrl := d.NewState("pauth_pct_ctrl")
		sPct2 := d.NewState("pauth_pct_2")
		sPct3 := d.NewState("pauth_pct_3")
		sPctC3 := d.NewState("pauth_pct_c3")

		d.OnSet(s3, pad, s3)
		d.OnSet(s3, leadRisk, ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))
		d.OnRange(s3, 0x80, 0xff, ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))
		d.OnSet(s3, stops, ragel.DeadDFAState)
		d.OnSet(s3, "/\t", ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))
		d.OnDefault(s3, s4)

		d.OnSet(s4, midRisk, ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))
		d.OnRange(s4, 0x80, 0xff, ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))
		d.OnByte(s4, ':', s5)
		d.OnByte(s4, '%', sPct)
		d.OnSet(s4, stops, ragel.DeadDFAState)
		d.OnDefault(s4, s4)

		d.OnSet(s5, midRisk+":", ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))
		d.OnRange(s5, 0x80, 0xff, ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))
		d.OnByte(s5, '%', sPctC)
		d.OnSet(s5, stops, ragel.DeadDFAState)
		d.OnDefault(s5, s5)

		d.OnSet(sPct, "01", sPctCtrl)
		d.OnByte(sPct, '2', sPct2)
		d.OnByte(sPct, '3', sPct3)
		d.OnDefault(sPct, ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))

		d.OnSet(sPctC, "01", sPctCtrl)
		d.OnByte(sPctC, '2', sPct2)
		d.OnByte(sPctC, '3', sPctC3)
		d.OnDefault(sPctC, ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))

		d.OnSet(sPctCtrl, hexDig, ragel.DeadDFAState)
		d.OnDefault(sPctCtrl, ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))

		d.OnSet(sPct2, "027fF", ragel.DeadDFAState)
		d.OnDefault(sPct2, ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))

		d.OnSet(sPct3, "aA", s5)
		d.OnSet(sPct3, "eEfF", ragel.DeadDFAState)
		d.OnDefault(sPct3, ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))

		d.OnSet(sPctC3, "eEfF", ragel.DeadDFAState)
		d.OnDefault(sPctC3, ragel.DeadDFAState, ragel.EffectSetFlag(f.authRiskLead))
	})
	b.RuleRestartDFA(pctAuthDFA, b.LitI("%3a%2f%2f"))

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
		tSeg1Esc := d.NewState("t_seg1_esc")
		tSeg2 := d.NewState("t_seg2")
		tSeg2Esc := d.NewState("t_seg2_esc")
		xLead := d.NewState("x_lead")
		xSeg1 := d.NewState("x_seg1")
		xSeg1Esc := d.NewState("x_seg1_esc")
		xSeg2 := d.NewState("x_seg2")
		xSeg2Esc := d.NewState("x_seg2_esc")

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
		d.OnByte(tEsc, '\\', tEsc)
		d.OnSet(tEsc, "tnrbf", tOpen)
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
		d.OnByte(tSeg1, '\\', tSeg1Esc)
		d.OnByte(tSeg1, '[', tOpen)
		d.OnByte(tSeg1, '<', xLead)
		d.OnDefault(tSeg1, s0)

		d.OnByte(tSeg1Esc, '/', tSeg2)
		d.OnByte(tSeg1Esc, '\\', tSeg1Esc)
		d.OnByte(tSeg1Esc, '[', tOpen)
		d.OnByte(tSeg1Esc, '<', xLead)
		d.OnDefault(tSeg1Esc, s0)

		d.OnSet(tSeg2, idChar, tSeg2)
		d.OnSet(tSeg2, sep, s0, ragel.EffectSetFlag(f.tupleLead))
		d.OnByte(tSeg2, '\\', tSeg2Esc)
		d.OnByte(tSeg2, '[', tOpen)
		d.OnByte(tSeg2, '<', xLead)
		d.OnDefault(tSeg2, s0)

		d.OnByte(tSeg2Esc, '/', s0, ragel.EffectSetFlag(f.tupleLead))
		d.OnByte(tSeg2Esc, '\\', tSeg2Esc)
		d.OnByte(tSeg2Esc, '[', tOpen)
		d.OnByte(tSeg2Esc, '<', xLead)
		d.OnDefault(tSeg2Esc, s0)

		d.OnSet(xLead, idChar, xSeg1)
		d.OnByte(xLead, '[', xSeg1)
		d.OnByte(xLead, '<', xLead)
		d.OnDefault(xLead, s0)

		d.OnSet(xSeg1, idChar, xSeg1)
		d.OnSet(xSeg1, sep, xSeg2)
		d.OnByte(xSeg1, '\\', xSeg1Esc)
		d.OnByte(xSeg1, '[', tOpen)
		d.OnByte(xSeg1, '<', xLead)
		d.OnDefault(xSeg1, s0)

		d.OnByte(xSeg1Esc, '/', xSeg2)
		d.OnByte(xSeg1Esc, '\\', xSeg1Esc)
		d.OnByte(xSeg1Esc, '[', tOpen)
		d.OnByte(xSeg1Esc, '<', xLead)
		d.OnDefault(xSeg1Esc, s0)

		d.OnSet(xSeg2, idChar, xSeg2)
		d.OnSet(xSeg2, sep, s0, ragel.EffectSetFlag(f.xmlFQCN))
		d.OnByte(xSeg2, '\\', xSeg2Esc)
		d.OnByte(xSeg2, '<', xLead)
		d.OnByte(xSeg2, '[', tOpen)
		d.OnDefault(xSeg2, s0)

		d.OnByte(xSeg2Esc, '/', s0, ragel.EffectSetFlag(f.xmlFQCN))
		d.OnByte(xSeg2Esc, '\\', xSeg2Esc)
		d.OnByte(xSeg2Esc, '<', xLead)
		d.OnByte(xSeg2Esc, '[', tOpen)
		d.OnDefault(xSeg2Esc, s0)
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
