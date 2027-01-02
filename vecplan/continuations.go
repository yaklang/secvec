package vecplan

import "github.com/yaklang/minirehs/ragel"

func recordContinuations() []ragel.AfterTerm {
	const ws = "[\\x00- ]*"
	const name = "[\\x00- ]+[^\\x00- \\[>]+[\\x00- ]+"
	const uri = "(?i:https?://|ftp://|file:|php:|expect:|jar:|netdoc:|gopher:)"
	const ref = "\\\\?(?:\"[^\"]*" + uri + "[^\"]*\"|'[^']*" + uri + "[^']*')"
	const field = "\\\\?(?:\"[^\"]*\"|'[^']*')"
	decl, err := ragel.CompileASCIIClassifier([]string{
		name + "(?i:system)" + ws + ref,
		name + "(?i:public)" + ws + field + ws + ref,
	}, 512)
	if err != nil {
		panic(err)
	}
	const label = "[a-zA-Z0-9_$]+"
	const cls = label + "(?:[./]" + label + "){2,}"
	const key = ws + ":" + ws + "\""
	build := func(seq ...string) *ragel.ASCIIClassifier {
		m, e := ragel.CompileASCIIClassifier(seq, 256)
		if e != nil {
			panic(e)
		}
		return m
	}

	remote, local := entityContinuations()
	// The full type and its terminal live in a continuation so an
	// ordinary dotted name does not become a committed object.
	const symbol = "[a-zA-Z0-9_$]"
	const lead = "[a-z]" + symbol + "*[.]"
	const part = "(?:" + symbol + "+[.])"
	const upper = lead + part + "+[A-Z]" + symbol + "*"
	const root = "(?i:java|javax|jakarta|jdk|sun|ognl|bsh|groovy|clojure|scala)"
	const roots = "(?i:com[.](?:sun|alibaba|fasterxml|mchange|mysql|zaxxer|caucho|thoughtworks)|org[.](?:apache|springframework|codehaus|hibernate|jboss|quartz|mozilla|aspectj|python|yaml)|ch[.]qos[.]logback)"
	const lower = "(?:" + root + "[.]" + part + "+|" + roots + "[.]" + part + "*)" + symbol + "{3,}"
	element := build(upper + "[\\x00- />]")
	// A class binding is local to one quoted, qualified value. An
	// unrelated name, media type or a path cannot qualify another key.
	quoted := func(expr string) *ragel.ASCIIClassifier {
		value := ws + "=" + ws
		f, err := ragel.CompileASCIIClassifier([]string{value + "(?:'" + expr + "'|\"" + expr + "\")[^<>]*>"}, 512)
		if err != nil {
			panic(err)
		}
		return f
	}

	return []ragel.AfterTerm{
		remote, local,
		{Trigger: 1 << conEntity, Offset: 17, Limit: declarationWidth, NonOverlapping: true, Form: build(
			ws+"%",
			"[\\x00- %]+[^\\x00- >]+[\\x00- ]+\\\\?(?:\"[^\"]*(?i:<!entity|&#x25;|&#37;)|'[^']*(?i:<!entity|&#x25;|&#37;))",
		)},
		{Trigger: 1 << conPercentMarker, Offset: 19, Limit: declarationWidth, Form: build("[a-zA-Z_][a-zA-Z0-9_-]{0,47};")},
		{Trigger: 1<<conPercentMarker | 1<<conAmpMarker, Offset: 20, Limit: declarationWidth, EndClass: 1 << conBuiltin, Terminal: ' ', Form: build("[a-zA-Z0-9_.-]{1,48};")},
		{Trigger: 1 << conEntity, Offset: 21, Limit: declarationWidth, NonOverlapping: true, NonASCII: 127, Form: longQuotedValue()},
		{Trigger: 1 << conTagLead, Offset: 16, Form: element}, {Trigger: 1 << conTagLead, Offset: 16, Form: build(lower + "[\\x00- />]")},
		{Trigger: 1 << conDoc, Limit: declarationWidth, First: true, Form: decl},
		{Trigger: 1 << conType, Offset: 2, Form: build(key + "[a-z]" + symbol + "*[./](?:" + symbol + "+[./])+[A-Z]" + symbol + "*" + "\""), OnMatch: typeQualified, RequireAny: 1 << conTypeNames},
		{Trigger: 1 << conType, Offset: 2, Form: build(key + lower + "\""), OnMatch: typeQualified, RequireAny: 1 << conTypeNames},
		{Trigger: 1 << conType, Offset: 4, Form: build(key + "(?:\\[L?" + cls + ";?|L" + cls + ";)\"")},
		{Trigger: 1 << conAssembly, Offset: 5, Form: build(key + "[^\"]+[.][^\"]*,[^\"]*\"")},
		{Trigger: 1 << conYAML, Offset: 6, Form: build(cls), RequireAny: 1<<conTypeNames | 1<<conScriptType},
		{Trigger: 1 << conTypeAttribute, Offset: 7, OnMatch: typeAttributePresent, Form: quoted(upper), RequireAny: 1 << conTypeNames},
		{Trigger: 1 << conTypeAttribute, Offset: 7, OnMatch: typeAttributePresent, Form: quoted(lower), RequireAny: 1 << conTypeNames},
	}
}

type DeclarationReference uint8

const (
	NoDeclarationReference DeclarationReference = iota
	ExternalEntity
	ExternalParameter
	IndirectParameter
	RepeatedEntity
	ExternalSubset
)

// The binding describes the production which succeeded, not a search
// for a scheme name in the surrounding document.
func declarationReference(xml ragel.LanguageFacts, catalog bool) DeclarationReference {
	// The earliest complete declaration owns its explanation. A
	// later declaration cannot displace it, even in another role.
	switch {
	case xml.FirstAfter&entityExternal != 0:
		return ExternalEntity
	case xml.FirstAfter&entityParameter != 0:
		return ExternalParameter
	case xml.FirstAfter&(entityEmbedded|entityIndirect) != 0:
		return IndirectParameter
	case entityReference(xml):
		return RepeatedEntity
	case xml.After&(entityParamHead|entityInvocation) == entityParamHead|entityInvocation:
		return IndirectParameter
	case xml.After&1 != 0 || xml.After&2 != 0 && !catalog:
		return ExternalSubset
	}
	return NoDeclarationReference
}

type MarkupEvidence struct {
	Reference                              DeclarationReference
	KeyDirective, RemoteKey                bool
	Remote, ClassPath, Unsigned, Directory bool
	NeedsEntity, NeedsHeader               bool
}

func (c ContainerFacts) Markup(a ragel.FlowActions, tr ragel.TrackKind) (MarkupEvidence, bool) {
	src, ok := a.Language(tr, spellingSource)
	if !ok {
		return MarkupEvidence{}, false
	}
	xml := src
	if src.Has('<') && (c.has(conComment) || src.Bytes > declarationWidth) {
		xml, ok = a.Language(tr, spellingPlainXML)
		if !ok {
			return MarkupEvidence{}, false
		}
	}
	m := xml.Terms[0]
	catalog := m&(1<<conCatalog|1<<conCatalogDomain) == 1<<conCatalog|1<<conCatalogDomain && m&(1<<conNonCatalog) == 0
	ref := declarationReference(xml, catalog)
	z := MarkupEvidence{
		Reference:    ref,
		KeyDirective: c.token && src.Radix.Forms&8 != 0,
		RemoteKey:    c.token && src.Radix.Forms&16 != 0,
		Remote:       ref != NoDeclarationReference,
		NeedsEntity:  xml.Through != min(src.Bytes, declarationWidth),
		Directory:    c.has(conBind) && c.has(conBindColumn),
		Unsigned:     c.token && compactMismatch(src.Radix),
		NeedsHeader:  c.token && compactUnresolved(src.Radix),
	}
	if src.Bytes <= 1024 && src.Has('c') && src.Has('l') && src.Has('s') && src.Has('.') && c.has(conDotEscape) {
		for _, i := range [...]int{spellingPercent, spellingSingle} {
			v, has := a.Language(tr, i)
			if !has {
				return MarkupEvidence{}, false
			}
			if v.Bytes <= 512 && v.Terms[0]&(1<<conClassModule) != 0 {
				z.ClassPath = true
			}
		}
	}
	return z, true
}
