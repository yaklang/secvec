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
	typed := build(key + cls + "\"")
	remote, local := entityContinuations()
	return []ragel.AfterTerm{
		remote, local,
		{Trigger: 1 << conDoc, Limit: 4096, First: true, Form: decl},
		{Trigger: 1 << conType, Offset: 2, Form: typed, OnMatch: typeQualified, RequireAny: 1 << conTypeNames},
		{Trigger: 1 << conType, Offset: 4, Form: build(key + "(?:\\[L?" + cls + ";?|L" + cls + ";)\"")},
		{Trigger: 1 << conAssembly, Offset: 5, Form: build(key + "[^\"]+[.][^\"]*,[^\"]*\"")},
		{Trigger: 1 << conYAML, Offset: 6, Form: build(cls), RequireAny: 1<<conTypeNames | 1<<conScriptType},
		{Trigger: 1 << conTypeAttribute, Offset: 7, Form: build(ws + "(?:'" + cls + "'|\"" + cls + "\")"), RequireAny: 1 << conTypeNames},
	}
}

type MarkupEvidence struct {
	Remote, ClassPath, Unsigned, Directory bool
	NeedsEntity, NeedsHeader               bool
}

func (c ContainerFacts) Markup(a ragel.FlowActions, tr ragel.TrackKind) (MarkupEvidence, bool) {
	src, ok := a.Language(tr, spellingSource)
	if !ok {
		return MarkupEvidence{}, false
	}
	xml := src
	if c.has(conComment) {
		xml, ok = a.Language(tr, spellingPlainXML)
		if !ok {
			return MarkupEvidence{}, false
		}
	}
	m := xml.Terms[0]
	catalog := m&(1<<conCatalog|1<<conCatalogDomain) == 1<<conCatalog|1<<conCatalogDomain && m&(1<<conNonCatalog) == 0
	z := MarkupEvidence{
		Remote:      xml.After&1 != 0 || xml.After&2 != 0 && !catalog || entityReference(xml),
		NeedsEntity: pendingEntity(xml),
		Directory:   c.has(conBind) && c.has(conBindColumn),
		Unsigned:    c.token && compactMismatch(src.Radix),
		NeedsHeader: c.token && compactUnresolved(src.Radix),
	}
	if c.has(conDotEscape) {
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
