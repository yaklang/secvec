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
	return []ragel.AfterTerm{{Trigger: 1 << conDoc, Limit: 4096, First: true, Form: decl}}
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
		Remote:      xml.After&1 != 0 || xml.After&2 != 0 && !catalog,
		NeedsEntity: m&(1<<conEntity) != 0,
		Directory:   c.has(conBind) && c.has(conBindColumn),
		Unsigned:    c.token && compactMismatch(src.Radix),
		NeedsHeader: c.token && src.Radix.Forms == 0,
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
