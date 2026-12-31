package vecplan

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
)

// A closed subset of HTML. Attribute names and values are paired, not
// searched for independently. No entity expansion, scriptable attributes,
// external destinations, unrecognized controls or arbitrary nested content.
// One reserved class covers Han text, another marks punctuation. A
// separate class for typographic separators is legal in prose only.
const (
	pageText            = `[a-zA-Z0-9\x01][a-zA-Z0-9\x01\x02\x1e ,.!?-]*`
	plainHeading        = "(?:<h1>" + pageText + "</h1>|<h2>" + pageText + "</h2>)"
	htmlGap             = "[ \t\n\r]*"
	localStylesheetPath = "(?:/[a-zA-Z0-9_-]+)+[.]css"
	localAnchorPath     = "/(?:[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*)?"
)

// Keep attribute names and values paired with balanced delimiters.
func plainAttr(name, value string) string {
	return "[ \t\n\r]+" + name + htmlGap + "=" + htmlGap + "(?:\"" + value + "\"|'" + value + "')"
}

var plainStylesheetLink = func() string {
	rel := plainAttr("rel", "stylesheet")
	href := plainAttr("href", localStylesheetPath)
	return "<link(?:" + rel + href + "|" + href + rel + ")" + htmlGap + "/?>" + htmlGap
}()

var viewport = "<meta" + plainAttr("name", "viewport") + plainAttr("content", "width=device-width,[ ]*initial-scale=1([.]0)?") + htmlGap + "/?>" + htmlGap

// Framed examples need both a single typed preface and a doctype.
// No generic header line, second interpretation or header list is accepted.
const typedMarkup = "content-type:[ \\t]*text/html;[ \\t]*charset=(?:utf-8|\"utf-8\")[ \\t]*\\r\\n\\r\\n"

var pageStart = "(?:(?:" + typedMarkup + ")?<!doctype[ \t]+html>" + htmlGap + ")?<html(?:" + plainAttr("lang", "[a-z]{2,3}(?:-[a-z]{2,4})?") + ")?>" + htmlGap +
	"(?:<head>" + htmlGap + "(?:<meta" + plainAttr("charset", "utf-8") + htmlGap + "/?>" + htmlGap +
	")?(?:" + viewport + ")?<title>" + pageText + "(?:[|] " + pageText + ")?</title>" + htmlGap + "(?:" + plainStylesheetLink + ")?</head>" + htmlGap + ")?<body>" + htmlGap

// StaticMarkup supplies the same anchored language for standalone
// documents and for fields contained in another message.
func StaticMarkup() MarkupAtoms {
	return MarkupAtoms{Start: pageStart, Heading: plainHeading, Text: pageText, Space: htmlGap, Path: localAnchorPath, Attr: plainAttr}
}

// PageColumns selects only whole documents, not components, data islands
// or controls. Zero is distinct from an absent subscription.
var pageColumns = sync.OnceValues(func() (*ragel.ColumnForms, error) {
	all := StaticMarkup().forms()
	var roots []string
	for i, rule := range all {
		if (MarkupPage<<i)&(MarkupPage|MarkupLandmarks|MarkupHeading) != 0 {
			roots = append(roots, rule)
		}
	}
	symbols, err := markupSymbols()
	if err != nil {
		return nil, err
	}
	return ragel.CompileColumnForms(ragel.ColumnFormsSpec{
		Forms: roots, Symbols: symbols, Limit: 4096, Reserved: "\x01\x02\x1e\x1f", OtherLetters: 0x1f,
	})
})

func PageColumns() (*ragel.ColumnForms, error) { return pageColumns() }
