//go:build minirehs_regions

package vecplan

import "github.com/yaklang/minirehs/ragel"

// Marker order is part of the evidence contract between this grammar and
// the projection. The engine has no knowledge of these names or roles.
const (
	EdgeDoctype uint16 = 1 << iota
	EdgeHTML
	EdgeHTMLClose
	EdgeForm
	EdgeFormClose
	EdgeDoubleSlash
	EdgeButton
	EdgeButtonClose
	EdgeInput
	EdgeEmptyClose
	EdgeScriptClose
)
const DataClose = "</script>"

func Markup() *ragel.ElementPlan { return markupPlan }

var markupPlan = func() *ragel.ElementPlan {
	names := func(groups ...string) *ragel.ASCIIClassifier {
		p, err := ragel.CompileASCIIClassifier(groups, 512)
		if err != nil {
			panic(err)
		}
		return p
	}
	activeBody, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: "alert("}, {Bit: 0, Text: "prompt("}, {Bit: 0, Text: "confirm("},
		{Bit: 0, Text: "eval("}, {Bit: 0, Text: "document.cookie"}, {Bit: 0, Text: "document.domain"},
		{Bit: 0, Text: "location."}, {Bit: 0, Text: "innerhtml"}, {Bit: 0, Text: "outerhtml"},
		{Bit: 0, Text: "fetch("}, {Bit: 0, Text: "xmlhttprequest"}, {Bit: 0, Text: "src="},
		{Bit: 0, Text: "dangerouslysetinnerhtml"}, {Bit: 0, Text: "v-html"},
	})
	if err != nil {
		panic(err)
	}
	p, err := ragel.CompileElements(ragel.ElementSpec{
		Limit: 32768, MaxDepth: 32, Instruction: "xml",
		Names:        names("(?i:script|object|applet)", "(?i:form|input|button|script|a|meta|link|html|textarea|label)"),
		Attributes:   names("(?i:on[a-z]{3,20})", "(?i:v-html|ng-bind-html|ng-app|data-ng-app|x-data|dangerouslysetinnerhtml)", "(?i:class)", "(?i:type)", "(?i:style)"),
		Values:       names("(?i:application/json|application/ld\\+json|text/plain|text/template|x-template)"),
		InAttributes: attributeActionsTerms, InDocument: activeMarkupTerms, InBody: activeBody,
		Markers:        []string{"<!doctype html", "<html", "</html>", "<form", "</form>", "//", "<button", "</button>", "<input", "/>", DataClose},
		AttributePairs: StylePairs(),
	})
	if err != nil {
		panic(err)
	}
	return p
}()

func elementTerms(terms ...string) *ragel.LiteralMask {
	rules := make([]ragel.LiteralBit, len(terms))
	for i, word := range terms {
		rules[i].Text = word
	}
	mask, err := ragel.CompileLiteralMask(rules)
	if err != nil {
		panic(err)
	}
	return mask
}

var activeMarkupTerms = elementTerms(
	"<!doctype", "<!entity", "<!element", "<!attlist", "<![cdata[", "xi:include", "xinclude",
	":include", ":import", "schemalocation", "nonamespaceschemalocation", "xsl:", "xslt",
	"xml-stylesheet", "system ", "system\t", "system\"", "system'", "public ", "public\"",
	"public'", "file:", "expect:", "php:", "gopher:", "jar:", "netdoc:", "data:text/html",
	"data:application", "javascript:", "vbscript:", "<script", "<svg", "<iframe", "<img", "<body",
	"<embed", "<object", "<applet", "<meta", "<link", "<style", "<form", "<input", "<math",
	"<details", "<video", "<audio", "<marquee", "<bean", "dynamic-proxy", "objectdataprovider",
)

var attributeActionsTerms = elementTerms("javascript:", "vbscript:", "data:", "file:", "expect:", "php:", "gopher:", "jar:")

// StylePairs is shared by inline and standalone declarations.
func StylePairs() *ragel.DeclBlockSpec { return stylePairs }

var stylePairs = func() *ragel.DeclBlockSpec {
	keys, err := ragel.CompileASCIIClassifier([]string{
		`(?i:position)`, `(?i:opacity)`, `(?i:pointer-events)`,
	}, 256)
	if err != nil {
		panic(err)
	}
	vals, err := ragel.CompileASCIIClassifier([]string{
		`(?i:fixed|absolute)`, `(?i:0|0\.0|\.0|0%)`, `(?i:none)`,
	}, 256)
	if err != nil {
		panic(err)
	}
	return &ragel.DeclBlockSpec{
		MaxBytes:       4096,
		Delim:          ':',
		SplitSemicolon: true,
		KeyClassifier:  keys,
		ValClassifier:  vals,
		PairRules: []ragel.DeclPairRule{
			{KeyBits: 1 << 0, ValBits: 1 << 0, ValMaskIdx: -1, OutBit: 0}, // position:fixed|absolute
			{KeyBits: 1 << 1, ValBits: 1 << 1, ValMaskIdx: -1, OutBit: 1}, // opacity:0
			{KeyBits: 1 << 2, ValBits: 1 << 2, ValMaskIdx: -1, OutBit: 2}, // pointer-events:none
		},
	}
}()
