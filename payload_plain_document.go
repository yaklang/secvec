package secvec

// A closed subset of HTML. Attribute names and values are paired, not
// searched for independently. No entity expansion, scriptable attributes,
// external destinations, unrecognized controls or arbitrary nested content.
// Normalized ASCII buffer maps \p{Han} -> \x01 and [，。！？] -> \x02.
const (
	plainText           = `[a-zA-Z0-9\x01][a-zA-Z0-9\x01\x02 ,.!?-]*`
	plainHeading        = "(?:<h1>" + plainText + "</h1>|<h2>" + plainText + "</h2>)"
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

var pageStart = "(?:<!doctype[ \t]+html>" + htmlGap + ")?<html(?:" + plainAttr("lang", "[a-z]{2,3}(?:-[a-z]{2,4})?") + ")?>" + htmlGap +
	"(?:<head>" + htmlGap + "(?:<meta" + plainAttr("charset", "utf-8") + htmlGap + "/?>" + htmlGap +
	")?<title>" + plainText + "</title>" + htmlGap + "(?:" + plainStylesheetLink + ")?</head>" + htmlGap + ")?<body>" + htmlGap
