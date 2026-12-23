package secvec

import (
	"bytes"
	"regexp"
)

// A closed subset of HTML. Attribute names and values are paired, not
// searched for independently. No entity expansion, scriptable attributes,
// external destinations, hidden fields or arbitrary nested content.
const (
	plainText    = "[a-zA-Z0-9][a-zA-Z0-9 ,.!?-]*"
	plainHeading = "(?:<h1>" + plainText + "</h1>|<h2>" + plainText + "</h2>)"
	htmlGap      = "[ \t\n\r]*"
)

// The opening tag must contain exactly an action and a method. Match
// attribute roles in either order with balanced delimiters. Only public
// search/contact fields qualify, irrespective of the outer HTTP key.
func plainAttr(name, value string) string {
	return "[ \t\n\r]+" + name + htmlGap + "=" + htmlGap + "(?:\"" + value + "\"|'" + value + "')"
}

var plainPage = regexp.MustCompile("(?i)^<!doctype[ \t]+html>" + htmlGap + "<html>" + htmlGap + "<head>" + htmlGap +
	"<title>" + plainText + "</title>" + htmlGap + "</head>" + htmlGap + "<body>" + htmlGap + plainHeading + htmlGap +
	"(?:<p>" + plainText + "</p>" + htmlGap + ")*</body>" + htmlGap + "</html>$")

var plainForm = func() *regexp.Regexp {
	action := plainAttr("action", "(?:/[a-zA-Z][a-zA-Z0-9_-]*)+")
	method := plainAttr("method", "(?:get|post)")
	name := plainAttr("name", "(?:q|query|search|name|email|message|username)")
	kind := plainAttr("type", "(?:text|email|search)")
	label := plainAttr("placeholder", plainText)
	submit := plainAttr("type", "submit")
	return regexp.MustCompile("(?i)^<form(?:" + action + method + "|" + method + action + ")" + htmlGap + ">" + htmlGap +
		"(?:<input(?:" + name + "(?:" + kind + ")?|" + kind + name + ")(?:" + label + ")?" + htmlGap + "/?>" + htmlGap + ")+" +
		"(?:<textarea" + name + "></textarea>" + htmlGap + ")?<button(?:" + submit + ")?>" + plainText + "</button>" + htmlGap + "</form>$")
}()

func htmlExamplePrefix(b []byte) bool {
	return len(b) >= 40 && b[0] == '<' && (sliceHasPrefixASCII(b, "<form") || sliceHasPrefixASCII(b, "<!doctype"))
}

func plainHTML(b []byte) string {
	if !htmlExamplePrefix(b) || len(b) > 512 || b[len(b)-1] != '>' {
		return ""
	}
	for _, c := range b {
		if c >= 128 {
			return ""
		}
	}
	if b[1] == '!' && plainPage.Match(b) {
		return "page"
	}
	if plainForm.Match(b) {
		return "form"
	}
	return ""
}

// Only a rectangular table with identifier headers and at least two
// records. In particular, no colons, quotes, formulas or continuation
// lines can be consumed as cell content.
func plainCSV(b []byte) bool {
	if len(b) > 4096 {
		return false
	}
	width, rows := 0, 0
	for len(b) > 0 {
		row, rest, lf := bytes.Cut(b, []byte{'\n'})
		if lf {
			row = bytes.TrimSuffix(row, []byte{'\r'})
		}
		cols := 0
		for {
			cell, tail, more := bytes.Cut(row, []byte{','})
			if len(cell) == 0 || !isASCIIAlphaByte(cell[0]) && (rows == 0 || cell[0] < '0' || cell[0] > '9') {
				return false
			}
			for _, c := range cell[1:] {
				if !isASCIIAlphaByte(c) && (c < '0' || c > '9') && c != '_' && !(rows > 0 && (c == '.' || c == '-')) {
					return false
				}
			}
			cols++
			if !more {
				break
			}
			row = tail
		}
		if cols < 2 || rows > 0 && cols != width {
			return false
		}
		width, rows, b = cols, rows+1, rest
	}
	return rows >= 3
}

func plainDocumentCollision(raw []byte, family string) bool {
	switch family {
	case ClassCRLF:
		return plainCSV(raw)
	case ClassXXE:
		return plainHTML(raw) == "page"
	case ClassXSS:
		return plainHTML(raw) == "form"
	}
	return false
}
