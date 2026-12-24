package secvec

import (
	"bytes"
	"regexp"
	"unicode"
	"unicode/utf8"
)

// A closed subset of HTML. Attribute names and values are paired, not
// searched for independently. No entity expansion, scriptable attributes,
// external destinations, unrecognized controls or arbitrary nested content.
const (
	plainText           = "[a-zA-Z0-9\\p{Han}][a-zA-Z0-9\\p{Han} ,.!?，。！？-]*"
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

var plainPage = func() *regexp.Regexp {
	anchor := "<a" + plainAttr("href", localAnchorPath) + htmlGap + ">" + plainText + "</a>"
	flow := "(?:" + plainHeading + "|<p>" + plainText + "</p>|" + anchor + ")"
	sectionText := "(?:" + plainText + htmlGap + "|(?:" + flow + htmlGap + ")+)"
	header := "<header>" + htmlGap + sectionText + "</header>" + htmlGap
	mainBlock := "<main>" + htmlGap + "(?:" + flow + htmlGap + ")+</main>" + htmlGap
	footer := "<footer>" + htmlGap + sectionText + "</footer>" + htmlGap
	landmarks := "(?:" + header + ")?" + mainBlock + "(?:" + footer + ")?"
	flat := "(?:" + plainText + "|(?:" + plainHeading + "|<p>" + plainText + "</p>)" + htmlGap + "(?:<p>" + plainText + "</p>" + htmlGap + ")*)"
	return regexp.MustCompile("(?i)^" + pageStart + "(?:" + flat + "|" + landmarks + ")</body>" + htmlGap + "</html>$")
}()

// Only a single short label without a title, attributes or instructions.
// The page recognizer supplies the matching heading level.
var singleHeading = regexp.MustCompile("(?i)^<html>" + htmlGap + "<body>" + htmlGap + "<h[12]>[a-z0-9_-]{1,32}</h[12]>" + htmlGap + "</body>" + htmlGap + "</html>$")

// A script MIME type alone proves nothing about its contents. Accept only
// a complete data block with a fixed vocabulary, one simple type name and
// no escapes, additional properties, nested contexts or markup.
var schemaDeclaration = func() *regexp.Regexp {
	context := "\"@context\"" + htmlGap + ":" + htmlGap + "\"https://schema[.]org/?\""
	kind := "\"@type\"" + htmlGap + ":" + htmlGap + "\"[A-Za-z][A-Za-z0-9]{0,63}\""
	sep := htmlGap + "," + htmlGap
	return regexp.MustCompile("^(?i:<script" + plainAttr("type", "application/ld[+]json") + htmlGap + ">)" +
		htmlGap + "[{]" + htmlGap + "(?:" + context + sep + kind + "|" + kind + sep + context + ")" +
		htmlGap + "[}]" + htmlGap + "(?i:</script>)$")
}()

func formOpen(action, method string) string {
	a, m := plainAttr("action", action), plainAttr("method", method)
	return "<form(?:" + a + m + "|" + m + a + ")" + htmlGap + ">" + htmlGap
}

func formInput(attrs string) string {
	return "<input" + attrs + htmlGap + "/?>" + htmlGap
}

var formButton = "<button(?:" + plainAttr("type", "submit") + ")?>" + plainText + "</button>" + htmlGap

// A label can wrap one control and plain text. There is no external
// association, form override, hidden value or event attribute.
func labelledControl(input string) string {
	return "(?:" + input + "|<label>" + htmlGap + plainText + htmlGap + input + "</label>" + htmlGap + ")"
}

var plainForm = func() *regexp.Regexp {
	open := formOpen("(?:/[a-zA-Z][a-zA-Z0-9_-]*)+", "(?:get|post)")
	name := plainAttr("name", "(?:q|query|search|name|email|message|username)")
	kind := plainAttr("type", "(?:text|email|search)")
	label := plainAttr("placeholder", plainText)
	input := formInput("(?:" + name + "(?:" + kind + ")?|" + kind + name + ")(?:" + label + ")?")
	return regexp.MustCompile("(?i)^" + open + "(?:" + input + ")+" +
		"(?:<textarea" + name + "></textarea>" + htmlGap + ")?(?:" + formButton + ")?</form>$")
}()

// Forms with sensitive field names need a much narrower grammar. Only
// unpopulated controls, an explicit POST to a local authentication route
// and the matching field roles. No free attributes or destination suffix.
var localAccountForm = func() *regexp.Regexp {
	open := formOpen("/(?:login|sign-?in|register|sign-?up)", "post")
	required := "(?:[ \\t\\n\\r]+required)?"
	userName := plainAttr("name", "(?:username|email)")
	userKind := plainAttr("type", "(?:text|email)")
	user := labelledControl(formInput("(?:" + userName + "(?:" + userKind + ")?|" + userKind + userName + ")" + required))
	name, kind := plainAttr("name", "password"), plainAttr("type", "password")
	password := labelledControl(formInput("(?:" + name + "(?:" + kind + ")?|" + kind + "(?:" + name + ")?)" + required))
	confirm := labelledControl(formInput(kind + plainAttr("name", "confirm(?:_password)?") + required))
	return regexp.MustCompile("(?i)^" + open + user + password + "(?:" + confirm + ")?(?:" + formButton + ")?</form>$")
}()

var localSearchForm = func() *regexp.Regexp {
	open := "(?:<form" + plainAttr("action", "/search") + htmlGap + ">" + htmlGap + "|" + formOpen("/search", "get") + ")"
	query := formInput(plainAttr("name", "(?:q|query|search)") + plainAttr("value", plainText))
	return regexp.MustCompile("(?i)^" + open + query + "(?:" + formButton + ")?</form>$")
}()

// This is evidence about passive markup only. A CSRF-shaped field
// does not establish authenticity, token quality or server validation.
// Keep a single local POST, a single inert token and typed controls.
// Never accept populated payment fields, override buttons or extra IDs.
var localProfileForm = func() *regexp.Regexp {
	post := formOpen("(?:/[a-z][a-z0-9_-]*)+", "post")
	token := plainAttr("name", "(?:csrf|xsrf)(?:[-_]?token)?")
	kind := plainAttr("type", "hidden")
	carry := formInput("(?:" + kind + token + "|" + token + kind + ")" + plainAttr("value", "[a-z0-9_-]{16,96}"))
	person := formInput(plainAttr("name", "(?:name|display[-_]?name|nickname)") + plainAttr("value", plainText))
	email := formInput(plainAttr("name", "email") + plainAttr("value", "[a-z0-9][a-z0-9._+-]*@[a-z0-9-]+(?:[.][a-z0-9-]+)+"))
	card := formInput(plainAttr("name", "card[-_]?number")+plainAttr("autocomplete", "cc-number")) +
		formInput(plainAttr("name", "(?:expiry|expiration)")) + formInput(plainAttr("name", "(?:cvv|cvc)"))
	return regexp.MustCompile("(?i)^" + post + carry + "(?:" + person + "|" + email + "|" + card + ")(?:" + formButton + ")?</form>$")
}()

var localImageForm = regexp.MustCompile("(?i)^<form" + plainAttr("action", "(?:/[a-z][a-z0-9_-]*)+") + plainAttr("method", "post") +
	plainAttr("enctype", "multipart/form-data") + htmlGap + ">" + htmlGap +
	formInput(plainAttr("type", "file")+plainAttr("name", "[a-z][a-z0-9_-]*")+
		plainAttr("accept", "image/(?:png|jpeg|webp)(?:,image/(?:png|jpeg|webp))*")) + formButton + "</form>$")

// A heading is optional in a standalone form page. The complete local
// form grammar still has to account for the entire body.
var pageFormStart = regexp.MustCompile("(?i)^" + pageStart + "(?:" + plainHeading + htmlGap + ")?")

// A component can pass a handler by reference. Match all properties in
// the same element, rejecting calls, property reads and extra attributes.
var (
	buttonKind  = regexp.MustCompile("^" + plainAttr("type", "button"))
	buttonStyle = regexp.MustCompile("^" + plainAttr("className", "[A-Za-z_][A-Za-z0-9_-]*(?: +[A-Za-z_][A-Za-z0-9_-]*)*"))
	buttonRef   = regexp.MustCompile("^[ \t\n\r]+onClick" + htmlGap + "=" + htmlGap + "[{]" + htmlGap + "[a-zA-Z_][a-zA-Z_0-9]*" + htmlGap + "[}]")
	buttonText  = regexp.MustCompile("^" + htmlGap + ">" + plainText + "</button>$")
)

func componentButton(b []byte) bool {
	if !operandStarts(b, "<button") {
		return false
	}
	b = b[7:]
	seen := 0
	for i := 0; i < 3; i++ {
		for j, part := range [...]*regexp.Regexp{buttonKind, buttonStyle, buttonRef} {
			if seen&(1<<j) == 0 {
				if v := part.Find(b); v != nil {
					seen |= 1 << j
					b = b[len(v):]
					break
				}
			}
		}
	}
	return seen == 7 && buttonText.Match(b)
}

// A controlled input reads its own state and forwards only the current
// event's value to the corresponding setter. Require both bindings.
const controlID = "([a-zA-Z_][a-zA-Z_0-9]{0,47})"

var (
	controlValue = regexp.MustCompile("^[ \t\n\r]+value" + htmlGap + "=" + htmlGap + "[{]" + htmlGap +
		"state[.]" + controlID + htmlGap + "[}]")
	controlChange = regexp.MustCompile("^[ \t\n\r]+onChange" + htmlGap + "=" + htmlGap + "[{]" + htmlGap +
		"(?:[(]" + controlID + "[)]|" + controlID + ")" + htmlGap + "=>" + htmlGap +
		"set" + controlID + "[(]" + controlID + "[.](?:target|currentTarget)[.]value[)]" + htmlGap + "[}]")
)

func controlledInput(b []byte) bool {
	if !operandStarts(b, "<input") {
		return false
	}
	b = b[6:]
	var value, change [][]byte
	for i := 0; i < 2; i++ {
		if value == nil {
			if value = controlValue.FindSubmatch(b); value != nil {
				b = b[len(value[0]):]
				continue
			}
		}
		if change != nil {
			return false
		}
		change = controlChange.FindSubmatch(b)
		if change == nil {
			return false
		}
		b = b[len(change[0]):]
	}
	if value == nil || change == nil || string(browserSpace(b)) != "/>" {
		return false
	}
	param := change[1]
	if len(param) == 0 {
		param = change[2]
	}
	field, setter := value[1], change[3]
	return field[0] >= 'a' && field[0] <= 'z' && field[0]-'a'+'A' == setter[0] &&
		bytes.Equal(field[1:], setter[1:]) && bytes.Equal(param, change[4])
}

const maxHTMLExampleBytes = 512

func pagePrefix(b []byte) bool {
	return sliceHasPrefixASCII(b, "<html") || sliceHasPrefixASCII(b, "<!doctype")
}

func htmlExamplePrefix(b []byte) bool {
	return len(b) >= 24 && b[0] == '<' && (sliceHasPrefixASCII(b, "<form") || pagePrefix(b) ||
		sliceHasPrefixASCII(b, "<script") || sliceHasPrefixASCII(b, "<button") || sliceHasPrefixASCII(b, "<input"))
}

func plainHTML(b []byte) string { return plainHTMLRecord(b, 0) }

// When the enclosing string quotes angle delimiters, account for every
// Unicode escape during the existing character validation.
func plainHTMLRecord(b []byte, escapedAngles int) string {
	if !htmlExamplePrefix(b) || len(b) > maxHTMLExampleBytes {
		return ""
	}
	// A text file can end its closing line with LF or CRLF. Only a
	// complete page owns that terminator. Never trim arbitrary whitespace
	// or change the bounds of a standalone component or script.
	if b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
		if b[len(b)-1] == '\r' {
			b = b[:len(b)-1]
		}
		if !httpHasSuffixFold(b, "</html>") {
			return ""
		}
	}
	if b[len(b)-1] != '>' {
		return ""
	}
	// Keep Unicode case folding out of tag names and attribute roles.
	angles := 0
	for rest := b; len(rest) != 0; {
		r, n := utf8.DecodeRune(rest)
		if r >= 128 && !unicode.Is(unicode.Han, r) && r != '，' && r != '。' && r != '！' && r != '？' {
			return ""
		}
		if r == '<' || r == '>' {
			angles++
		}
		rest = rest[n:]
	}
	if escapedAngles != 0 && escapedAngles != angles {
		return ""
	}
	if sliceHasPrefixASCII(b, "<script") {
		if schemaDeclaration.Match(b) {
			return "metadata"
		}
		return ""
	}
	if componentButton(b) || controlledInput(b) {
		return "component"
	}
	if !sliceHasPrefixASCII(b, "<form") {
		if plainPage.Match(b) {
			return "page"
		}
		const end = "</body></html>"
		start := pageFormStart.Find(b)
		if len(start) == 0 || len(b) <= len(start)+len(end) || !httpHasSuffixFold(b, end) {
			return ""
		}
		b = b[len(start) : len(b)-len(end)]
	}
	if plainForm.Match(b) || localSearchForm.Match(b) || localAccountForm.Match(b) || localProfileForm.Match(b) || localImageForm.Match(b) {
		return "form"
	}
	return ""
}

// Fields with line breaks require paired quotes. Plain text cannot
// contain a colon, a formula prefix or a control byte. A colon is legal
// only in an ISO timestamp. Count columns after consuming each cell.
var csvTimestamp = regexp.MustCompile("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]+)?Z$")

func labelledTimestamp(b []byte) bool {
	label, value, ok := bytes.Cut(b, []byte(": "))
	if !ok || len(label) < 3 || !isASCIIAlphaByte(label[0]) ||
		!(httpHasSuffixFold(label, "_at") || httpHasSuffixFold(label, "time") || httpHasSuffixFold(label, "timestamp")) {
		return false
	}
	for _, c := range label[1:] {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' {
			return false
		}
	}
	return csvTimestamp.Match(value)
}

// Numeric aggregate records are labelled per row and need not have a
// header or a common width. A currency and a date type the first row.
// Subsequent records contain only counts. No free text or header colon.
var aggregateCSV = regexp.MustCompile("^[A-Za-z][A-Za-z_]*,[0-9]+(?:[.][0-9]+)?,[A-Z]{3},[0-9]{4}-[0-9]{2}-[0-9]{2}(?:\r?\n[A-Za-z][A-Za-z_]*,[0-9]+)+\r?\n?$")

// Count one literal cell character. Unicode letters are data, while
// separators, control characters and formula introducers never become
// letters through compatibility folding.
func cellGlyph(b []byte, digits bool) int {
	if len(b) == 0 {
		return 0
	}
	r, n := utf8.DecodeRune(b)
	if unicode.IsLetter(r) || digits && unicode.IsDigit(r) {
		return n
	}
	return 0
}

func csvCell(b []byte, header bool) int {
	if len(b) == 0 {
		return 0
	}
	if b[0] == '"' && !header {
		n := cellGlyph(b[1:], true)
		if n == 0 {
			return 0
		}
		for i := 1 + n; i < len(b); {
			switch b[i] {
			case '"':
				return i + 1
			case ' ', ',', '.', '_', '-':
				i++
			case '\r':
				if i+1 >= len(b) || b[i+1] != '\n' {
					return 0
				}
				i++
			case '\n':
				n = cellGlyph(b[i+1:], true)
				if n == 0 {
					return 0
				}
				i += 1 + n
			default:
				n = cellGlyph(b[i:], true)
				if n == 0 {
					return 0
				}
				i += n
			}
		}
		return 0
	}
	i := cellGlyph(b, !header)
	if i == 0 {
		return 0
	}
	for i < len(b) {
		c := b[i]
		if c == ',' || c == '\n' || c == '\r' {
			break
		}
		if c == ':' && !header && i == 13 && jsonDigit(b[0]) {
			end := bytes.IndexAny(b, ",\r\n")
			if end < 0 {
				end = len(b)
			}
			if csvTimestamp.Match(b[:end]) {
				return end
			}
			return 0
		}
		if c == '_' || !header && (c == '.' || c == '-') {
			i++
			continue
		}
		n := cellGlyph(b[i:], true)
		if n == 0 {
			return 0
		}
		i += n
	}
	return i
}

func plainCSV(b []byte) bool {
	if len(b) > 4096 {
		return false
	}
	width, rows, cols := 0, 0, 0
	for len(b) > 0 {
		n := csvCell(b, rows == 0)
		if n == 0 {
			return false
		}
		b = b[n:]
		cols++
		if len(b) > 0 {
			switch b[0] {
			case ',':
				b = b[1:]
				continue
			case '\r':
				if len(b) < 2 || b[1] != '\n' {
					return false
				}
				b = b[2:]
			case '\n':
				b = b[1:]
			default:
				return false
			}
		}
		if cols < 2 || rows > 0 && cols != width {
			return false
		}
		width, rows, cols = cols, rows+1, 0
	}
	return rows >= 2 && cols == 0
}

func plainDocumentCollision(raw []byte, family string) bool {
	switch family {
	case ClassSQLi:
		// No loose ORM witness on standalone inputs. The full record
		// must be a closed, labelled SELECT with a column filter.
		if _, kind := unwrapQueryRecord(raw); kind == queryLog || kind == queryObject {
			return isVerifiedORMQueryBytesOpts(raw, true)
		}
	case ClassCRLF:
		return plainFileRecord(raw) || plainCSV(raw) || len(raw) >= 22 && len(raw) <= 512 && bytes.IndexByte(raw, '\n') >= 0 && aggregateCSV.Match(raw)
	case ClassXXE:
		return plainHTML(raw) == "page"
	case ClassXSS:
		kind := plainHTML(raw)
		return kind == "form" || kind == "metadata" || kind == "page" || kind == "component"
	}
	return false
}
