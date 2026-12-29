package secvec

import (
	"bytes"
	"unicode"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
)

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

type plainHTMLMatcher struct {
	c       *ragel.ASCIIClassifier
	normHan bool
}

func (m plainHTMLMatcher) Match(b []byte) bool {
	if !m.normHan {
		return m.c.Classify(b) != 0
	}
	if len(b) > maxHTMLExampleBytes {
		return false
	}
	var buf [maxHTMLExampleBytes]byte
	norm := buf[:0]
	for rest := b; len(rest) != 0; {
		if rest[0] < utf8.RuneSelf {
			c := rest[0]
			if c == 1 || c == 2 {
				return false
			}
			norm = append(norm, c)
			rest = rest[1:]
			continue
		}
		r, n := utf8.DecodeRune(rest)
		if unicode.Is(unicode.Han, r) {
			norm = append(norm, 1)
		} else if r == '，' || r == '。' || r == '！' || r == '？' {
			norm = append(norm, 2)
		} else {
			return false
		}
		rest = rest[n:]
	}
	return m.c.Classify(norm) != 0
}

func mustCompilePlainASCII(expr string) *ragel.ASCIIClassifier {
	c, err := ragel.CompileASCIIClassifier([]string{expr}, 1024)
	if err != nil {
		panic(err)
	}
	return c
}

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

var plainPage = func() plainHTMLMatcher {
	anchor := "<a" + plainAttr("href", localAnchorPath) + htmlGap + ">" + plainText + "</a>"
	flow := "(?:" + plainHeading + "|<p>" + plainText + "</p>|" + anchor + ")"
	sectionText := "(?:" + plainText + htmlGap + "|(?:" + flow + htmlGap + ")+)"
	header := "<header>" + htmlGap + sectionText + "</header>" + htmlGap
	mainBlock := "<main>" + htmlGap + "(?:" + flow + htmlGap + ")+</main>" + htmlGap
	footer := "<footer>" + htmlGap + sectionText + "</footer>" + htmlGap
	landmarks := "(?:" + header + ")?" + mainBlock + "(?:" + footer + ")?"
	flat := "(?:" + plainText + "|(?:" + plainHeading + "|<p>" + plainText + "</p>)" + htmlGap + "(?:<p>" + plainText + "</p>" + htmlGap + ")*)"
	return plainHTMLMatcher{c: mustCompilePlainASCII("(?i:" + pageStart + "(?:" + flat + "|" + landmarks + ")</body>" + htmlGap + "</html>)"), normHan: true}
}()

// Only a single short label without a title, attributes or instructions.
// The page recognizer supplies the matching heading level.
var singleHeading = plainHTMLMatcher{c: mustCompilePlainASCII("(?i:<html>" + htmlGap + "<body>" + htmlGap + "<h[12]>[a-z0-9_-]{1,32}</h[12]>" + htmlGap + "</body>" + htmlGap + "</html>)")}

// A script MIME type alone proves nothing about its contents. Accept only
// a complete data block with a fixed vocabulary, one simple type name and
// no escapes, additional properties, nested contexts or markup.
var schemaDeclaration = func() *ragel.ASCIIClassifier {
	context := "\"@context\"" + htmlGap + ":" + htmlGap + "\"https://schema[.]org/?\""
	kind := "\"@type\"" + htmlGap + ":" + htmlGap + "\"[A-Za-z][A-Za-z0-9]{0,63}\""
	sep := htmlGap + "," + htmlGap
	return mustCompilePlainASCII("(?i:<script" + plainAttr("type", "application/ld[+]json") + htmlGap + ">)" +
		htmlGap + "[{]" + htmlGap + "(?:" + context + sep + kind + "|" + kind + sep + context + ")" +
		htmlGap + "[}]" + htmlGap + "(?i:</script>)")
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

var plainForm = func() *ragel.ASCIIClassifier {
	open := formOpen("(?:/[a-zA-Z][a-zA-Z0-9_-]*)+", "(?:get|post)")
	name := plainAttr("name", "(?:q|query|search|name|email|message|username)")
	kind := plainAttr("type", "(?:text|email|search)")
	label := plainAttr("placeholder", plainText)
	input := formInput("(?:" + name + "(?:" + kind + ")?|" + kind + name + ")(?:" + label + ")?")
	return mustCompilePlainASCII("(?i:" + open + "(?:" + input + ")+" +
		"(?:<textarea" + name + "></textarea>" + htmlGap + ")?(?:" + formButton + ")?</form>)")
}()

// Forms with sensitive field names need a much narrower grammar. Only
// unpopulated controls, an explicit POST to a local authentication route
// and the matching field roles. No free attributes or destination suffix.
var localAccountForm = func() *ragel.ASCIIClassifier {
	open := formOpen("/(?:login|sign-?in|register|sign-?up)", "post")
	required := "(?:[ \t\n\r]+required)?"
	userName := plainAttr("name", "(?:username|email)")
	userKind := plainAttr("type", "(?:text|email)")
	user := labelledControl(formInput("(?:" + userName + "(?:" + userKind + ")?|" + userKind + userName + ")" + required))
	name, kind := plainAttr("name", "password"), plainAttr("type", "password")
	password := labelledControl(formInput("(?:" + name + "(?:" + kind + ")?|" + kind + "(?:" + name + ")?)" + required))
	confirm := labelledControl(formInput(kind + plainAttr("name", "confirm(?:_password)?") + required))
	return mustCompilePlainASCII("(?i:" + open + user + password + "(?:" + confirm + ")?(?:" + formButton + ")?</form>)")
}()

var localSearchForm = func() *ragel.ASCIIClassifier {
	open := "(?:<form" + plainAttr("action", "/search") + htmlGap + ">" + htmlGap + "|" + formOpen("/search", "get") + ")"
	query := formInput(plainAttr("name", "(?:q|query|search)") + plainAttr("value", plainText))
	return mustCompilePlainASCII("(?i:" + open + query + "(?:" + formButton + ")?</form>)")
}()

// This is evidence about passive markup only. A CSRF-shaped field
// does not establish authenticity, token quality or server validation.
// Keep a single local POST, a single inert token and typed controls.
// Never accept populated payment fields, override buttons or extra IDs.
var localProfileForm = func() *ragel.ASCIIClassifier {
	post := formOpen("(?:/[a-z][a-z0-9_-]*)+", "post")
	token := plainAttr("name", "(?:csrf|xsrf)(?:[-_]?token)?")
	kind := plainAttr("type", "hidden")
	carry := formInput("(?:" + kind + token + "|" + token + kind + ")" + plainAttr("value", "[a-z0-9_-]{16,96}"))
	person := formInput(plainAttr("name", "(?:name|display[-_]?name|nickname)") + plainAttr("value", plainText))
	email := formInput(plainAttr("name", "email") + plainAttr("value", "[a-z0-9][a-z0-9._+-]*@[a-z0-9-]+(?:[.][a-z0-9-]+)+"))
	card := formInput(plainAttr("name", "card[-_]?number")+plainAttr("autocomplete", "cc-number")) +
		formInput(plainAttr("name", "(?:expiry|expiration)")) + formInput(plainAttr("name", "(?:cvv|cvc)"))
	return mustCompilePlainASCII("(?i:" + post + carry + "(?:" + person + "|" + email + "|" + card + ")(?:" + formButton + ")?</form>)")
}()

var localImageForm = mustCompilePlainASCII("(?i:<form" + plainAttr("action", "(?:/[a-z][a-z0-9_-]*)+") + plainAttr("method", "post") +
	plainAttr("enctype", "multipart/form-data") + htmlGap + ">" + htmlGap +
	formInput(plainAttr("type", "file")+plainAttr("name", "[a-z][a-z0-9_-]*")+
		plainAttr("accept", "image/(?:png|jpeg|webp)(?:,image/(?:png|jpeg|webp))*")) + formButton + "</form>)")

// A heading is optional in a standalone form page. The complete local
// form grammar still has to account for the entire body.
var pageFormStart = mustCompilePlainASCII("(?i:" + pageStart + "(?:" + plainHeading + htmlGap + ")?)")

// A component can pass a handler by reference. Match all properties in
// the same element, rejecting calls, property reads and extra attributes.
var (
	buttonKind  = mustCompilePlainASCII(plainAttr("type", "button"))
	buttonStyle = mustCompilePlainASCII(plainAttr("className", "[A-Za-z_][A-Za-z0-9_-]*(?: +[A-Za-z_][A-Za-z0-9_-]*)*"))
	buttonRef   = mustCompilePlainASCII("[ \t\n\r]+onClick" + htmlGap + "=" + htmlGap + "[{]" + htmlGap + "[a-zA-Z_][a-zA-Z_0-9]*" + htmlGap + "[}]")
	buttonText  = mustCompilePlainASCII(htmlGap + ">" + plainText + "</button>")
)

func componentButton(b []byte) bool {
	if !operandStarts(b, "<button") {
		return false
	}
	b = b[7:]
	seen := 0
	for i := 0; i < 3; i++ {
		if seen&1 == 0 {
			if bits, end := buttonKind.LongestPrefix(b); bits != 0 {
				seen |= 1
				b = b[end:]
				continue
			}
		}
		if seen&2 == 0 {
			if bits, end := buttonStyle.LongestPrefix(b); bits != 0 {
				seen |= 2
				b = b[end:]
				continue
			}
		}
		if seen&4 == 0 {
			if bits, end := buttonRef.LongestPrefix(b); bits != 0 {
				seen |= 4
				b = b[end:]
				continue
			}
		}
		break
	}
	return seen == 7 && buttonText.Classify(b) != 0
}

func skipHTMLGap(b []byte) []byte {
	i := 0
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	return b[i:]
}

func takeControlIdent(b []byte) (ident, rest []byte, ok bool) {
	if len(b) == 0 || !((b[0] >= 'a' && b[0] <= 'z') || (b[0] >= 'A' && b[0] <= 'Z') || b[0] == '_') {
		return nil, b, false
	}
	i := 1
	for i < len(b) && i < 48 && ((b[i] >= 'a' && b[i] <= 'z') || (b[i] >= 'A' && b[i] <= 'Z') || (b[i] >= '0' && b[i] <= '9') || b[i] == '_') {
		i++
	}
	return b[:i], b[i:], true
}

func parseControlValueAttr(b []byte) (field, rest []byte, ok bool) {
	if len(b) == 0 || (b[0] != ' ' && b[0] != '\t' && b[0] != '\n' && b[0] != '\r') {
		return nil, b, false
	}
	p := skipHTMLGap(b)
	if !operandStarts(p, "value") {
		return nil, b, false
	}
	p = skipHTMLGap(p[5:])
	if len(p) == 0 || p[0] != '=' {
		return nil, b, false
	}
	p = skipHTMLGap(p[1:])
	if len(p) == 0 || p[0] != '{' {
		return nil, b, false
	}
	p = skipHTMLGap(p[1:])
	if !operandStarts(p, "state.") {
		return nil, b, false
	}
	id, p, ok := takeControlIdent(p[6:])
	if !ok {
		return nil, b, false
	}
	p = skipHTMLGap(p)
	if len(p) == 0 || p[0] != '}' {
		return nil, b, false
	}
	return id, p[1:], true
}

func parseControlChangeAttr(b []byte) (param, setter, arg, rest []byte, ok bool) {
	if len(b) == 0 || (b[0] != ' ' && b[0] != '\t' && b[0] != '\n' && b[0] != '\r') {
		return nil, nil, nil, b, false
	}
	p := skipHTMLGap(b)
	if !operandStarts(p, "onChange") {
		return nil, nil, nil, b, false
	}
	p = skipHTMLGap(p[8:])
	if len(p) == 0 || p[0] != '=' {
		return nil, nil, nil, b, false
	}
	p = skipHTMLGap(p[1:])
	if len(p) == 0 || p[0] != '{' {
		return nil, nil, nil, b, false
	}
	p = skipHTMLGap(p[1:])
	if len(p) > 0 && p[0] == '(' {
		param, p, ok = takeControlIdent(p[1:])
		if !ok || len(p) == 0 || p[0] != ')' {
			return nil, nil, nil, b, false
		}
		p = p[1:]
	} else {
		param, p, ok = takeControlIdent(p)
		if !ok {
			return nil, nil, nil, b, false
		}
	}
	p = skipHTMLGap(p)
	if !operandStarts(p, "=>") {
		return nil, nil, nil, b, false
	}
	p = skipHTMLGap(p[2:])
	if !operandStarts(p, "set") {
		return nil, nil, nil, b, false
	}
	setter, p, ok = takeControlIdent(p[3:])
	if !ok || len(p) == 0 || p[0] != '(' {
		return nil, nil, nil, b, false
	}
	arg, p, ok = takeControlIdent(p[1:])
	if !ok {
		return nil, nil, nil, b, false
	}
	switch {
	case operandStarts(p, ".target.value)"):
		p = p[len(".target.value)"):]
	case operandStarts(p, ".currentTarget.value)"):
		p = p[len(".currentTarget.value)"):]
	default:
		return nil, nil, nil, b, false
	}
	p = skipHTMLGap(p)
	if len(p) == 0 || p[0] != '}' {
		return nil, nil, nil, b, false
	}
	return param, setter, arg, p[1:], true
}

func controlledInput(b []byte) bool {
	if !operandStarts(b, "<input") {
		return false
	}
	b = b[6:]
	var field, param, setter, arg []byte
	for i := 0; i < 2; i++ {
		if field == nil {
			if f, rest, ok := parseControlValueAttr(b); ok {
				field = f
				b = rest
				continue
			}
		}
		if setter != nil {
			return false
		}
		p, s, a, rest, ok := parseControlChangeAttr(b)
		if !ok {
			return false
		}
		param, setter, arg, b = p, s, a, rest
	}
	if field == nil || setter == nil || string(browserSpace(b)) != "/>" {
		return false
	}
	return field[0] >= 'a' && field[0] <= 'z' && field[0]-'a'+'A' == setter[0] &&
		bytes.Equal(field[1:], setter[1:]) && bytes.Equal(param, arg)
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
	// Keep Unicode case folding out of tag names and attribute roles,
	// mapping allowed Han runes to \x01 and CJK punctuation to \x02.
	angles := 0
	var normBuf [maxHTMLExampleBytes]byte
	norm := normBuf[:0]
	for rest := b; len(rest) != 0; {
		if rest[0] < utf8.RuneSelf {
			c := rest[0]
			if c == 1 || c == 2 {
				return ""
			}
			if c == '<' || c == '>' {
				angles++
			}
			norm = append(norm, c)
			rest = rest[1:]
			continue
		}
		r, n := utf8.DecodeRune(rest)
		if unicode.Is(unicode.Han, r) {
			norm = append(norm, 1)
		} else if r == '，' || r == '。' || r == '！' || r == '？' {
			norm = append(norm, 2)
		} else {
			return ""
		}
		rest = rest[n:]
	}
	if escapedAngles != 0 && escapedAngles != angles {
		return ""
	}
	if sliceHasPrefixASCII(norm, "<script") {
		if schemaDeclaration.Classify(norm) != 0 {
			return "metadata"
		}
		return ""
	}
	if componentButton(norm) || controlledInput(norm) {
		return "component"
	}
	if !sliceHasPrefixASCII(norm, "<form") {
		if plainPage.c.Classify(norm) != 0 {
			return "page"
		}
		const end = "</body></html>"
		bits, startLen := pageFormStart.LongestPrefix(norm)
		if bits == 0 || startLen == 0 || len(norm) <= startLen+len(end) || !httpHasSuffixFold(norm, end) {
			return ""
		}
		norm = norm[startLen : len(norm)-len(end)]
	}
	if plainForm.Classify(norm) != 0 || localSearchForm.Classify(norm) != 0 || localAccountForm.Classify(norm) != 0 || localProfileForm.Classify(norm) != 0 || localImageForm.Classify(norm) != 0 {
		return "form"
	}
	return ""
}

// Fields with line breaks require paired quotes. Plain text cannot
// contain a colon, a formula prefix or a control byte. A colon is legal
// only in an ISO timestamp. Count columns after consuming each cell.
var csvTimestamp = mustCompilePlainASCII("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]+)?Z")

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
	return csvTimestamp.Classify(value) != 0
}

// Numeric aggregate records are labelled per row and need not have a
// header or a common width. A currency and a date type the first row.
// Subsequent records contain only counts. No free text or header colon.
var aggregateCSV = mustCompilePlainASCII("[A-Za-z][A-Za-z_]*,[0-9]+(?:[.][0-9]+)?,[A-Z]{3},[0-9]{4}-[0-9]{2}-[0-9]{2}(?:\r?\n[A-Za-z][A-Za-z_]*,[0-9]+)+\r?\n?")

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
			if csvTimestamp.Classify(b[:end]) != 0 {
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
		return plainFileRecord(raw) || plainCSV(raw) || len(raw) >= 22 && len(raw) <= 512 && bytes.IndexByte(raw, '\n') >= 0 && aggregateCSV.Classify(raw) != 0
	case ClassXXE:
		return plainHTML(raw) == "page"
	case ClassXSS:
		kind := plainHTML(raw)
		return kind == "form" || kind == "metadata" || kind == "page" || kind == "component"
	}
	return false
}
