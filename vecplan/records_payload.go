package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

const (
	FileObject uint64 = 1 << iota
	FileMemberList
	FileDirectory
	FileText
	FileTable
	FilePDF
	MarkupPage
	MarkupLandmarks
	MarkupLogin
	MarkupLoginPage
	MarkupPhoto
	MarkupProfile
	MarkupSearchPage
	MarkupData
	MarkupLabeledLogin
	MarkupSearch
	MarkupHeading
	MarkupComponentButton
	MarkupBoundInput
	MarkupBoundInputReversed
	FileNumberRows
)

const ManifestEntryLimit = 64

// MarkupAtoms references the same attribute and text productions used by
// page declarations. The compiler only sees their closed languages.
type MarkupAtoms struct {
	Start, Heading, Text, Space, Path string
	Attr                              func(string, string) string
}

func (m MarkupAtoms) forms() []string {
	gap, attr := m.Space, m.Attr
	const end = `</body>[ \t\r\n]*</html>(\r?\n)?`
	elem := func(name, body string) string { return "<" + name + ">" + body + "</" + name + ">" + gap }
	paragraph := elem("p", m.Text)
	heading := m.Heading + gap
	link := "<a" + attr("href", m.Path) + ">" + m.Text + "</a>" + gap
	list := elem("ul", "("+elem("li", m.Text)+")+")
	landmarks := elem("header", "("+heading+"|"+link+")") +
		elem("main", "("+heading+")?("+paragraph+")+("+list+")?("+link+")*") +
		elem("footer", "("+m.Text+"|"+paragraph+")")
	page := m.Start + `(` + heading + `)?(` + paragraph + `)+` + end
	button := elem("button", m.Text)
	control := func(fields string) string { return "<input" + fields + gap + "/?>" + gap }
	form := func(target, content string) string {
		action := attr("action", target)
		method := attr("method", "post")
		return "<form(?:" + action + method + "|" + method + action + ")>" + gap + content + "</form>"
	}
	name := func(label string) string { return attr("name", label) }
	typ := func(label string) string { return attr("type", label) }
	value := func(label string) string { return attr("value", label) }
	login := form("/(sign-in|login|session)", control(name("(email|username)"))+control(typ("password")+name("password"))+button)
	const image = `image/(png|jpeg|webp|gif)`
	photo := "<form" + attr("action", "/(profile|account)/(photo|avatar)") + attr("method", "post") + attr("enctype", "multipart/form-data") + ">" + gap +
		control(typ("file")+name("(picture|avatar|photo)")+attr("accept", image+`(,`+image+`)*`)) + button + "</form>"
	csrf := control(name("(csrf_token|csrf)") + typ("hidden") + value("[a-z0-9_-]+"))
	nickname := control(name("(nickname|display_name)") + value(m.Text))
	mail := control(name("email") + value(`[a-z0-9._+-]+@([a-z0-9-]+[.])+[a-z]{2,}`))
	profile := form("/(profile|settings|account)/edit", csrf+`(`+nickname+"|"+mail+`)(`+button+`)?`)
	search := "<form" + attr("action", "/search") + ">" + gap + control(name("(q|query)")+value(m.Text)) + "</form>"
	item := `"@type"` + gap + ":" + gap + `"[a-z][a-z0-9]*"`
	context := `"@context"` + gap + ":" + gap + `"https://schema[.]org/?"`
	data := "<script" + attr("type", `application/ld[+]json`) + ">" + gap + `\{` + gap + `(` + item + gap + "," + gap + context + "|" + context + gap + "," + gap + item + `)` + gap + `\}` + gap + "</script>"
	labeledLogin := form("/(login|sign-in|session)", elem("label", m.Text+control(typ("email")+name("email")+`[ \t]+required`))+elem("label", m.Text+control(name("password")+typ("password")))+button)
	query := "<form" + attr("method", "get") + "(" +
		attr("action", "/search") + ">" + gap + control(name("(q|query)")+value(m.Text)) + "|" +
		attr("action", m.Path) + ">" + gap + control(typ("search")+name("(q|query)")) +
		")" + button + "</form>"
	forms := []string{page, m.Start + landmarks + end, login, m.Start + "(" + heading + ")?" + login + gap + end, photo, profile, m.Start + search + gap + end, data, labeledLogin, query, m.Start + heading + end}
	for i := range forms {
		forms[i] = "(?i:" + forms[i] + ")"
	}
	return forms
}

// ClosedRecordColumns compiles the document envelope and the object
// reducer together. Keys, nesting and closure come from RecordPlan.
// Content tags alone never commit a manifest.
func ClosedRecordColumns(markup MarkupAtoms) (*ragel.ColumnForms, error) {
	symbols, err := markupSymbols()
	if err != nil {
		return nil, err
	}
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	const words = letters + "0123456789_-"
	const text = words + " ."
	records, err := ragel.CompileRecordPlan(ragel.RecordSpec{
		KeyInitial: letters, KeyBytes: words, MemberBytes: text, ElementBytes: text,
		KeyNames: []string{"role", "roles", "user_role", "account_role", "admin", "is_admin", "access_level", "privilege", "permissions", "constructor", "prototype", "script", "scripts", "cmd", "command", "shell", "eval", "exec", "payload", "token", "password", "authorization"},
		Signed:   true, Spaces: true, NestedArrays: true, MaxBytes: 4096, KeyLimit: 48, ObjectDepth: 5, ArrayObjectDepth: 3, IntegerDigits: 16, MemberFraction: 8, ElementFraction: 8, MaxKeys: 64, MaxElements: 32, MaxObjectIndex: 16})
	if err != nil {
		return nil, err
	}
	const stem = `[a-zA-Z0-9_\x01-]+`
	header := func(ext, media string) string {
		tag := `(?i:content-type:[ \t]+` + media + `)`
		return `filename=` + stem + `[.](?i:` + ext + `)(\r\n` + tag + `\r\n\r\n|\n` + tag + `\n\n)`
	}
	object := header("json", "application/json")
	head, err := ragel.CompileASCIIClassifier([]string{object}, 256)
	if err != nil {
		return nil, err
	}
	const gap = `[ \r\n\t]*`
	const field = `"[A-Za-z][A-Za-z0-9_-]*"` + gap + `:` + gap
	const label = field + `"[a-zA-Z0-9_ \x01\x02-]+"`
	const entry = stem + `[.](?i:png|jpg|jpeg|gif|webp|csv|pdf|txt)`
	const leaf = field + `"` + entry + `"`
	const file = `(` + stem + `/)*` + entry
	const list = `([0-9]+ [a-zA-Z]+: |list includes )` + file + `(,[ \t]*` + file + `)*`
	const row = stem + `(,` + stem + `)+`
	forms := []string{
		object + `(?s:\{.*\})`,
		object + `\{` + gap + `(` + label + gap + "," + gap + `)*` + leaf + gap + `(,` + gap + field + `"([a-zA-Z0-9_ \x01\x02-]+|` + entry + `)"` + gap + `)*\}`,
		header("zip", "application/zip") + `PK\x03\x04 ` + list,
		header("txt", "text/plain") + markup.Text,
		header("csv", "text/csv") + row + `(\r?\n` + row + `)+`,
		header("pdf", "application/pdf") + `%PDF-[12][.][0-9]\r?\n` + markup.Text,
	}
	forms = append(forms, markup.forms()...)
	// A component property and a handler reference have different case
	// and scope requirements than HTML attribute names.
	buttonClass := markup.Attr("className", `[a-zA-Z0-9_-]+( [a-zA-Z0-9_-]+)*`)
	buttonType := markup.Attr("type", "button")
	const handler = `[ \t]+onClick=\{(on|handle)[A-Z][a-zA-Z0-9]*\}`
	button := `<button(` + buttonClass + handler + buttonType + "|" + buttonType + handler + buttonClass + `)>` + markup.Text + `</button>`
	const opening = `<input[ \t]+`
	const state = `value=\{state[.]`
	const word = `[a-z][A-Za-z0-9]*`
	const property = state + word + `\}`
	const change = `onChange=\{`
	const bound = `[ \t]*=>[ \t]*set`
	const handlerHead = change + `(\(event\)|e)` + bound
	const setter = `[A-Z][A-Za-z0-9]*`
	const receiver = `[.](currentTarget|target)[.]value\)\}`
	const body = change + `(\(event\)` + bound + setter + `\(event|e` + bound + setter + `\(e)` + receiver
	const sep = `[ \t]+`
	const end = `[ \t]*/>`
	const number = `-?[0-9]+([.][0-9]+)?`
	const metric = `[a-zA-Z][a-zA-Z_0-9]*,` + number
	const period = `,[A-Z]{3},[0-9]{4}-[0-9]{2}-[0-9]{2}`
	forms = append(forms, button, opening+property+sep+body+end, opening+body+sep+property+end, metric+period+`(\n`+metric+`|\r\n`+metric+`)`)
	capture := func(head, word string) ragel.ColumnSpanSpec {
		return ragel.ColumnSpanSpec{Head: fieldplan.CompileWireForms(head), Value: fieldplan.CompileWireForms(word)}
	}
	spans := []ragel.ColumnSpanSpec{capture(opening+state, word), capture(opening+property+sep+handlerHead, setter), capture(opening+handlerHead, setter), capture(opening+body+sep+state, word)}
	// Text cells may contain mapped letters. A quoted label may span
	// lines, but each continuation must start a new label. Operators,
	// control characters, and a free colon are not label syntax.
	const atom = `[A-Za-z0-9\x01\x1f][A-Za-z0-9\x01\x02\x1f ._-]*`
	const iso = `[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]+)?Z`
	const cell = `(` + atom + `|` + iso + `)`
	table := ragel.TabularSpec{Cell: fieldplan.CompileWireForms(cell),
		Quoted:    fieldplan.CompileWireForms(cell + `((,[ \t]*(\r?\n)?|\r?\n)` + cell + `)*`),
		Separator: ',', Quote: '"', MaxRows: 512, MaxColumns: 128}
	return ragel.CompileColumnForms(ragel.ColumnFormsSpec{
		Limit: 4096, Symbols: symbols, Reserved: "\x01\x02\x1e\x1f", OtherLetters: 0x1f, Table: &table, Count: ",",
		Spans: spans, Equal: []ragel.ColumnEquality{{Left: 0, Right: 1, FoldInitial: true}, {Left: 2, Right: 3, FoldInitial: true}}, Forms: forms, Record: &ragel.ColumnRecordSpec{Head: head, Plan: records, QuotedClass: [256]byte{1: 'X', 2: '.'}},
	})
}

func docSymbols() (*ragel.SymbolMap, error) { return textSymbols(nil) }

func markupSymbols() (*ragel.SymbolMap, error) {
	return textSymbols([]ragel.SymbolRange{
		{First: '、', Last: '、', Bytes: "\x1e"},
		{First: '：', Last: '；', Bytes: "\x1e"},
	})
}

func textSymbols(extra []ragel.SymbolRange) (*ragel.SymbolMap, error) {
	reject := ragel.SymbolValue{Class: 1}
	return ragel.CompileScriptMap(reject, reject, append([]ragel.SymbolRange{
		{First: '。', Last: '。', Bytes: "\x02"}, {First: '！', Last: '！', Bytes: "\x02"},
		{First: '，', Last: '，', Bytes: "\x02"}, {First: '？', Last: '？', Bytes: "\x02"},
	}, extra...), "Han", ragel.SymbolValue{Byte: 1})
}
