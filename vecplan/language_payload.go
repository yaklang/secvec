package vecplan

import (
	"strings"
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// The column subscription is independent of source ownership. Full
// matches and captures are scoped to one physical field. All dictionaries
// are compiled once and the inspection API returns copies.
const (
	LayoutFile uint64 = 1 << iota
	LayoutRange
	LayoutRecord
	LayoutPairs
	LayoutIdentifier
	LayoutSelectorComparison
	LayoutTypedComparison
	LayoutBareComparison
	LayoutTypedCall
	LayoutColumnCall
	LayoutSlice
	LayoutMeasure
	LayoutMemberTest
	LayoutScalarProjection
	LayoutAssignment
	LayoutInterrupted
	LayoutTemplate
	LayoutRead
	LayoutDigest
	LayoutCallback
	LayoutExecution
	LayoutFileLabel
	LayoutQuantity
	LayoutContact
	LayoutTimestamp
	LayoutKeyPair
	LayoutReservedKey
	LayoutTransform
	LayoutReturnedCondition
	LayoutCallbackToken
)
const (
	LayoutDeclarationName = iota
	LayoutAssignmentName
	LayoutAssignmentValue
	LayoutProduct
	LayoutCallbackName
	LayoutDirectKey
	LayoutQuotedKey
	LayoutDirectCall
	LayoutUnquotedCall
	LayoutOwner
	LayoutOwnerAgain
	LayoutMember
	LayoutMemberAgain
	LayoutLeftOperand
	LayoutRightOperand
)
const (
	layoutLetters  = `[A-Za-z]`
	layoutWord     = layoutLetters + `[A-Za-z0-9]*`
	layoutID       = layoutWord + `(_[a-zA-Z0-9]+)*`
	layoutNumber   = `-?[0-9]+([.][0-9]+)?`
	layoutArgument = `(` + layoutID + `|` + layoutNumber + `)`
	layoutCompare  = `([=!]=|[<>]=?)`
	layoutBool     = `(true|false|null)`
	layoutWs       = `[ \t\r\n]*`
)

var callbackNames = strings.Fields("eval interpret system exec passthru shell_exec popen proc_open phpinfo assert")

func CallbackNames() []string { return append([]string(nil), callbackNames...) }

var numericTargets = strings.Fields("int integer tinyint smallint bigint utinyint usmallint ubigint float double real decimal numeric bignumeric decfloat int8 int16 int32 int64 uint8 uint16 uint32 uint64 float32 float64")
var numericAggregates = strings.Fields("avg sum count min max mean median stddev variance stddev_pop stddev_samp var_pop var_samp approx_percentile percentile")
var valueOperators = append(strings.Fields("abs array ceil ceiling coalesce concat date_add date_diff date_trunc exp floor greatest if ifnull least length ln log lower mod nullif pow power round sign sqrt substr substring timestamp trim trunc upper"), numericAggregates...)

func DataVocabulary() ([]string, []string, []string) {
	return append([]string(nil), numericTargets...), append([]string(nil), valueOperators...), append([]string(nil), numericAggregates...)
}
func layoutClasses(exprs ...string) *ragel.ASCIIClassifier {
	return fieldplan.CompileBoundedWireForms(1024, exprs...)
}

func dataTree(projection bool) *ragel.NestedColumnPlan {
	// Every closing frame emits exactly one marker, illegal in source.
	// Header and cell scopes reset at each argument boundary.
	const marker = `\x01`
	column := layoutID + `([.]` + layoutID + `)?`
	base := `(` + layoutNumber + `|` + marker + `|` + column + `|'[a-zA-Z0-9]+([. :_-][a-zA-Z0-9]+)*')`
	if projection {
		base = `(` + layoutArgument + `|` + marker + `)`
	}
	cast := `(?i: as (` + strings.Join(numericTargets, "|") + `))`
	var simple []string
	for _, op := range valueOperators {
		if !containsForm(numericAggregates, op) && op != "array" {
			simple = append(simple, op)
		}
	}
	fn := `(?i:` + strings.Join(simple, "|") + `)`
	agg := `(?i:` + strings.Join(numericAggregates, "|") + `)`
	const no = `\x01`
	child := []string{fn, agg, `(?i:cast)`, `(?i:array)`, ""}
	root := []string{fn, agg, no, `(?i:array)`, no}
	end := ";"
	if projection {
		prefix := `(?i:select )`
		root = []string{prefix + fn, prefix + agg, prefix + child[2], prefix + child[3], no}
		child[4] = no
		end = ""
	}
	rules := []ragel.NestedColumnRule{
		{Open: '(', Close: ')', Accept: 1},
		{Open: '(', Close: ')', Accept: 1, Count: projection},
		{Open: '(', Close: ')', Accept: 2, Single: true},
		{Open: '(', Close: ')', Accept: 1, Empty: !projection},
		{Open: '[', Close: ']', Accept: 1},
	}
	// An empty array is an argument, never a complete statement.
	if !projection {
		root[3] = no
		root[0] = `(` + fn + `|(?i:array))`
	}
	plan, e := ragel.CompileNestedColumn(ragel.NestedColumnSpec{
		Root: layoutClasses(root...), Child: layoutClasses(child...), Cell: layoutClasses(base, base+cast), Tail: layoutClasses(end),
		Separator: ',', Space: ' ', Terminal: 1, MaxDepth: 4, MaxCount: 1, Rules: rules})
	if e != nil {
		panic(e)
	}
	return plan
}
func containsForm(set []string, name string) bool {
	for _, x := range set {
		if x == name {
			return true
		}
	}
	return false
}

// PayloadLayout returns the shared immutable column plan.
func PayloadLayout() *ragel.ColumnForms { return payloadLayout() }

var payloadLayout = sync.OnceValue(func() *ragel.ColumnForms {
	const period = `[1-9][0-9]*(ms|[smhdwy])`
	const component = layoutWord + `:[a-zA-Z0-9]+([.][0-9]+)?`
	// A sequence of append-only names does not establish an index.
	const arrayKey = layoutLetters + `[0-9]*` + layoutWord
	const letters = `[a-zA-Z0-9]`
	const valueWord = `([0-9]{3,}` + layoutWord + `|[0-9]{2}` + layoutLetters + letters + `+|[0-9]` + layoutLetters + letters + `{2,}|` + layoutLetters + letters + `{3,})`
	const appendPair = arrayKey + `\[\]=` + valueWord
	const pair = arrayKey + `\[[0-9]*\]=` + valueWord
	const indexedPair = arrayKey + `\[[0-9]+\]=` + valueWord
	const number = `(` + layoutNumber + `|[0-9]+[uU])`
	const op = ` ?` + layoutCompare + ` ?`
	ref := layoutID + `[.]` + layoutID
	to := `(?i: as (` + strings.Join(numericTargets, "|") + `))`
	cast := func(value string) string { return `(?i:cast)\(` + value + to + `\)` }
	const member = `[.]` + layoutWord
	const idx = `(0|-?[1-9][0-9]*)`
	const step = `(:-?[1-9][0-9]*|:)?`
	const slice = `(` + idx + `:` + idx + `?` + step + `|:` + idx + step + `|::-?[1-9][0-9]*)`
	const chain = `@(` + layoutWs + member + `)*`
	const cmp = layoutWs + layoutCompare + layoutWs
	const attr = `@` + member
	const agg = `(length\(` + layoutWs + chain + `|count\(` + layoutWs + chain + `(` + layoutWs + `[.][*])?)` + layoutWs + `\)` + cmp + `(0|[1-9][0-9]*)`
	const predicate = `(` + attr + `(` + cmp + attr + `)?|` + agg + `)`
	const neg = `(!` + layoutWs + `)?`
	const identifier = layoutLetters + `[A-Za-z0-9]{0,31}`
	const declaration = `(?i:declare) @`
	const binding = declaration + identifier + ` (?i:n?varchar|varbinary) ?\( ?[0-9]{1,5}\) (?i:select|set) @`
	const value = binding + identifier + ` ?= ?`
	const binary = `0[xX][[:xdigit:]]{4,32}`
	const product = ` ?[0-9]+ ?[*] ?[0-9]+ ?`
	const templ = `(\{\{` + product + `\}\}|<%=` + product + `%>)`
	const cat = `(?i:concat)\(`
	const code = `(?i:chr)\([0-9]+\)`
	const read = `(?i:\(select (substring|substr)\((current_database|database|version|current_user)\(\),[0-9]+,[0-9]+\)\))`
	const hex = `0[xX][[:xdigit:]]+`
	const text = `("[A-Za-z0-9_-]+"|'[A-Za-z0-9_-]+'|[0-9]+)`
	const sep = layoutWs + `,` + layoutWs
	const callback = `\{\{` + layoutWs + `app[.]request[.](query|request|cookies|headers|attributes)[.]filter\(` + layoutWs + text + sep + `(null|[0-9]+)` + sep + `1024` + sep + `\{` + layoutWs + `("options"|'options')` + layoutWs + `:` + layoutWs
	const cbEnd = layoutWs + `\}` + layoutWs + `\)` + layoutWs + `\}\}`
	quoted := func(x string) string { return `("` + x + `"|'` + x + `')` }
	executable := `(?i:` + strings.Join(callbackNames, "|") + `)`
	const startKey = `[^:]*[,{][ \t]{0,4}`
	const key = `[a-zA-Z][a-zA-Z0-9_-]{2,39}`
	const call = `(?i:javascript:(alert|prompt|confirm|eval|fetch|window[.]open|document[.]write)\(('[a-z0-9_. -]{1,64}'|[0-9]{1,64}|[a-z_][a-z0-9_]{0,63})\);?)`
	span := func(head, body string) ragel.ColumnSpanSpec {
		return ragel.ColumnSpanSpec{Head: layoutClasses(head), Value: layoutClasses(body)}
	}
	name := func(q string) ragel.ColumnSpanSpec {
		v := span(startKey+q, key)
		v.Tail = layoutClasses(q + `[ \t]{0,4}:[ \t]{0,4}` + q)
		v.Name = NameSpelling()
		return v
	}
	const attributed = identifier + `\[` + identifier + `\]=[a-zA-Z0-9_-]+`
	const reserved = `(?i:constructor|prototype|__proto__)`
	const tel = `\+[1-9](-?[0-9]){7,14}`
	const quantity = `([0-9]+|[1-9][0-9]{0,2}(,[0-9]{3})+)([.][0-9]+)?`
	const quotedAtom = `[A-Za-z0-9_-]{1,64}`
	const statement = `; ?return `
	const eq = ` ?===? ?`
	returned := func(q string) string {
		return q + statement + q + quotedAtom + q + eq + q + quotedAtom + q + ` ?(&&|\|\|) ?` + q + q + eq + q
	}
	const left = `['"]` + statement + `['"]`
	s := ragel.ColumnFormsSpec{Limit: 512, Forms: []string{
		layoutWord + `([_-][A-Za-z0-9]+)*[_ ]?\([0-9]+\)[.](?i:pdf|txt|docx?|xlsx?|pptx?|png|gif|jpe?g)`,
		`(` + layoutID + `\()+` + layoutID + `(\{` + layoutWord + `="[a-zA-Z0-9]+"\})?\[` + period + `\]( (anchored|smoothed))?\)+`,
		component + `[|]` + component + `([|]` + component + `)+`,
		`(` + indexedPair + `(&` + pair + `)+|(` + appendPair + `&)+` + indexedPair + `(&` + pair + `)*)`,
		`[a-zA-Z0-9]+([_-][a-zA-Z0-9]+)+([.][0-9]+)?`,
		`\$\[\?@[.]` + layoutWord + op + `(` + layoutNumber + `|` + layoutBool + `|"[a-zA-Z0-9]*"|'[a-zA-Z0-9]*')\]`,
		layoutWord + `\(` + number + `\)` + op + number,
		layoutWord + `\(-?[0-9]+\)` + op + `-?[0-9]+`,
		layoutID + `\(` + cast(layoutNumber) + `(, ?` + cast(layoutNumber) + `)*\);?`,
		layoutID + `\((` + ref + `|` + cast(ref) + `), ?` + layoutNumber + `\);`,
		`\$(` + member + `)*\[` + slice + `\]`,
		`\$(` + member + `)*\[\?(length|count)\(@(` + member + `)*\)` + op + `[0-9]+\]`,
		`\$\[` + layoutWs + `\?` + layoutWs + `(` + predicate + `|` + neg + attr + `|` + neg + `\(` + layoutWs + predicate + layoutWs + `\))` + layoutWs + `\]`,
		`(?i:select )` + layoutID + `\(` + layoutArgument + `(, ?` + layoutArgument + `)*\)`,
		value + binary + `(;| ?[.]{3})?`,
		`(?i:or|xor|and) [0-9]+ --['"]`,
		`(` + layoutID + `=)?` + templ,
		cat + `(` + code + `,` + read + `|` + cat + code + `,` + read + `\)),` + code + `\)`,
		cat + hex + `,(?i:md5|sha1)\([0-9]+\),` + hex + `\)`,
		callback + quoted(layoutID) + cbEnd,
		callback + quoted(executable) + cbEnd,
		layoutWord + `([_-][a-zA-Z0-9]+)*[.](?i:pdf|txt|docx?|xlsx?|pptx?|webp|png|gif|jpe?g|css|csv)`,
		layoutID + `(,` + layoutNumber + `|: [$]` + quantity + `)`,
		`(tel:` + tel + `|sms:` + tel + `([?]body=[A-Za-z0-9 ]+)?)`,
		`(exported_at|updated_at|created_at|timestamp): [0-9]{4}-(0[1-9]|1[012])-([012][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]{1,9})?Z`,
		attributed + `&` + attributed,
		`(` + attributed + `&)?` + layoutID + `\[` + reserved + `\]=.*`,
		`(?i:upper|lower|length|trim|ltrim|rtrim|char_length)\(` + layoutID + `\)`,
		`(` + returned("'") + "|" + returned(`"`) + `)`,
		executable,
	}, Spans: []ragel.ColumnSpanSpec{
		span(declaration, identifier), span(binding, identifier), span(value, binary), span(`(`+layoutID+`=)?`, templ),
		span(callback+`['"]`, layoutID), name(`"`), name(`\\"`),
		span(`[^:]*:[^"]*"`, call), span(`[^:]*:`, call),
		span("", identifier), span(attributed+"&", identifier),
		span(identifier+`\[`, identifier), span(attributed+"&"+identifier+`\[`, identifier),
		span(left, quotedAtom), span(left+quotedAtom+`['"]`+eq+`['"]`, quotedAtom),
	}, Equal: []ragel.ColumnEquality{{Left: LayoutDeclarationName, Right: LayoutAssignmentName}, {Left: LayoutOwner, Right: LayoutOwnerAgain}, {Left: LayoutMember, Right: LayoutMemberAgain}, {Left: LayoutLeftOperand, Right: LayoutRightOperand}},
		Nested: []*ragel.NestedColumnPlan{dataTree(true), dataTree(false)}}
	p, err := ragel.CompileColumnForms(s)
	if err != nil {
		panic(err)
	}
	return p
})
