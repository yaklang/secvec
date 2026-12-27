//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// Compact token classes preserve operand roles and punctuation, never
// the value of an identifier or a literal. Punctuation occupies 0..127.
const (
	argName byte = 128 + iota
	argNumber
	argList
	argStatus
	argExecute
	argConfig
	argPrivateFile
	argBool
	argFilter
	argSelect
	argConvert
	argDialog
	argDynamic
	argServer
	argInclude
	argDrive
	argString
	argNetwork
	argInventory
	argReader
	argFrom
	argCopy
	argTo
	argCatalog
	argAggregate
	argPad
	argIdentity
	argIs
	argNot
	argTruth
	argPattern
	argIf
	argElse
	argMutation
	argAs
	argBackup
	argDatabase
	argGrant
	argInterpreter
	argShellVar
	argOutput
	argSystemQuery
)

var argumentClasses = func() ragel.TokenClasses {
	d, err := ragel.NewTokenClasses(map[string]byte{
		"ls": argList, "dir": argList,
		"whoami": argStatus, "pwd": argStatus, "uname": argStatus, "netstat": argStatus, "ifconfig": argStatus, "ipconfig": argStatus,
		"exec": argExecute, "system": argExecute, "passthru": argExecute,
		"etc": argConfig, "passwd": argPrivateFile, "shadow": argPrivateFile, "gshadow": argPrivateFile, "hosts": argPrivateFile, "sudoers": argPrivateFile, "issue": argPrivateFile,
		"or": argBool, "and": argBool, "xor": argBool, "where": argFilter, "having": argFilter,
		"select": argSelect, "cast": argConvert, "convert": argConvert,
		"alert": argDialog, "prompt": argDialog, "confirm": argDialog, "expression": argDynamic,
		"php": argServer, "include": argInclude, "require": argInclude, "string": argString,
		"net": argNetwork, "view": argInventory, "share": argInventory, "session": argInventory, "localgroup": argInventory, "accounts": argInventory,
		"cat": argReader, "head": argReader, "tail": argReader, "more": argReader,
		"from": argFrom, "copy": argCopy, "to": argTo,
		"tables": argCatalog, "columns": argCatalog, "schemata": argCatalog,
		"xmlagg": argAggregate, "xmlgroup": argAggregate, "listagg": argAggregate,
		"jsonagg": argAggregate, "arrayagg": argAggregate,
		"lpad": argPad, "rpad": argPad, "user": argIdentity, "database": argDatabase,
		"is": argIs, "not": argNot, "true": argTruth, "false": argTruth, "null": argTruth,
		"like": argPattern, "ilike": argPattern, "regexp": argPattern, "rlike": argPattern,
		"if": argIf, "else": argElse, "as": argAs,
		"update": argMutation, "insert": argMutation, "delete": argMutation, "drop": argMutation, "alter": argMutation,
		"backup": argBackup, "restore": argBackup,
		"grant": argGrant, "revoke": argGrant, "deny": argGrant,
		"sh": argInterpreter, "bash": argInterpreter, "dash": argInterpreter, "ksh": argInterpreter, "zsh": argInterpreter,
		"shell": argShellVar, "echo": argOutput, "printf": argOutput,
		// Ambiguous identifiers, meaningful only under an interpreter
		// or beyond a separately terminated function body.
		"id": argSystemQuery, "groups": argSystemQuery, "hostname": argSystemQuery,
	})
	if err != nil {
		panic(err)
	}
	return d
}()

// Keep a fixed prefix of role transitions for short arguments and a
// rolling suffix for long arguments. The field decoder forks this state
// before the first edit, including an unfinished token in the lexer.
type argumentState ragel.TokenRegisters

const (
	argHead       = 0 // two words
	argSuffix     = 2
	argGaps       = 3
	argCount      = 4
	argEnd        = 5
	argFacts      = 6
	argFirstCall  = 7
	argSecondCall = 8
	argParent     = 9
	argCallee     = 10
	argStyleCall  = 11
)

func (a *argumentState) at(n int) byte {
	if uint(n) >= 16 || uint64(n) >= a[argCount] {
		return 0
	}
	return byte(a[argHead+n/8] >> (8 * (n % 8)))
}
func (a *argumentState) gap(n int) bool   { return a[argGaps]&(1<<n) != 0 }
func (a *argumentState) tail(n uint) byte { return byte(a[argSuffix] >> (8 * n)) }
func (a *argumentState) ends(x, y, z byte) bool {
	return a.tail(0) == z && a.tail(1) == y && a.tail(2) == x
}

func reduceArgument(reg *ragel.TokenRegisters, t ragel.SyntaxToken) {
	(*argumentState)(reg).reduce(t, argumentClass(t))
}

func (a *argumentState) reduce(t ragel.SyntaxToken, c byte) {
	if c == argDrive && a.tail(0) == '-' && t.EqualFold("c") && a[argCount] < 16 {
		a[argFacts] |= 1 << (argumentOptionShift + a[argCount])
		if t.UpperIdentifier() {
			a[argFacts] |= upperLaunchOption
		}
	}
	if a[argCount] == 0 && (c == argName || c == argExecute) && launchPrefix(t) {
		a[argFacts] |= hasLaunchPrefix
	}
	if byte(a[argHead]) == '(' {
		a.commandBoundary(c, uint64(t.Start()) > a[argEnd])
	}
	a.accept(t, c)
}

func argumentClass(t ragel.SyntaxToken) byte {
	c, sym := t.Symbol()
	if !sym {
		if t.Number() {
			c = argNumber
		} else if c = argumentClasses.Class(t); c == 0 {
			c = argName
			if t.End() == t.Start()+1 && t.ASCIIWord() {
				c = argDrive
			}
		}
	}
	return c
}

func (a *argumentState) accept(t ragel.SyntaxToken, c byte) {
	n := a[argCount]
	gap := uint64(t.Start()) > a[argEnd]
	if n < 16 {
		a[argHead+n/8] |= uint64(c) << (8 * (n % 8))
	}
	if gap && n < 64 {
		a[argGaps] |= 1 << n
	}
	a[argCount]++
	a[argEnd] = uint64(t.End())
	a[argSuffix] = a[argSuffix]<<8 | uint64(c)
	if c == argDialog || c == argDynamic {
		a[argCallee] = uint64(t.Start())
	} else if c == '(' {
		call := a[argCallee]<<32 | uint64(t.Start())
		switch a.tail(1) {
		case argDialog:
			if a[argFirstCall] == 0 {
				a[argFirstCall] = call
			} else {
				a[argSecondCall] = call
			}
		case argDynamic:
			a[argStyleCall] = call
		}
	}
	a.advance(c, gap)
}

func (a *argumentState) advance(c byte, gap bool) {
	// A lexical gap may separate SQL tokens but never path components.
	if gap || c < ' ' {
		a[argFacts] |= argNotPath
	}
	if c < ' ' {
		a[argFacts] |= argControl
	}
	switch c {
	case argPrivateFile:
		// Connect the read and path on this field only. Interpolation
		// must be inside the path itself, between two literal segments.
		if a.tail(1) == '/' && argumentName(a.tail(2)) && a.tail(3) == '$' &&
			a.tail(4) == argConfig && a.tail(5) == '/' && a.readOperand() {
			a[argFacts] |= argReadTarget
		}
	case '/', '\\':
		if a.ends('.', '.', c) || a.ends('.', '?', c) || a.ends('?', '.', c) || a.ends('?', '?', c) {
			a[argFacts] |= argParentHop
		}
		if a.ends(c, '.', c) {
			a[argParent]++
		}
	}
}

const (
	argNotPath uint64 = 1 << iota
	argControl
	argParentHop
	argReadTarget
	fragmentJoined
	fragmentColon
	fragmentAssign
)

// The path occupies the last six tokens and must be contiguous. Permit
// at most two expansion pairs between it and the reader. The prefix is
// fixed size, so evidence beyond that boundary never wraps into a match.
func (a *argumentState) readOperand() bool {
	path := int(a[argCount]) - 6
	if path < 2 || path > 16 || a[argGaps]>>(path+1)&31 != 0 {
		return false
	}
	i := path - 1
	if a.at(i) == '+' {
		i--
	}
	for n := 0; n < 2 && i > 1 && argumentName(a.at(i)) && a.at(i-1) == '$' && !a.gap(i); n++ {
		i -= 2
	}
	if i < 1 || a.at(i) != argReader {
		return false
	}
	return a.gap(i) || a.at(i-1) == '/' || a.at(i-1) == '+' || a.at(i-1) == ';' || a.at(i-1) == '|' || a.at(i-1) == '&'
}

func (a *argumentState) activeMarkup(m *ragel.MarkupSyntax) bool {
	// A completed call must start at the classified name. Offsets from
	// comments, other attributes, and adjacent code cannot confirm it.
	v := &m.Bindings
	for _, c := range v.Calls[:v.Count] {
		coordinate := uint64(c.From)<<32 | uint64(c.Open)
		if coordinate != a[argFirstCall] && coordinate != a[argSecondCall] {
			continue
		}
		switch c.Context {
		case ragel.CallHandler, ragel.CallScriptURI:
			return true
		case ragel.CallStyleAttr, ragel.CallStyleBody:
			for _, outer := range v.Calls[:v.Count] {
				if outer.Context == c.Context && outer.Open < c.From && c.To < outer.To &&
					uint64(outer.From)<<32|uint64(outer.Open) == a[argStyleCall] {
					return true
				}
			}
		}
	}
	return false
}

func argumentName(b byte) bool { return b >= argName && b != argNumber }

func (a *argumentState) commandReadTarget(first byte) bool {
	return a[argFacts]&argReadTarget != 0 && (first == '$' || first == ';' || first == '|' || first == '&')
}

func (a *argumentState) command() bool {
	// Require a command boundary in addition to an operation. A bare
	// word or a single punctuation mark in ordinary prose cannot qualify.
	n := int(a[argCount])
	first := a.at(0)
	if a.commandReadTarget(first) {
		return true
	}
	switch first {
	case '(':
		return a.postFunctionCommand()
	case argInterpreter:
		return a.commandString(1)
	case ';', '|', '&':
		i := 1
		if first != ';' && a.at(1) == first && !a.gap(1) {
			i++
		}
		if a.at(i) == argList || a.at(i) == argStatus {
			return n == i+1 || n == i+3 && a.at(i+1) == '-' && a.gap(i+1) && !a.gap(i+2) && argumentName(a.at(i+2))
		}
		if a.at(i) == argNetwork && a.at(i+1) == argInventory && a.gap(i+1) && n == i+2 {
			return true
		}
	case '$':
		if a.at(1) == argShellVar && !a.gap(1) {
			return a.commandString(2)
		}
		if a.at(1) == '{' && a.at(2) == argShellVar && a.at(3) == '}' && a[argGaps]&14 == 0 {
			return a.commandString(4)
		}
		return n == 4 && a.at(1) == '(' && !a.gap(1) && (a.at(2) == argStatus || a.at(2) == argList) && a.at(3) == ')' ||
			n == 6 && a.at(1) == '(' && !a.gap(1) && a.at(2) == 96 && (a.at(3) == argStatus || a.at(3) == argList) && a.at(4) == 96 && a.at(5) == ')'
	case 96:
		return n == 3 && a.at(2) == 96 && (a.at(1) == argList || a.at(1) == argStatus)
	case argExecute:
		q := a.at(2)
		return (n == 6 || n == 7 && a.at(6) == ';') && a.at(1) == '(' &&
			(q == '\'' || q == '"') && (a.at(3) == argList || a.at(3) == argStatus) && a.at(4) == q && a.at(5) == ')'
	case argList:
		if !a.gap(1) {
			return false
		}
		// A drive-qualified argument has its own delimiter and root.
		// An ordinary POSIX directory with an option is also common
		// in examples. Without a command boundary require the root
		// itself, a terminal glob, or a configuration tree.
		if a.at(1) == argDrive && a.at(2) == ':' && a.at(3) == '\\' {
			return (n == 4 || n == 5 && argumentName(a.at(4))) && a[argGaps] == 2
		}
		if a.at(1) == '-' && argumentName(a.at(2)) && a.at(3) == '/' && a[argGaps] == 10 {
			if n > 16 {
				return false
			}
			for i := 4; i < n; i++ {
				if i%2 == 0 {
					if !argumentName(a.at(i)) && !(i == n-1 && a.at(i) == '*') {
						return false
					}
				} else if a.at(i) != '/' {
					return false
				}
			}
			return n == 4 || a.at(n-1) == '*' || a.at(4) == argConfig
		}
	}
	return false
}

// A nested scalar expression, a catalog read and an export are quite
// different from a simple query. Require the operation and its operands
// on the same field. Never upgrade a query just for its language.
func (a *argumentState) projection(q *ragel.SQLSyntax) bool {
	b := &q.Bindings
	if a[argCount] == 4 && a[argGaps] == 2 && a.at(1) == '@' && a.at(2) == '@' && b.SystemVariables == 1 {
		return true
	}
	if q.LinkedClauses != 1 || b.Sources != 1 || q.Comments != 0 || q.Literals != 0 || q.QuotedNames != 0 {
		return false
	}
	if q.Terminators == 0 {
		return a.at(1) == argAggregate && a.at(2) == '(' && argumentName(a.at(3)) && a.at(4) == '(' &&
			q.Calls == 2 && b.NestedCalls == 1 && b.QualifiedSources == 1 && q.QualifiedNames == 1 &&
			a.tail(4) == ')' && a.tail(3) == argFrom && argumentName(a.tail(2)) && a.tail(1) == '.' && a.tail(0) == argCatalog
	}
	// Two statements. The second must bind a relation to an absolute
	// file destination, with no extra statements or trailing tokens.
	n := int(a[argCount])
	if q.Terminators != 2 || n < 11 || n > 16 || a.at(1) != '*' || a.at(2) != argFrom || !argumentName(a.at(3)) ||
		a.at(4) != ';' || a.at(5) != argCopy || !argumentName(a.at(6)) || a.at(7) != argTo || a.at(8) != '/' ||
		!a.gap(6) || !a.gap(7) || !a.gap(8) || a.tail(0) != ';' || !argumentName(a.tail(1)) {
		return false
	}
	for i := 9; i < n-1; i++ {
		if a.gap(i) || (i%2 == 1 && !argumentName(a.at(i))) || (i%2 == 0 && a.at(i) != '/') {
			return false
		}
	}
	return true
}

func (a *argumentState) predicate(q *ragel.SQLSyntax) bool {
	b := &q.Bindings
	if q.Status.Incomplete() || q.Recoveries != 0 {
		return false
	}
	if a.interruptedSQL(q) {
		return true
	}
	if b.Mutations != 0 {
		return false
	}
	if a.at(0) == argSelect {
		return a.projection(q)
	}
	if q.Terminators != 0 {
		return false
	}
	if a.at(0) == argNumber && a[argCount] == 11 && a.at(1) == '|' && a.at(2) == '|' && !a.gap(2) &&
		a.at(3) == argPad && a.at(4) == '(' && (a.at(5) == argIdentity || a.at(5) == argDatabase) && a.at(6) == ',' && a.at(7) == argNumber &&
		a.at(8) == ',' && a.at(9) == argNumber && a.at(10) == ')' && q.Calls == 1 {
		return true
	}
	if (a.at(0) != argBool && a.at(0) != argFilter) || !a.gap(1) {
		return false
	}
	if a.at(1) == argNumber && a.at(2) == '=' && a.at(3) == argNumber && b.LiteralComparisons > 0 {
		if a[argCount] == 4 {
			return true
		}
		// An independent second comparison is useful even when its
		// surrounding group is cut short by the end of this argument.
		if a.at(4) != argBool || b.LiteralComparisons != 2 || q.Comparisons != 2 {
			return false
		}
		i := 5
		if a.at(i) == '(' {
			i++
		}
		return a.at(i) == argNumber && a.at(i+1) == '=' && a.at(i+2) == argNumber &&
			(int(a[argCount]) == i+3 || i == 6 && a[argCount] == 10 && a.at(9) == ')')
	}
	if a.at(1) == argNumber && a.at(2) == '=' && a.at(3) == argConvert && a.at(4) == '(' &&
		b.ConversionCalls > 0 && b.Sets > 0 && b.NestedCalls > 0 && (a.tail(0) == ')' || a.tail(0) == '#' || a.ends(')', '-', '-')) {
		return true
	}
	if !argumentName(a.at(1)) || a.at(2) != '(' || a.tail(0) != ')' {
		return false
	}
	if b.ConvertedSlices > 0 {
		return true
	}
	// A leading conjunction, followed by a call whose comparison
	// contains a nested query or a conversion of a substring.
	return a.at(0) == argBool && argumentName(a.at(3)) && (a.at(4) == '<' || a.at(4) == '>' || a.at(4) == '=') &&
		q.Comparisons == 1 && q.Calls >= 3 && b.NestedCalls >= 2 && q.Comments == 0 &&
		(b.ComparedSubqueries == 1 && b.Subqueries == 1 || b.ComparedConversions == 1)
}

func (a *argumentState) serverScript() bool {
	if a.at(0) != '<' || a.at(1) != '?' || a.gap(1) || a.gap(2) {
		return false
	}
	n := int(a[argCount])
	if a.tail(0) != '>' || a.tail(1) != '?' || a.gap(n-1) {
		return false
	}
	if n > 16 {
		return a.serverImport(n)
	}
	if a.at(2) == '=' {
		if a.at(3) != '$' || !argumentName(a.at(4)) || a.gap(4) || a.at(5) != '[' || a.tail(2) != ']' {
			return false
		}
		return n == 10 && argumentName(a.at(6)) || n == 12 && (a.at(6) == '\'' || a.at(6) == '"') && argumentName(a.at(7)) && a.at(6) == a.at(8)
	}
	if a.at(2) != argServer || !a.gap(3) || a.tail(2) != ';' {
		return false
	}
	return a.at(3) == argInclude && a.at(4) == '(' && a.tail(3) == ')' ||
		a.at(3) == '$' && argumentName(a.at(4)) && a.at(5) == '=' && a.at(6) == 96 && a.tail(3) == 96
}

func (a *argumentState) behavior(v *ragel.SyntaxSummary, lang ragel.SyntaxLanguage) HTTPBehavior {
	n := int(v.Processed)
	if n < 3 || a[argFacts]&argControl != 0 {
		return 0
	}
	if lang == ragel.SyntaxJavaScript {
		if a.scriptFragment(&v.JavaScript) {
			return HTTPBehaviorActiveMarkup
		}
		return 0
	}
	if a[argFacts]&argNotPath == 0 && (a[argFacts]&argParentHop != 0 || a[argParent] >= 2) &&
		(a.ends(argConfig, '/', argPrivateFile) || a.ends(argConfig, '\\', argPrivateFile)) {
		return HTTPBehaviorSystemPath
	}
	if lang == argumentWeb {
		if a.activeMarkup(&v.Markup) {
			return HTTPBehaviorActiveMarkup
		}
		if a.serverScript() {
			return HTTPBehaviorServerScript
		}
	}
	if n <= 128 && a.command() {
		return HTTPBehaviorCommand
	}
	if lang == ragel.SyntaxSQL && (n <= 256 && a.predicate(&v.SQL) || a.constructedComparison(v)) {
		return HTTPBehaviorSQL
	}
	return 0
}

// Project a completed field view into its raw argument. The audit's
// track is raw because it owns those coordinates. A generic normalized
// track cannot supply missing tokens or repair invalid field escapes.
func (views *fieldProjections) argumentBehavior(sc *ragel.Scratch, f httpParamRef, m *httpFieldMeta) (HTTPBehavior, *ragel.FieldSyntax, *argumentState) {
	if m.argument == 0 || m.argument == ragel.SyntaxJSON || m.identifier || m.component != httpValueOnly || m.filename || m.truncated || m.broken || m.conflict || m.overflow || m.noTrack || sc.Stats.BytesTotal != len(f.value) || sc.Stats.HasFences {
		return 0, nil, nil
	}
	if f.loc == LocCookie {
		// A percent sign can be literal. Test this reading independently
		// even if the alternative has a broken escape or a full map.
		if kind, a := views.argumentVote(sc, f.value, m.argument, sc.TrackSyntax(ragel.TrackRaw), sc.TrackReduction(ragel.TrackRaw), nil); kind != 0 {
			return kind, nil, a
		}
	}
	summary, reg := argumentTrack(sc, f, m)
	field := sc.FieldSyntax()
	if field != nil && field.Summary != summary {
		field = nil
	}
	if f.loc == LocPath || f.loc == LocHeader {
		// Transfer only the two fully bound numeric predicates. Do
		// not promote generic query fragments in a path or header.
		a := completedArgument(summary, reg)
		if a != nil && m.argument == ragel.SyntaxSQL && !m.unfolded && !m.residual && m.invalidEscapes == 0 &&
			a[argFacts]&argControl == 0 && (a.constructedComparison(summary) || a.xmlProjectionBound(summary, field, f.value)) {
			if field != nil && field.Changes == 0 {
				field = nil
			}
			return HTTPBehaviorSQL, field, nil
		}
		return 0, nil, nil
	}
	kind, a := views.argumentVote(sc, f.value, m.argument, summary, reg, field)
	if kind == 0 || field != nil && field.Changes == 0 {
		field = nil
	}
	return kind, field, a
}

func (views *fieldProjections) argumentVote(sc *ragel.Scratch, raw string, lang ragel.SyntaxLanguage, s *ragel.SyntaxSummary, reg *ragel.TokenRegisters, field *ragel.FieldSyntax) (HTTPBehavior, *argumentState) {
	a := completedArgument(s, reg)
	if a != nil && lang == argumentLookup {
		if a.elementLookup(s, field, raw) {
			return HTTPBehaviorActiveMarkup, nil
		}
		return 0, nil
	}
	if a != nil {
		if kind := a.behavior(s, lang); kind != 0 {
			return kind, a
		}
		if lang == argumentWeb && a.wrappedCallBound(s) {
			return HTTPBehaviorActiveMarkup, nil
		}
		if lang == ragel.SyntaxSQL && a.xmlProjectionBound(s, field, raw) {
			return HTTPBehaviorSQL, nil
		}
	}
	if lang == argumentWeb && s != nil && reg != nil && !s.Status.Incomplete() && uint64(s.Processed) == s.Bytes && uint64(s.Tokens) == reg[argCount] &&
		(*argumentState)(reg).boundServerCall(raw, field) {
		return HTTPBehaviorServerScript, nil
	}
	if a != nil && lang == argumentWeb && (s.CSS.Functions != 0 || s.Markup.Attributes == 1 || s.Markup.Attributes >= 2 && pluginArgument(raw)) {
		var resources *ragel.ResourceRelationSet
		if field == nil {
			resources = sc.ResourceRelations(ragel.TrackRaw)
		} else {
			resources = sc.FieldResourceRelations()
		}
		if externalStyleBinding(s, resources, field, raw) || views.embeddedAccess(sc, s, resources, field, raw) || views.legacyMediaWrite(raw, s, field, resources) {
			// A legacy resource or indirect lookup is detection-only.
			// Neither is a direct invocation for shadow enforcement.
			return HTTPBehaviorActiveMarkup, nil
		}
	}
	return 0, a
}

func fieldArgument(sc *ragel.Scratch, f httpParamRef, m *httpFieldMeta) (*ragel.SyntaxSummary, *argumentState) {
	summary, reg := argumentTrack(sc, f, m)
	return summary, completedArgument(summary, reg)
}

// Verify a complete mapping before any consumer inspects the registers.
// Whether a terminal newline is permitted depends on the grammar.
func argumentTrack(sc *ragel.Scratch, f httpParamRef, m *httpFieldMeta) (*ragel.SyntaxSummary, *ragel.TokenRegisters) {
	if enc := argumentEncoding(f.loc, m); enc != ragel.FieldIdentity {
		field := sc.FieldSyntax()
		if !nativeFieldMapped(field, enc) {
			return nil, nil
		}
		summary := field.Summary
		if f.loc == LocCookie && (field.Changes == 0 || int(field.Changes) != int(sc.Stats.Freq['%']) ||
			int(summary.Processed)+2*int(field.Changes) != len(f.value)) {
			return nil, nil
		}
		x, y, ok := field.RawRange(0, summary.Processed)
		if !ok || x != 0 || int(y) != len(f.value) {
			return nil, nil
		}
		return summary, sc.FieldReduction()
	}
	return sc.TrackSyntax(ragel.TrackRaw), sc.TrackReduction(ragel.TrackRaw)
}

func completedArgument(summary *ragel.SyntaxSummary, reg *ragel.TokenRegisters) *argumentState {
	if summary == nil || reg == nil || uint64(summary.Processed) != summary.Bytes || summary.Newlines != 0 || uint64(summary.Tokens) != reg[argCount] {
		return nil
	}
	return (*argumentState)(reg)
}
