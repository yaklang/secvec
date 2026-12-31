package vecplan

import (
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// Roles name lexical classes, never byte offsets or dictionary hashes.
// A spelling declared for a particular language has the same role on
// the identity stream and on a successfully decoded stream.
const (
	argName ragel.Role = 256 + iota
	argNumber
	argBoolean
	argFilter
	argSelect
	argMutation
	argIf
	argElse
	argIs
	argNot
	argTruth
	argAlias
	argBackup
	argDatabase
	argTo
	argGrant
	argAggregate
	argCatalog
	argCopy
	argFrom
	argCode
	argConcat
	argConvert
	argExtract
	argAccess
	argInterpreter
	argOutput
	argStatus
	argReader
	argConfig
	argSecret
	argNetwork
	argInventory
	argList
	argPrefix
	argOption
	argShellVar
	argDialog
	argDynamic
	argScript
	argOwner
	argServer
	argInterrupted
	argImport
	argEffect
)

var argumentNames = map[string]ragel.Role{
	"name": argName, "number": argNumber, "bool": argBoolean, "filter": argFilter, "select": argSelect,
	"mutation": argMutation, "if": argIf, "else": argElse, "is": argIs, "not": argNot, "truth": argTruth, "as": argAlias,
	"backup": argBackup, "database": argDatabase, "to": argTo, "grant": argGrant, "aggregate": argAggregate, "catalog": argCatalog,
	"copy": argCopy, "interpreter": argInterpreter, "output": argOutput, "status": argStatus, "reader": argReader,
	"config": argConfig, "privateFile": argSecret, "network": argNetwork, "inventory": argInventory, "list": argList,
	"dialog": argDialog, "dynamic": argDynamic, "script": argScript, "owner": argOwner, "interrupted": argInterrupted,
}

func LookupOperandRole(name string) (ragel.Role, bool) { v, ok := argumentNames[name]; return v, ok }

type operandRoleError string

func (e operandRoleError) Error() string { return string(e) }

func ArgumentOperands(opts ragel.SyntaxOptions, aliases map[string]string) (*ragel.OperandSummaryPlan, error) {
	words := make(map[string]ragel.Role)
	declare := func(role ragel.Role, list string) {
		for _, word := range strings.Fields(list) {
			words[word] = role
		}
	}
	if opts.Languages&ragel.SyntaxSQL != 0 {
		declare(argBoolean, "and or xor")
		declare(argFilter, "where having")
		declare(argSelect, "select")
		declare(argMutation, "insert update delete replace")
		declare(argIf, "if")
		declare(argElse, "else")
		declare(argIs, "is")
		declare(argNot, "not")
		declare(argTruth, "true false unknown")
		declare(argAlias, "as")
		declare(argBackup, "backup restore")
		declare(argDatabase, "database")
		declare(argTo, "to")
		declare(argGrant, "grant")
		declare(argFrom, "from")
		declare(argCode, "char chr nchar nchr")
		declare(argConcat, "concat")
		declare(argConvert, "hex unhex cast convert")
		declare(argExtract, "substr substring mid")
		declare(argAccess, "extractvalue updatexml")
		declare(argAggregate, "group_concat string_agg array_agg")
		declare(argCatalog, "tables columns schemata")
		declare(argCopy, "copy")
		opts.SQLRelations = true
	}
	if opts.Languages&ragel.SyntaxTokens != 0 {
		declare(argInterpreter, "sh bash dash ksh zsh")
		declare(argOutput, "echo printf")
		declare(argStatus, "id whoami hostname")
		declare(argReader, "cat head tail less more")
		declare(argConfig, "etc")
		declare(argSecret, "shadow passwd")
		declare(argList, "ls dir")
		declare(argNetwork, "net")
		declare(argInventory, "user localgroup")
		declare(argPrefix, "time nice env exec setsid nohup sudo doas")
		declare(argOption, "c")
		declare(argShellVar, "shell")
	}
	if opts.Languages&(ragel.SyntaxHTML|ragel.SyntaxJavaScript|ragel.SyntaxXML|ragel.SyntaxCSS) != 0 {
		declare(argDialog, "alert confirm prompt")
		declare(argDynamic, "expression")
		declare(argScript, "script")
		declare(argServer, "php")
		declare(argImport, "include require include_once require_once")
		declare(argEffect, "system passthru exec shell_exec eval")
		opts.MarkupRelations = true
		opts.JavaScriptRelations = true
	}
	for word, name := range aliases {
		role, ok := LookupOperandRole(name)
		if !ok {
			return nil, operandRoleError("vecplan: unknown argument role")
		}
		key := strings.ToLower(word)
		if old := words[key]; old != 0 && old != role {
			return nil, operandRoleError("vecplan: competing argument roles")
		}
		words[key] = role
	}
	// Tokens is the isolated lexer mode. A language grammar already
	// emits those same events, so it needs no second token stream.
	if opts.Languages != ragel.SyntaxTokens {
		opts.Languages &^= ragel.SyntaxTokens
	}
	spec := ragel.OperandSummarySpec{Syntax: opts, Names: words, Name: argName, Number: argNumber, BlockComments: true}
	if opts.Languages&ragel.SyntaxJavaScript != 0 {
		spec.LiteralFold = &ragel.OperandLiteralSpec{Variable: '$', Assign: '=', Concatenate: '.', Terminator: ';', Limit: 16, MaxTerms: 7}
	}
	return ragel.CompileOperandSummary(spec)
}

// ArgumentRelations represents either the committed event sequence or a
// detached sequence of semantic roles, with spaces recorded *before*
// the event at that index. There is no spelling available here.
type ArgumentRelations struct {
	roles     [ragel.MaxOperandEvents]ragel.Role
	separated [ragel.MaxOperandEvents]bool
	n         int
	valid     bool
}

func RoleRelations(roles []ragel.Role, gaps []int) ArgumentRelations {
	var q ArgumentRelations
	if len(roles) > len(q.roles) {
		return q
	}
	q.n = copy(q.roles[:], roles)
	for _, i := range gaps {
		if i < 0 || i >= q.n {
			return q
		}
		q.separated[i] = true
	}
	q.valid = q.n > 0
	return q
}
func eventRelations(s *ragel.OperandSummary) ArgumentRelations {
	var q ArgumentRelations
	q.valid = s.Complete()
	q.n = s.Count
	var last uint32
	for i := 0; i < q.n; i++ {
		t := s.Tokens[i]
		q.roles[i] = t.Role
		q.separated[i] = last < t.Start
		last = t.End
	}
	return q
}
func (q *ArgumentRelations) Roles() []ragel.Role { return q.roles[:q.n:q.n] }
func (q *ArgumentRelations) at(i int) ragel.Role {
	if i < 0 || i >= q.n {
		return 0
	}
	return q.roles[i]
}
func (q *ArgumentRelations) is(i int, roles ...ragel.Role) bool {
	if i < 0 || len(roles) > q.n-i {
		return false
	}
	for j, r := range roles {
		if q.roles[i+j] != r {
			return false
		}
	}
	return true
}
func (q *ArgumentRelations) compact(lo, hi int) bool {
	if lo < 0 || hi > q.n {
		return false
	}
	for i := lo; i < hi; i++ {
		if q.separated[i] {
			return false
		}
	}
	return true
}
func (q *ArgumentRelations) quote(i int) bool { return q.at(i) == '\'' || q.at(i) == '"' }
func (q *ArgumentRelations) comparison(i int) bool {
	x, y := q.at(i), q.at(i+2)
	return (x == argName || x == argNumber) && (y == argName || y == argNumber) && (q.at(i+1) == '=' || q.at(i+1) == '<' || q.at(i+1) == '>')
}
func (q *ArgumentRelations) comment(i int) bool {
	return i+1 == q.n && q.at(i) == '#' || i+2 == q.n && q.is(i, '-', '-') && !q.separated[i+1]
}
func (q *ArgumentRelations) PathReader() bool {
	if !q.valid || !q.separated[2] || !q.compact(0, 2) || !q.compact(3, q.n) {
		return false
	}
	switch q.at(0) {
	case ';', '|', '&':
	default:
		return false
	}
	switch q.at(1) {
	case argNetwork:
		return q.n == 3 && q.at(2) == argInventory
	case argReader:
		if !q.is(2, '/', argConfig) {
			return false
		}
		i := 4
		if q.is(i, '$', argName) {
			i += 2
		}
		return i+2 == q.n && q.is(i, '/', argSecret)
	}
	return false
}
func (q *ArgumentRelations) LinkedRead() bool {
	return q.valid && q.n >= 2 && (q.at(0) == '|' || q.at(0) == ';' || q.at(0) == '&') && q.at(1) >= argName
}

const syntaxBudget = ragel.SyntaxByteLimit | ragel.SyntaxTokenLimit | ragel.SyntaxDepthLimit | ragel.SyntaxTruncated

// Predicate joins comparison, control, and scope evidence. A projection
// without a relation to the outside expression does not prove a predicate.
func (q *ArgumentRelations) Predicate(stats ragel.SQLSyntax) bool {
	if !q.valid || stats.Status&syntaxBudget != 0 || q.separated[0] {
		return false
	}
	switch q.at(0) {
	case argBoolean:
		return q.separated[1] && q.comparison(1) && (q.comment(4) || q.n == 4 && q.at(1) == argNumber && q.at(3) == argNumber)
	case argName:
		return q.quote(1) && q.comment(2) && !q.separated[1]
	case argNumber:
		return stats.Comparisons > 0 && q.is(1, '|', '|') && !q.separated[2] && q.at(3) >= argName && q.is(4, argIs, argNot, argTruth) && q.n == 7
	case argAlias:
		if stats.Bindings.LiteralComparisons < 2 || !q.is(1, argName, argFilter) {
			return false
		}
		i := 3
		for {
			if !q.comparison(i) {
				return false
			}
			i += 3
			if i == q.n {
				return true
			}
			if q.at(i) != argBoolean {
				return false
			}
			i++
		}
	case argIf:
		if stats.Projections == 0 || stats.Bindings.Mutations == 0 || stats.Bindings.LiteralComparisons == 0 {
			return false
		}
		return q.at(1) == '(' && q.comparison(2) && q.is(5, ')', argSelect, argNumber, argElse, argMutation) && q.n >= 13 && q.comment(q.n-2)
	case argBackup:
		if stats.Literals == 0 || stats.Comparisons == 0 || !q.is(1, argDatabase, argName, argTo, argName, '=') || !q.quote(6) || !q.is(7, '\\', '\\', argName) {
			return false
		}
		return q.n >= 11 && q.at(q.n-1) == q.at(6) && q.compact(7, q.n)
	case '\'', '"':
		if q.at(1) == argGrant {
			i := 1
			for q.is(i, argGrant, argName, argTo, argName, ';') {
				i += 5
			}
			return i > 1 && q.comment(i)
		}
		if !q.is(1, '|', '|', argName, '.', argName, '(') || !q.compact(1, q.n) {
			return false
		}
		i := 7
		for {
			if !q.quote(i) || q.at(i+1) != argName || q.at(i+2) != q.at(i) {
				return false
			}
			i += 3
			if q.at(i) != ',' {
				break
			}
			i++
		}
		return i+4 == q.n && q.is(i, ')', '|', '|', q.at(0))
	}
	return false
}

func (q *ArgumentRelations) Wrapped() bool {
	if !q.valid || !q.compact(0, q.n) || !q.is(0, '>', argScript, '<', '/', argOwner, '>', '>', argDialog, '(') {
		return false
	}
	i := 9
	if q.at(i) == argNumber {
		i++
	}
	if q.at(i) != ')' {
		return false
	}
	i++
	if q.at(i) == ';' {
		i++
	}
	return i+12 == q.n && q.is(i, '<', '<', '/', argOwner, '>', '/', argScript, '<', '/', argOwner, '>', '>')
}
func WrappedInvocation(first, end int, s ragel.SyntaxSummary) bool {
	return first > 0 && first < end && uint64(end) == s.Bytes && end == int(s.Processed) && (s.Status|s.Markup.Status)&syntaxBudget == 0
}
