package fieldplan

import (
	"math/bits"
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// A program role names a lexical class. It carries no policy decision.
// Prefixes and bounded versions are part of the same terminal, including
// the exact-case rule for every prefix and the folded final name on Windows.
const ProgramPrefix = `(?:(?:/usr)?/bin/)?`
const ProgramVersion = `(?:[0-9]{1,3}(?:\.[0-9]{1,3}){0,2})?`

type programGroup struct {
	Dialect, Entry string
	Role, Names    string
	Version, Fold  bool
}

var programGroups = [...]programGroup{
	{Role: "shell", Entry: "options", Names: "sh ash bash dash ksh zsh mksh csh tcsh fish su"},
	{Role: "python", Names: "python pypy", Version: true},
	{Role: "perl", Names: "perl", Version: true},
	{Role: "php", Names: "php"},
	{Role: "ruby", Names: "ruby"},
	{Role: "node", Names: "node nodejs"},
	{Role: "lua", Names: "lua luajit"},
	{Role: "r", Names: "Rscript rscript"},
	{Role: "transfer", Names: "curl", Dialect: "curl", Entry: "transfer-client"},
	{Role: "transfer", Names: "wget", Entry: "transfer-basic"},
	{Role: "network", Names: "dig", Dialect: "dig", Entry: "network-dig"},
	{Role: "network", Names: "nslookup host", Entry: "network-destination"},
	{Role: "network", Names: "ping ping6", Dialect: "ping", Entry: "network-ping"},
	{Role: "network", Names: "getent", Dialect: "getent", Entry: "network-getent"},
	{Role: "windows", Names: "cmd cmd.exe", Fold: true},
}

// Program names consist of ASCII letters and optional dots. Only the
// declaration is expanded. No runtime spelling enters this compiler.
func programPattern(g programGroup) string {
	name := strings.ReplaceAll(g.Names, ".", "\\.")
	group := "(?:"
	if g.Fold {
		group = "(?i:"
	}
	pat := ProgramPrefix + group + strings.ReplaceAll(name, " ", "|") + ")"
	if g.Version {
		pat += ProgramVersion
	}
	return pat
}

// ProgramPattern expands the same declaration that governs word
// classification. Only the compiler looks up a role by name.
func ProgramPattern(role string) string {
	var alternatives []string
	for _, g := range programGroups {
		if g.Role == role {
			alternatives = append(alternatives, programPattern(g))
		}
	}
	if len(alternatives) > 0 {
		return "(?:" + strings.Join(alternatives, "|") + ")"
	}
	panic("unknown lexical program role")
}

// ProgramHead is a compiled continuation. A selected entry starts after
// the current token, even when it was supplied by the prefix dispatcher.
type ProgramHead struct {
	Dialect              string
	Role, Tool           string
	Tail                 ragel.PhraseEntry
	Expression, Selected bool
}

type programIndex struct {
	forms *ragel.ASCIIClassifier
	heads [len(programGroups) + len(toolGroups)]ProgramHead
}

var programForms = func() programIndex {
	var idx programIndex
	var rules []string
	for i, g := range programGroups {
		rules = append(rules, programPattern(g))
		entry, ok := operandPhrases.Entry("options-" + g.Role)
		expression := ok
		if g.Entry != "" {
			entry, ok = operandPhrases.Entry(g.Entry)
			if !ok {
				panic("missing argument production")
			}
		}
		idx.heads[i] = ProgramHead{Role: g.Role, Dialect: g.Dialect, Tail: entry, Expression: expression, Selected: ok}
	}
	for i, g := range toolGroups {
		rules = append(rules, programPattern(g))
		entry, ok := operandPhrases.Entry("tool-" + g.Role)
		idx.heads[len(programGroups)+i] = ProgramHead{Tool: g.Role, Tail: entry, Selected: ok}
	}
	idx.forms = CompileBoundedWireForms(1024, rules...)
	return idx
}()

func IdentifyProgram(word []byte) ProgramHead {
	mask := programForms.forms.Classify(word)
	if mask == 0 {
		return ProgramHead{}
	}
	return programForms.heads[bits.TrailingZeros64(mask)]
}

func ProgramClass(word []byte) string { return IdentifyProgram(word).Role }

func ProgramGroups() [len(programGroups)]programGroup { return programGroups }

// ProgramClassifierForRole returns the compiled program classifier and bitmask for role.
func ProgramClassifierForRole(role string) (*ragel.ASCIIClassifier, uint64) {
	var mask uint64
	for i, g := range programGroups {
		if g.Role == role {
			mask |= uint64(1) << uint(i)
		}
	}
	return programForms.forms, mask
}
