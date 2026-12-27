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
	Role, Names   string
	Version, Fold bool
}

var programGroups = [...]programGroup{
	{Role: "shell", Names: "sh ash bash dash ksh zsh mksh csh tcsh fish su"},
	{Role: "python", Names: "python pypy", Version: true},
	{Role: "perl", Names: "perl", Version: true},
	{Role: "php", Names: "php"},
	{Role: "ruby", Names: "ruby"},
	{Role: "node", Names: "node nodejs"},
	{Role: "lua", Names: "lua luajit"},
	{Role: "r", Names: "Rscript rscript"},
	{Role: "transfer", Names: "curl wget"},
	{Role: "network", Names: "dig nslookup host ping ping6 getent"},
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
	for _, g := range programGroups {
		if g.Role == role {
			return programPattern(g)
		}
	}
	panic("unknown lexical program role")
}

var programForms = func() *ragel.ASCIIClassifier {
	var rules [len(programGroups)]string
	for i, g := range programGroups {
		rules[i] = programPattern(g)
	}
	return CompileWireForms(rules[:]...)
}()

func ProgramClass(word []byte) string {
	mask := programForms.Classify(word)
	if mask == 0 {
		return ""
	}
	return programGroups[bits.TrailingZeros64(mask)].Role
}

func ProgramGroups() [len(programGroups)]programGroup { return programGroups }
