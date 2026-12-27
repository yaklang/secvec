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
var programForms = func() *ragel.ASCIIClassifier {
	var rules [len(programGroups)]string
	for i, g := range programGroups {
		name := strings.ReplaceAll(g.Names, ".", `\.`)
		group := "(?:"
		if g.Fold {
			group = "(?i:"
		}
		rules[i] = ProgramPrefix + group + strings.ReplaceAll(name, " ", "|") + ")"
		if g.Version {
			rules[i] += ProgramVersion
		}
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
