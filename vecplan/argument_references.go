package vecplan

import "github.com/yaklang/minirehs/ragel"

// A filesystem listing has to own an absolute operand. A bare verb or a
// phrase in a sentence is not a command. Both views share a single DFA.
func ArgumentCommandForms() (*ragel.TrackClassifier, error) {
	d, err := ragel.CompileASCIIClassifier([]string{
		`(?i:dir|ls)[ \t]+(?:[A-Za-z]:[\\/]|/)[A-Za-z0-9_.\\/-]*`,
	}, 64)
	if err != nil {
		return nil, err
	}
	return ragel.CompileTrackClassifier(d, ragel.TrackMaskRaw|ragel.TrackMaskDecoded, 0)
}

const (
	ArgumentResource uint64 = 1 << iota
	ArgumentMacro
)

// Resource names have a qualified host, no userinfo, and unambiguous path
// components. In the query grammar only entire upper-case macros may
// introduce braces; unrelated text cannot confer a macro on another field.
func ArgumentReferences() (*ragel.TextPlan, error) {
	const label = `[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?`
	const host = `(?:` + label + `\.)+[A-Za-z][A-Za-z0-9]*`
	const part = `[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*`
	const base = `//` + host + `(?:/` + part + `)+`
	const other = `[A-Za-z0-9_+&=%.,:/-]*`
	const macro = `\{\{[A-Z][A-Z0-9_]*\}\}`
	d, err := ragel.CompileASCIIClassifier([]string{
		base,
		`(?:(?i:https?):)?` + base + `\?` + other + `(?:` + macro + other + `)+`,
	}, 192)
	if err != nil {
		return nil, err
	}
	return ragel.CompileTextPlan(ragel.TextSpec{Forms: d})
}
