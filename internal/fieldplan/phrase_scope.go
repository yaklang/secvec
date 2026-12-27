package fieldplan

import "github.com/yaklang/minirehs/ragel"

const (
	phraseWrapped uint64 = 2 << iota
	phraseEnv
	phraseArgs
	phraseSet
	phraseFlag
)

// Prefixes may introduce one program and, for certain roles, a single
// optional switch. The first and subsequent heads share a table. A
// committed role gates the available edges, including their EOF results.
func withPhraseScopes(states []ragel.PhraseState) []ragel.PhraseState {
	const yes = PhraseComplete | PhraseResolved
	const next = "scoped"
	head := []ragel.PhraseRule{
		{Pattern: "chroot", Next: "root", Exclude: phraseWrapped, Entered: phraseWrapped},
		{Pattern: "timeout", Next: "duration", Exclude: phraseWrapped, Entered: phraseWrapped},
		{Pattern: "env", Next: next, Exclude: phraseWrapped, Entered: phraseWrapped | phraseEnv},
		{Pattern: "xargs", Next: next, Exclude: phraseWrapped, Entered: phraseWrapped | phraseArgs},
		{Pattern: "setpriv", Next: next, Exclude: phraseWrapped, Entered: phraseWrapped | phraseSet},
		{Pattern: "busybox|sudo|doas|nohup|exec|command|setsid|builtin", Next: next, Exclude: phraseWrapped, Entered: phraseWrapped},
		{Pattern: "-i", Next: next, Require: phraseEnv, Exclude: phraseFlag, Entered: phraseFlag},
		{Pattern: "-I[{][}]", Next: next, Require: phraseArgs, Exclude: phraseFlag, Entered: phraseFlag},
		{Pattern: "--", Next: next, Require: phraseSet, Exclude: phraseFlag, Entered: phraseFlag},
		{Pattern: ProgramPrefix + "sleep", Next: "delay", Require: phraseWrapped, Entered: PhraseOperand},
		{Pattern: ProgramPrefix + "(?:id|whoami|hostname|pwd|groups|env)", Next: "invalid-tail", Require: phraseWrapped, Entered: PhraseOperand, Output: yes},
		{Pattern: SimpleHead, Require: phraseWrapped, Output: yes},
		{Pattern: SimpleUnqualified, Require: phraseWrapped, Max: 128, Output: yes},
	}
	head = append(head, states[0].Rules...)
	states[0].Rules = head
	return append(states,
		ragel.PhraseState{Name: next, SkipSeparators: true, Rules: head},
		ragel.PhraseState{Name: "root", SkipSeparators: true, Rules: []ragel.PhraseRule{
			{Pattern: quotedOrBare(FilePattern), Next: next},
		}},
		ragel.PhraseState{Name: "delay", SkipSeparators: true, Rules: []ragel.PhraseRule{
			{Pattern: "[1-9][0-9]{0,4}", Output: PhraseComplete},
		}},
		ragel.PhraseState{Name: "duration", SkipSeparators: true, Rules: []ragel.PhraseRule{
			{Pattern: "-s", Next: "signal"},
			{Pattern: "[0-9]{1,5}", Next: next},
		}},
		ragel.PhraseState{Name: "signal", SkipSeparators: true, Rules: []ragel.PhraseRule{
			{Pattern: "[a-zA-Z0-9]{1,8}", Next: "duration"},
		}},
	)
}
