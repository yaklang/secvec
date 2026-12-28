package fieldplan

import "github.com/yaklang/minirehs/ragel"

const (
	inputPad     = "[ \t]*"
	fileNameOnly = "[.](?:env|netrc|npmrc|git-credentials|bash_history|zsh_history)"
	fixedFiles   = "/(?:etc/(?:passwd|shadow|group)|proc/(?:self/environ|1/environ|self/cmdline))"
	fileEnd      = "(?:" + FilePattern + ")?(?i:/(?:[.]env|[.]ssh/id_rsa|[.]ssh/id_ed25519|[.]aws/credentials|[.]git/config))"
	accessFiles  = "(?:" + StagedFilePattern + "|" + fileNameOnly + "|" + fixedFiles + "|" + fileEnd + ")"
)

func lead(pattern, next string) ragel.PhraseRule {
	return ragel.PhraseRule{Pattern: pattern, Immediate: true, Next: next}
}

// An input field consumes its own remaining suffix. Length guards
// refer to the trimmed operand only. The first ')' belongs to this
// production and cannot be paired with a later interval.
func localOutput(name, suffix string, files bool) ragel.PhraseState {
	next := "delivery"
	if files {
		next = "delivery-file"
	}
	return ragel.PhraseState{Name: name, SkipSeparators: true,
		Windows: []ragel.PhraseWindow{{Trim: true, Before: ")", Min: 1, Max: 128}},
		Rules: []ragel.PhraseRule{
			lead("(?:echo|printf) ", name+"-text"),
			lead(ProgramPattern("transfer")+" ", next),
			{Pattern: SimpleOperation + inputPad + "[)]" + suffix, Windows: 1, Output: PhraseComplete},
		},
	}
}

func operationText(name, end, tail string) ragel.PhraseState {
	return ragel.PhraseState{Name: name, SkipSeparators: true, Windows: []ragel.PhraseWindow{
		{Trim: true, Before: end, Min: 1, Max: 128},
		{Trim: true, Before: end, Min: 3, Max: 130},
	}, Rules: []ragel.PhraseRule{
		{Pattern: SimpleOperation + inputPad + tail, Windows: 1, Output: PhraseComplete},
		{Pattern: quotedWhole(SimplePadded) + inputPad + tail, Windows: 2, Output: PhraseComplete},
	}}
}

func delivery(name string, files bool) ragel.PhraseState {
	// Options consume exactly their own first space, then the next
	// word begins in the same row. A bare transfer requires a scheme.
	// A typed resource additionally binds its host and file suffix.
	const stop = "[^ \t|;&)]*"
	s := ragel.PhraseState{Name: name, SkipSeparators: true, Rules: []ragel.PhraseRule{
		lead("-[^ )]* ", name),
	}}
	if !files {
		s.Rules = append(s.Rules, ragel.PhraseRule{Pattern: networkScheme + stop + "[)]" + inputPad, Output: PhraseComplete})
		return s
	}
	s.Windows = resourceWindows(networkScheme)
	path := "/[^ \t|;&)?#]+(?i:[.](?:sh|bash|py|pl|rb|ps1))(?:[?#]" + stop + ")?[)]" + inputPad
	s.Rules = append(s.Rules, resourceRules(networkScheme, path, PhraseComplete)...)
	return s
}

func resourceWindows(prefix string) []ragel.PhraseWindow {
	return []ragel.PhraseWindow{
		{After: prefix, Before: ":/?#", Qualified: true},
		{After: prefix, Before: "/", Max: 63, Pattern: "[a-zA-Z](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?"},
	}
}

func resourceRules(prefix, path string, output uint64) []ragel.PhraseRule {
	return []ragel.PhraseRule{
		{Pattern: prefix + "[^:/?#]+(?::[0-9]{1,5})?" + path, Windows: 1, Output: output},
		{Pattern: prefix + "[^:/?#]+" + path, Windows: 2, Output: output},
	}
}

func withInputs(states []ragel.PhraseState) []ragel.PhraseState {
	states[0].Rules = append(states[0].Rules, ragel.PhraseRule{Pattern: "source", Exclude: phraseWrapped, Next: "source", Entered: PhraseOperand})
	for i := range states {
		if states[i].Name == "options" {
			states[i].Rules = append(states[i].Rules, lead("<", "input"))
		}
	}
	ffmpegTail := inputPad + "[)](?:" + inputPad + "|" + phraseGap + NativeNamePattern + inputPad + ")"
	ffmpegBareNoSpace := ProgramPrefix + "(?:id|whoami|hostname|pwd|groups|env|uname|printenv|ls)"
	ffmpegRoleOp := NativeNamePattern + " (?:" + ffmpegBareNoSpace + "|" + quotedWhole(SimplePadded) + ")"
	ffmpegDeliv := ragel.PhraseState{Name: "ffmpeg-delivery", SkipSeparators: true, Rules: []ragel.PhraseRule{
		lead("-[^ )]* ", "ffmpeg-delivery"),
		{Pattern: networkScheme + "[^ \t|;&)]*" + ffmpegTail, Output: PhraseComplete},
	}}
	return append(states,
		ragel.PhraseState{Name: "source", SkipSeparators: true, Rules: []ragel.PhraseRule{
			lead("<", "input"), {Pattern: quotedOrBare(StagedFilePattern), Output: PhraseComplete},
		}},
		ragel.PhraseState{Name: "input", Rules: []ragel.PhraseRule{lead("<<", "here"), lead("[(]", "output")}},
		ragel.PhraseState{Name: "input-file", Rules: []ragel.PhraseRule{lead("[(]", "read")}},
		ragel.PhraseState{Name: "ffmpeg-input", Rules: []ragel.PhraseRule{lead("<<", "here"), lead("[(]", "ffmpeg-output")}},
		ragel.PhraseState{Name: "tcl-input", Rules: []ragel.PhraseRule{lead("<<", "tcl-here"), lead("[(]", "output")}},
		operationText("here", "", ""),
		operationText("output-text", ")", "[)]"+inputPad),
		ragel.PhraseState{Name: "tcl-here", SkipSeparators: true, Rules: []ragel.PhraseRule{
			{Pattern: "(?:exec|spawn) " + SimpleOperation + inputPad, Output: PhraseComplete},
			{Pattern: quotedWhole("(?:exec|spawn) " + SimplePadded) + inputPad, Max: 135, Output: PhraseComplete},
		}},
		ragel.PhraseState{Name: "ffmpeg-output", SkipSeparators: true, Windows: []ragel.PhraseWindow{{Trim: true, Before: ")", Min: 1, Max: 128}}, Rules: []ragel.PhraseRule{
			lead("(?:echo|printf) ", "ffmpeg-output-text"),
			lead(ProgramPattern("transfer")+" ", "ffmpeg-delivery"),
			{Pattern: SimpleOperation + ffmpegTail, Windows: 1, Output: PhraseComplete},
		}},
		ragel.PhraseState{Name: "ffmpeg-output-text", SkipSeparators: true, Windows: []ragel.PhraseWindow{
			{Trim: true, Before: ")", Min: 1, Max: 128},
			{Trim: true, Before: ")", Min: 3, Max: 130},
		}, Rules: []ragel.PhraseRule{
			{Pattern: ffmpegBareNoSpace + ffmpegTail, Windows: 1, Output: PhraseComplete},
			{Pattern: quotedWhole(SimplePadded) + ffmpegTail, Windows: 2, Output: PhraseComplete},
			{Pattern: ffmpegRoleOp + ffmpegTail, Output: PhraseComplete},
		}},
		ragel.PhraseState{Name: "read-text", SkipSeparators: true, Rules: []ragel.PhraseRule{
			{Pattern: quotedOrBare(NativeNamePattern) + inputPad + "[)]" + inputPad, Output: PhraseComplete},
		}},
		localOutput("output", inputPad, false), localOutput("read", inputPad, true),
		ffmpegDeliv,
		delivery("delivery", false), delivery("delivery-file", true),
	)
}

func requiredEntry(name string) ragel.PhraseEntry {
	e, ok := operandPhrases.Entry(name)
	if !ok {
		panic("missing phrase production: " + name)
	}
	return e
}

var sourceEntry = requiredEntry("source")
var expressionEntry = requiredEntry("operand")

func SourceEntry() ragel.PhraseEntry     { return sourceEntry }
func ExpressionEntry() ragel.PhraseEntry { return expressionEntry }
