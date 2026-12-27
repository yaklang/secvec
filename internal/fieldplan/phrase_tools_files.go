package fieldplan

import "github.com/yaklang/minirehs/ragel"

const (
	archiveTest uint64 = PhraseOriginalCase << (iota + 1)
	archiveHook
	convertHeadless
	convertFormat
	convertOut
	fileStem = "(?:[A-Za-z][A-Za-z0-9_.-]*|" + FilePattern + ")"
)

func wordEdge(pattern, to string) ragel.PhraseRule {
	return ragel.PhraseRule{Pattern: pattern, Next: to}
}
func wordEnd(pattern string) ragel.PhraseRule {
	return ragel.PhraseRule{Pattern: pattern, Output: PhraseComplete}
}

const localShell = ProgramPrefix + "(?:sh|ash|bash|dash|ksh|zsh|mksh|csh|tcsh|fish)"
const localOption = localShell + phraseGap + "-l?c" + phraseGap

func archiveStates(states []ragel.PhraseState, key string) []ragel.PhraseState {
	hook := toolRow("archive-hook",
		ragel.PhraseRule{Pattern: SimplePadded, Max: 128, Next: key},
		wordEdge(StagedFilePattern, key),
		ragel.PhraseRule{Pattern: localOption + SimplePadded, Windows: 1, Next: key},
		ragel.PhraseRule{Pattern: localOption + quotedWhole(SimplePadded) + inputPad, Windows: 2, Next: key},
	)
	hook.Windows = []ragel.PhraseWindow{
		{After: localOption, Trim: true, Max: 128},
		{After: localOption, Trim: true, Max: 130},
	}
	return append(states, toolRow(key,
		ragel.PhraseRule{Pattern: "-T|--test", Next: key, Exclude: archiveTest, Entered: archiveTest},
		ragel.PhraseRule{Pattern: "-TT|--unzip-command", Next: "archive-hook", Exclude: archiveHook, Entered: archiveHook},
		ragel.PhraseRule{Pattern: fileStem + "(?i:[.]zip)", Require: archiveTest | archiveHook, Output: PhraseComplete},
	), hook)
}

func mailStates(states []ragel.PhraseState, key string) []ragel.PhraseState {
	return append(states,
		toolRow(key, wordEdge("-X", "mail-path"), wordEdge("-X"+StagedFilePattern, "mail-mode")),
		toolRow("mail-path", wordEdge(StagedFilePattern, "mail-mode")),
		toolRow("mail-mode", wordEdge("-t", "mail-input")),
		toolRow("mail-input", wordEdge("<", "mail-file")),
		toolRow("mail-file", wordEnd(fileStem+"(?i:[.](?:eml|msg))")),
	)
}

// The three independent settings can be ordered freely. Each consumes
// exactly one occurrence. Only the final resource may complete the row.
func convertStates(states []ragel.PhraseState, key string) []ragel.PhraseState {
	const ready = convertHeadless | convertFormat | convertOut
	s := toolRow(key,
		ragel.PhraseRule{Pattern: "--headless", Next: key, Entered: convertHeadless, Exclude: convertHeadless},
		ragel.PhraseRule{Pattern: "--convert-to", Next: "convert-format", Entered: convertFormat, Exclude: convertFormat},
		ragel.PhraseRule{Pattern: "--outdir", Next: "convert-out", Entered: convertOut, Exclude: convertOut},
	)
	s.Windows = resourceWindows(networkScheme)
	for _, a := range resourceRules(networkScheme, "/[^?#]+(?i:[.](?:odt|ods|odp|docx?|docm|rtf|xlsx?|xlsm|pptx?))(?:[?#].*)?", PhraseComplete) {
		a.Require = ready
		s.Rules = append(s.Rules, a)
	}
	return append(states, s, toolRow("convert-format", wordEdge("pdf|html|txt", key)),
		toolRow("convert-out", wordEdge("/tmp|/var/tmp|/dev/shm|"+StagedFilePattern, key)))
}

func searchStates(states []ragel.PhraseState, key string) []ragel.PhraseState {
	const next = "search-more"
	common := []ragel.PhraseRule{
		wordEdge("--", "invalid-tail"),
		wordEdge("-exec|-execdir", "search-operation"),
		wordEdge(".+", next),
	}
	// Only an immediately following name qualifies a root path. A
	// later action must have its own terminator at the end of the list.
	root := append([]ragel.PhraseRule{wordEdge(FilePattern, "search-root")}, common...)
	path := append([]ragel.PhraseRule{wordEdge("-i?name", "search-name")}, common...)
	byName := append([]ragel.PhraseRule{wordEnd(accessFiles)}, common...)
	op := append([]ragel.PhraseRule{{Pattern: SimplePadded, Next: "search-end", Max: 128}}, common...)
	ending := func(row string, plain bool) ragel.PhraseState {
		s := toolRow(row, wordEnd("[+;]"), ragel.PhraseRule{Pattern: "\\\\;", Quoting: ragel.WordBare, Output: PhraseComplete})
		s.Words.Reject = "#\x60|&"
		if !plain {
			s.Rules = append(s.Rules, wordEdge("[{][}]", "search-terminator"))
		}
		return s
	}
	return append(states, toolRow(key, root...), toolRow(next, common...),
		toolRow("search-root", path...), toolRow("search-name", byName...),
		toolRow("search-operation", op...), ending("search-end", false), ending("search-terminator", true))
}

func textStates(states []ragel.PhraseState, key string) []ragel.PhraseState {
	const intro = "BEGIN" + inputPad + "[{]" + inputPad + "system[(]"
	const end = inputPad + "[)]" + inputPad + ";?" + inputPad + "[}]"
	row := toolRow(key,
		ragel.PhraseRule{Pattern: intro + SimplePadded + end, Windows: 1, Next: "text-rest", Output: PhraseComplete},
		ragel.PhraseRule{Pattern: intro + inputPad + quotedWhole(SimplePadded) + end, Windows: 2, Next: "text-rest", Output: PhraseComplete},
	)
	row.Windows = []ragel.PhraseWindow{
		{After: intro, Before: ")", Trim: true, Max: 128},
		{After: intro, Before: ")", Trim: true, Max: 130},
	}
	return append(states, row, toolRow("text-rest", ragel.PhraseRule{Pattern: ".+", Next: "text-rest", Output: PhraseComplete}))
}

func editorStates(states []ragel.PhraseState, key string) []ragel.PhraseState {
	const start = "[0-9]*e[ \t]"
	op := ragel.PhraseRule{Pattern: start + SimplePadded, Next: "editor-file", Windows: 1}
	flag := toolRow(key, wordEdge("-n", "editor-body"), op)
	flag.Windows = []ragel.PhraseWindow{{After: start, Trim: true, Max: 128}}
	body := toolRow("editor-body", op)
	body.Windows = flag.Windows
	return append(states, flag, body, toolRow("editor-file", wordEnd(".+")))
}
