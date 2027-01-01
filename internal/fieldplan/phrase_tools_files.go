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

func teeStates(states []ragel.PhraseState, key string) []ragel.PhraseState {
	inEdge := ragel.PhraseRule{Pattern: "<", Immediate: true, Quoting: ragel.WordBare, Next: "input"}
	staged := toolRow("tee-staged", inEdge, wordEdge(StagedFilePattern, "tee-staged"), wordEdge(".+", key))
	base := toolRow(key, wordEdge(StagedFilePattern, "tee-staged"), wordEdge(".+", key))
	return append(states, base, staged)
}

func ffmpegStates(states []ragel.PhraseState, key string) []ragel.PhraseState {
	inEdge := ragel.PhraseRule{Pattern: "<", Immediate: true, Quoting: ragel.WordBare, Next: "ffmpeg-input"}
	flag := toolRow("ffmpeg-in", inEdge, wordEdge("-i", "ffmpeg-in"), wordEdge(".+", key))
	base := toolRow(key, wordEdge("-i", "ffmpeg-in"), wordEdge(".+", key))
	return append(states, base, flag)
}

func gsStates(states []ragel.PhraseState, key string) []ragel.PhraseState {
	cmdPat := "[^(]*[(][|][ \t]*" + SimpleOperation + "[ \t]*>[ \t]*" + StagedFilePattern + "[ \t]*[)]"
	win := []ragel.PhraseWindow{{After: "[^(]*[(][|]", Before: ">", Trim: true, Max: 128}}
	op := toolRow("gs-op",
		wordEdge("-c", "gs-op"),
		ragel.PhraseRule{Pattern: cmdPat + "[^ \t]*", Quoting: ragel.WordBare, Windows: 1, Next: "gs-more", Output: PhraseComplete},
		ragel.PhraseRule{Pattern: cmdPat + ".*", Quoting: ragel.WordQuoted, Windows: 1, Next: "gs-more", Output: PhraseComplete},
		wordEdge(".+", key),
	)
	op.Windows = win
	more := toolRow("gs-more", wordEdge("-c", "gs-op"), wordEdge(".+", key))
	return append(states, toolRow(key, wordEdge("-c", "gs-op"), wordEdge(".+", key)), op, more)
}

func imageStates(states []ragel.PhraseState, key string) []ragel.PhraseState {
	srcRules := resourceRules(networkScheme, "/[^?#]+(?i:[.](?:mvg|msl))(?:[?#].*)?", 0)
	for i := range srcRules {
		srcRules[i].Next = "image-dst"
	}
	src := toolRow("image-src", srcRules...)
	src.Windows = resourceWindows(networkScheme)
	dst := toolRow("image-dst", wordEnd("(?:"+NativeNamePattern+"|"+FilePattern+")(?i:[.](?:png|jpe?g|webp|gif))"))

	semiPat := "[^:]+:" + StagedFilePattern + ";[ \t]*" + SimpleOperation + "[ \t]*"
	pipePat := "[^:]+:[^|]*[|][ \t]*" + SimpleOperation + "[ \t]*>[ \t]*" + StagedFilePattern + "[ \t]*"
	moreRules := []ragel.PhraseRule{
		{Pattern: semiPat, Quoting: ragel.WordQuoted, Windows: 1, Next: "image-more", Output: PhraseComplete},
		{Pattern: pipePat, Quoting: ragel.WordQuoted, Windows: 2, Next: "image-more", Output: PhraseComplete},
		wordEdge(".+", "image-more"),
	}
	more := toolRow("image-more", moreRules...)
	more.Windows = []ragel.PhraseWindow{
		{After: "[^:]+:" + StagedFilePattern + ";", Trim: true, Max: 128},
		{After: "[^:]+:[^|]*[|]", Before: ">", Trim: true, Max: 128},
	}

	rootRules := append([]ragel.PhraseRule{
		wordEdge("-delay|-quality", "image-delay"),
	}, srcRules...)
	rootRules = append(rootRules, wordEdge(".+", "image-more"))
	root := toolRow(key, rootRules...)
	root.Windows = resourceWindows(networkScheme)
	delay := toolRow("image-delay", wordEdge("[0-9]{1,4}", "image-src"), wordEdge(".+", "image-more"))
	delay.Rules = append(delay.Rules, moreRules...)
	delay.Windows = more.Windows
	return append(states, root, delay, src, dst, more)
}

func tclStates(states []ragel.PhraseState, key string) []ragel.PhraseState {
	return append(states, ragel.PhraseState{Name: key, SkipSeparators: true, Rules: []ragel.PhraseRule{
		lead("<", "tcl-input"),
	}})
}

func inlineShellExpr() string {
	return localShell + phraseGap + "-l?c" + phraseGap + "(?:" + SimpleOperation + "|'" + SimpleOperation + "'|\"" + SimpleOperation + "\")"
}

func tarStates(states []ragel.PhraseState, key string) []ragel.PhraseState {
	staged := "(?:(?:mv|cp)" + phraseGap + "(?:" + FilePattern + phraseGap + StagedFilePattern + "|" + StagedFilePattern + phraseGap + FilePattern + ")|" +
		"(?:touch|mkdir|rmdir|rm)(?:" + phraseGap + "-[A-Za-z]{1,4})?" + phraseGap + StagedFilePattern + ")"
	optEdge := ragel.PhraseRule{
		Pattern:   "(?:--checkpoint-action=exec=|--to-command=|--use-compress-program=|--rsh-command=)",
		Immediate: true, Quoting: ragel.WordBare, Next: "tar-val",
	}
	base := toolRow(key,
		wordEdge("--", "invalid-tail"),
		optEdge,
		wordEdge(".+", key),
	)
	val := toolRow("tar-val",
		ragel.PhraseRule{Pattern: SimpleOperation, Next: "tool-matched", Output: PhraseComplete},
		ragel.PhraseRule{Pattern: StagedFilePattern, Next: "tool-matched", Output: PhraseComplete},
		ragel.PhraseRule{Pattern: staged, Quoting: ragel.WordQuoted, Next: "tool-matched", Output: PhraseComplete},
		ragel.PhraseRule{Pattern: inlineShellExpr(), Quoting: ragel.WordQuoted, Next: "tool-matched", Output: PhraseComplete},
		ragel.PhraseRule{Pattern: localShell, Next: "tar-shell-c"},
		wordEdge(".+", key),
	)
	matched := toolRow("tool-matched", ragel.PhraseRule{Pattern: ".+", Next: "tool-matched", Output: PhraseComplete})
	sc := toolRow("tar-shell-c",
		wordEdge("--", "invalid-tail"),
		wordEdge("-l?c", "tar-shell-op"),
		optEdge,
		wordEdge(".+", key),
	)
	so := toolRow("tar-shell-op",
		wordEdge("--", "invalid-tail"),
		ragel.PhraseRule{Pattern: SimpleOperation, Next: "tar-shell-file", Output: PhraseComplete},
		optEdge,
		wordEdge(".+", key),
	)
	sf := toolRow("tar-shell-file",
		wordEdge("--", "invalid-tail"),
		ragel.PhraseRule{Pattern: "(?:" + NativeNamePattern + "|" + FilePattern + ")(?i:[.]tar(?:[.]gz)?|[.]tgz)", Output: PhraseComplete},
		optEdge,
		wordEdge(".+", key),
	)
	return append(states, base, val, matched, sc, so, sf)
}

func gitStates(states []ragel.PhraseState, key string) []ragel.PhraseState {
	gitValRules := func(next string, output uint64) []ragel.PhraseRule {
		return []ragel.PhraseRule{
			{Pattern: SimpleOperation, Next: next, Output: output},
			{Pattern: StagedFilePattern, Next: next, Output: output},
			{Pattern: inlineShellExpr(), Quoting: ragel.WordQuoted, Next: next, Output: output},
			wordEdge(".+", key),
		}
	}
	base := toolRow(key,
		wordEdge("--", "invalid-tail"),
		wordEdge("-c|--config", "git-cfg"),
		ragel.PhraseRule{Pattern: "(?:--config=(?i:core[.]sshCommand)|--upload-pack|--receive-pack)=", Immediate: true, Quoting: ragel.WordBare, Next: "git-val-direct"},
		ragel.PhraseRule{Pattern: "--exec-path=", Immediate: true, Quoting: ragel.WordBare, Next: "git-val-exec"},
		wordEdge(".+", key),
	)
	cfg := toolRow("git-cfg",
		wordEdge("--", "invalid-tail"),
		ragel.PhraseRule{Pattern: "(?i:core[.]sshCommand)=", Immediate: true, Quoting: ragel.WordBare, Next: "git-val-ssh"},
		ragel.PhraseRule{Pattern: "(?i:core[.]pager)=", Immediate: true, Quoting: ragel.WordBare, Next: "git-val-pager"},
		wordEdge("-c|--config", "git-cfg"),
		wordEdge(".+", key),
	)

	valDirect := toolRow("git-val-direct", gitValRules("tool-matched", PhraseComplete)...)
	valExec := toolRow("git-val-exec", wordEdge(StagedFilePattern, "git-exec-next"), wordEdge(".+", key))
	valSSH := toolRow("git-val-ssh", gitValRules("git-ssh-verb", 0)...)
	valPager := toolRow("git-val-pager", gitValRules("git-pager-verb", 0)...)

	sshVerb := toolRow("git-ssh-verb", wordEdge("clone|fetch|push|pull|ls-remote", "git-ssh-dst"), wordEdge("--", "invalid-tail"))
	sshDst := toolRow("git-ssh-dst", wordEdge("--", "invalid-tail"), ragel.PhraseRule{Pattern: "[^ \t;|&]+", Next: "git-ssh-tail", Output: PhraseComplete})
	sshTail := toolRow("git-ssh-tail", wordEdge("--", "invalid-tail"), ragel.PhraseRule{Pattern: ".+", Output: PhraseComplete})

	pagerVerb := toolRow("git-pager-verb",
		wordEdge("--", "invalid-tail"),
		ragel.PhraseRule{Pattern: "log|show|diff|branch|help", Next: "git-pager-tail", Output: PhraseComplete},
	)
	pagerTail := toolRow("git-pager-tail",
		wordEdge("--", "invalid-tail"),
		ragel.PhraseRule{Pattern: ".+", Next: "git-pager-tail", Output: PhraseComplete},
	)
	execNext := toolRow("git-exec-next", ragel.PhraseRule{Pattern: NativeNamePattern, Next: "tool-matched", Output: PhraseComplete})
	return append(states, base, cfg, valDirect, valExec, valSSH, valPager, sshVerb, sshDst, sshTail, pagerVerb, pagerTail, execNext)
}
