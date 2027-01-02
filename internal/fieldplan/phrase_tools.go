package fieldplan

import "github.com/yaklang/minirehs/ragel"

// Tool spellings are disjoint from general program classes. Some
// command contexts allow only the latter. Prefixes are compiled into
// the anchored word and are never stripped by the consumer.
var toolGroups = [...]programGroup{
	{Role: "tar", Names: "tar"},
	{Role: "zip", Names: "zip"},
	{Role: "sendmail", Names: "sendmail"},
	{Role: "git", Names: "git"},
	{Role: "find", Names: "find"},
	{Role: "cat", Names: "cat"},
	{Role: "ps", Names: "ps"},
	{Role: "ls", Names: "ls"},
	{Role: "tee", Names: "tee"},
	{Role: "ffmpeg", Names: "ffmpeg"},
	{Role: "sed", Names: "sed"},
	{Role: "awk", Names: "awk gawk"},
	{Role: "image", Names: "convert magick"},
	{Role: "office", Names: "soffice libreoffice"},
	{Role: "gs", Names: "gs"},
	{Role: "expect", Names: "expect"},
	{Role: "tcl", Names: "tclsh"},
}

func ToolGroups() [len(toolGroups)]programGroup { return toolGroups }

func toolRow(key string, rules ...ragel.PhraseRule) ragel.PhraseState {
	return ragel.PhraseState{Name: key, SkipSeparators: true, Words: &ragel.PhraseWords{Quotes: "'\"", EmbeddedAfter: "=:", Reject: "#\x60|;&", Max: 12}, Rules: rules}
}

func withToolStates(states []ragel.PhraseState) []ragel.PhraseState {
	for _, g := range toolGroups {
		key := "tool-" + g.Role
		switch g.Role {
		case "find":
			states = searchStates(states, key)
		case "zip":
			states = archiveStates(states, key)
		case "sendmail":
			states = mailStates(states, key)
		case "office":
			states = convertStates(states, key)
		case "awk":
			states = textStates(states, key)
		case "sed":
			states = editorStates(states, key)
		case "tar":
			states = tarStates(states, key)
		case "git":
			states = gitStates(states, key)
		case "tee":
			states = teeStates(states, key)
		case "ffmpeg":
			states = ffmpegStates(states, key)
		case "image":
			states = imageStates(states, key)
		case "gs":
			states = gsStates(states, key)
		case "tcl":
			states = tclStates(states, key)
		case "cat":
			states = append(states, ragel.PhraseState{Name: key, SkipSeparators: true, Rules: []ragel.PhraseRule{
				lead("<", "input-file"), {Pattern: quotedOrBare(accessFiles), Output: PhraseComplete},
			}})
		case "ps":
			states = append(states, toolRow(key, ragel.PhraseRule{Pattern: "aux|-ef|-aux|-elf", Output: PhraseComplete}))
		case "ls":
			states = append(states, toolRow(key, ragel.PhraseRule{Pattern: "-al|-la|-alh|-lah", Next: "listing"}),
				toolRow("listing", ragel.PhraseRule{Pattern: "/|~|/tmp|/root|/etc|/var/tmp|/dev/shm|~/[.]ssh", Output: PhraseComplete}))
		case "expect":
			states = append(states, toolRow(key, ragel.PhraseRule{Pattern: "-c", Next: "expect-body"}),
				toolRow("expect-body", ragel.PhraseRule{Pattern: "exec " + SimplePadded, Max: 133, Output: PhraseComplete},
					ragel.PhraseRule{Pattern: "spawn " + SimplePadded, Max: 134, Output: PhraseComplete}))
		default:
			continue
		}
		states[0].Rules = append(states[0].Rules, ragel.PhraseRule{Pattern: programPattern(g), Exclude: phraseWrapped, Entered: PhraseOperand, Next: key})
	}
	return states
}
