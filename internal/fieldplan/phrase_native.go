package fieldplan

import "github.com/yaklang/minirehs/ragel"

const (
	phraseGap        = "[ \t]+"
	nativePlainPath  = "[A-Za-z]:[/\\\\][A-Za-z0-9_/.$()\\\\-]*"
	nativeSpacedPath = "[A-Za-z]:[/\\\\][ A-Za-z0-9_/.$()\\\\-]*"
)

func quotedOrBare(pattern string) string   { return "(?:" + pattern + "|" + quotedWhole(pattern) + ")" }
func foldedArgument(pattern string) string { return quotedOrBare("(?i:" + pattern + ")") }

// A top-level invocation and a verb selected by the Windows option
// production use the same lexicon but have different arity constraints.
// These tables are generated once. No strings reach the role reducer.
func nativeArguments(role string, wrapped bool) (patterns []string, empty, covered bool) {
	name := quotedOrBare(NativeNamePattern)
	path := "(?:" + nativePlainPath + "|" + quotedWhole(nativeSpacedPath) + ")"
	f := foldedArgument
	switch role {
	case "systeminfo", "hostname", "sessionStatus":
		empty = wrapped
	case "whoami":
		patterns = []string{f("/(?:all|priv|groups|user)")}
		empty = wrapped
	case "ipconfig":
		patterns = []string{f("/all")}
		empty = wrapped
	case "tasklist":
		patterns = []string{f("/(?:svc|v)")}
		empty = wrapped
	case "query":
		if wrapped {
			patterns = []string{f("session|user|process")}
		}
	case "schtasks":
		if wrapped {
			patterns = []string{f("/query") + "(?:" + phraseGap + "(?:" + f("/v") + "|" + f("/tn") + phraseGap + name + "))?"}
		}
	case "dir", "type":
		patterns = []string{path}
		empty = wrapped && role == "dir"
	case "net":
		single := "user|localgroup"
		multi := "user|localgroup|group"
		if wrapped {
			single += "|share|view"
			multi += "|start|stop|pause|continue"
		}
		patterns = []string{f(single), f(multi) + phraseGap + name}
	case "netstat":
		patterns = []string{f("-(?:ano|an|ab|antp|anpt)")}
	case "sc":
		if wrapped {
			query := f("query|queryex")
			patterns = []string{query, query + phraseGap + "(?:" + name + "|" + f("state=all") + "|" + f("state=") + phraseGap + f("all") + ")"}
		}
	default:
		return nil, false, false
	}
	return patterns, empty, true
}

func withNativeStates(states []ragel.PhraseState) []ragel.PhraseState {
	pos := len(states)
	states = append(states, ragel.PhraseState{Name: "windows-switch", SkipSeparators: true, Rules: []ragel.PhraseRule{
		{Pattern: "(?i:/[dsq])", Next: "windows-switch"},
		{Pattern: "(?i:/[ckr])", Next: "windows-verb"},
	}}, ragel.PhraseState{Name: "windows-verb", SkipSeparators: true}, ragel.PhraseState{Name: "invalid-tail", Rules: []ragel.PhraseRule{{Pattern: ".+", Next: "invalid-tail"}}})
	lead := "(?:" + ProgramPattern("windows") + "|(?i:[a-z]:[/\\\\](?:[a-z0-9_.$()-]*[/\\\\])*cmd[.]exe))"
	states[0].Rules = append(states[0].Rules, ragel.PhraseRule{Pattern: lead, Next: "windows-switch"})
	for _, d := range nativeGroups {
		for _, wrapped := range []bool{false, true} {
			patterns, empty, known := nativeArguments(d.Role, wrapped)
			if !known {
				continue
			}
			from := 0
			key := "native-" + d.Role
			head := nativePattern(d.Names, !wrapped)
			if wrapped {
				from = pos + 1
				key = "verb-" + d.Role
				head = quotedOrBare(head)
			}
			if len(patterns) == 0 {
				key = "invalid-tail"
			} else {
				row := ragel.PhraseState{Name: key, SkipSeparators: true}
				for _, s := range patterns {
					row.Rules = append(row.Rules, ragel.PhraseRule{Pattern: s, Output: PhraseComplete})
				}
				states = append(states, row)
			}
			rule := ragel.PhraseRule{Pattern: head, Next: key, Entered: PhraseOperand, Output: PhraseResolved}
			if empty {
				rule.Output |= PhraseComplete
			}
			states[from].Rules = append(states[from].Rules, rule)
		}
	}
	return states
}
