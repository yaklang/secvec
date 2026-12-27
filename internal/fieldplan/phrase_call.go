package fieldplan

import "github.com/yaklang/minirehs/ragel"

// Each dialect owns a head vocabulary, an option production and the
// signatures visible in its local expression. The parser never assigns
// a family or evaluates an expression.
type callDialect struct {
	role, option, repeat string
	grammar              *ragel.CallPlan
}

func localCalls(rules ...ragel.CallRule) *ragel.CallPlan {
	p, err := ragel.CompileCalls(ragel.CallSpec{
		Rules: rules, Separators: " \t|;&", Forbidden: "#/\\\x60",
		MaxBytes: 512, MaxDepth: 512,
	})
	if err != nil {
		panic(err)
	}
	return p
}

const (
	anyReceiver  = "(?:[A-Za-z0-9_.]*[.])?"
	callBoundary = "; '\""
	callDelay    = "[ \t]*[1-9][0-9]{0,4}[ \t]*"
)

var dialects = [...]callDialect{
	{"python", "-c", "-(?:E|OO?|B|I|S|s|u)", localCalls(
		ragel.CallRule{Head: "time[.]sleep", Argument: callDelay},
		ragel.CallRule{Head: "socket[.]create_connection", Endpoint: &ragel.EndpointSpec{Hosts: AddressSet(), Form: ragel.EndpointTuple}},
		ragel.CallRule{Head: "os[.](?:system|popen)"},
		ragel.CallRule{Head: "exec|eval", After: callBoundary},
		ragel.CallRule{Head: "subprocess[.](?:Popen|call|check_output|check_call|run)"},
	)},
	{"node", "-e|--eval", "", localCalls(
		ragel.CallRule{Head: "(?:process[.]mainModule[.])?require", Literal: "(?:node:)?child_process", Bind: 1},
		ragel.CallRule{Head: anyReceiver + "(?:exec|spawn)(?:Sync)?", Require: 1},
	)},
	{"lua", "-e", "", localCalls(ragel.CallRule{Head: "os[.]execute"})},
	{"r", "-e", "", localCalls(ragel.CallRule{Head: anyReceiver + "system2?"})},
	{"perl", "-e", "", localCalls(
		ragel.CallRule{Head: "qx", NotAfter: "."},
		ragel.CallRule{Head: "open", NotAfter: ".", QuotedEdge: '|'},
		ragel.CallRule{Head: anyReceiver + "(?:exec|system)"},
	)},
	{"ruby", "-e", "", localCalls(ragel.CallRule{Head: anyReceiver + "(?:exec|system)"})},
	{"php", "-r", "", localCalls(
		ragel.CallRule{Head: "sleep", After: callBoundary, Argument: callDelay},
		ragel.CallRule{Head: "p?fsockopen", After: callBoundary, Endpoint: &ragel.EndpointSpec{Hosts: AddressSet(), Form: ragel.EndpointList}},
		ragel.CallRule{Head: "eval", NotAfter: "."},
		ragel.CallRule{Head: anyReceiver + "(?:exec|system|shell_exec|passthru)"},
	)},
}

func CallGrammar(role string) *ragel.CallPlan {
	for i := range dialects {
		if dialects[i].role == role {
			return dialects[i].grammar
		}
	}
	return nil
}

func withCallStates(states []ragel.PhraseState) []ragel.PhraseState {
	for _, d := range dialects {
		options, body := "options-"+d.role, "expr-"+d.role
		states[0].Rules = append(states[0].Rules, ragel.PhraseRule{Pattern: ProgramPattern(d.role), Next: options, Entered: PhraseOperand})
		node := ragel.PhraseState{Name: options, SkipSeparators: true, Rules: []ragel.PhraseRule{{Pattern: d.option, Next: body}}}
		if d.repeat != "" {
			node.Rules = append(node.Rules, ragel.PhraseRule{Pattern: d.repeat, Next: options})
		}
		states = append(states, node, ragel.PhraseState{Name: body, SkipSeparators: true, Tail: &ragel.PhraseTail{Calls: d.grammar, Output: PhraseComplete}})
	}
	return states
}
