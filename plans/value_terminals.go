package plans

import "github.com/yaklang/minirehs/ragel"

// ValueTerminals declares the ranked value spellings. The query and
// form models treat physical pluses as spaces after framing. The cookie
// model reads the physical spelling unchanged.
func ValueTerminals(actions *ragel.FlowActionPlan) ([2]*ragel.TerminalActionPlan, error) {
	var p [2]*ragel.TerminalActionPlan
	var err error
	p[0], err = ragel.CompileTerminalActions(actions, map[byte]byte{'+': ' '})
	if err == nil {
		p[1], err = ragel.CompileTerminalActions(actions, nil)
	}
	return p, err
}
