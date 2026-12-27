package fieldplan

import "github.com/yaklang/minirehs/ragel"

const (
	PhraseOperand uint64 = 1 << iota
)
const (
	PhraseComplete uint64 = 1 << iota
	PhraseResolved
	PhraseExpression
	PhraseAddress
	PhrasePipeline
	PhraseTarget
)

func quotedWhole(body string) string {
	return "(?:'" + body + "'|\"" + body + "\")"
}

func operandStates() []ragel.PhraseState {
	const pad = "[ \t]*"
	// Only an unqualified head can continue with additional unquoted
	// operands. Quoted expressions have a separate 128-byte inner limit.
	return []ragel.PhraseState{
		{Name: "entry", Rules: []ragel.PhraseRule{
			{Pattern: ProgramPrefix + "(?:nc|ncat|netcat)", Next: "address", Entered: PhraseOperand},
			{Pattern: "eval", Exclude: phraseWrapped, Next: "operand", Entered: PhraseOperand},
			{Pattern: ProgramPattern("shell"), Next: "options", Entered: PhraseOperand},
		}},
		{Name: "address", SkipSeparators: true, Tail: &ragel.PhraseTail{
			Endpoint: &ragel.EndpointSpec{Hosts: AddressSet(), Form: ragel.EndpointWords}, Output: PhraseComplete | PhraseAddress,
		}},
		{Name: "options", SkipSeparators: true, Rules: []ragel.PhraseRule{
			{Pattern: OptionSwitch, Next: "options"},
			{Pattern: OptionValue, Next: "setting"},
			{Pattern: OptionBody, Next: "operand", Entered: PhraseOperand},
		}},
		{Name: "setting", SkipSeparators: true, Rules: []ragel.PhraseRule{
			{Pattern: OptionSetting, Next: "options"},
		}},
		{Name: "operand", SkipSeparators: true, Rules: []ragel.PhraseRule{
			{Pattern: SimpleHead, Max: 128, Output: PhraseComplete},
			{Pattern: SimpleUnqualified, Max: 128, Output: PhraseComplete},
			{Pattern: quotedWhole(pad + SimpleOperation + pad), Max: 130, Output: PhraseComplete},
		}},
	}
}

func compileOperandPhrases() *ragel.PhrasePlan {
	var reject []byte
	for n := 0; n < 256; n++ {
		if n < 32 && n != 9 || n >= 127 {
			reject = append(reject, byte(n))
		}
	}
	states := withInputs(withCallStates(operandStates()))
	states = withToolStates(states)
	states = withNetworkStates(states)
	states = withTransferStates(states)
	states = withNativeStates(states)
	p, err := ragel.CompilePhrase(ragel.PhraseSpec{MaxBytes: 512, Reject: string(reject), Separators: " \t", States: withPhraseScopes(states)})
	if err != nil {
		panic(err)
	}
	return p
}

var operandPhrases = compileOperandPhrases()

func OperandPhrases() *ragel.PhrasePlan { return operandPhrases }
