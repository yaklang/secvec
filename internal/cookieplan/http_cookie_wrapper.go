package cookieplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Seven wrapper alternatives select different suffix grammars.
// The remaining proxy branch requires an assignment and cannot commit as
// an unassigned Cookie fragment. A complete option can still carry the
// shared launch grammar; keep its exact boundaries for that case only.
const (
	fragmentAny        = `(?s:.)`
	fragmentNonTrim    = `[^\x09-\x0d ]`
	fragmentRawWord    = `[^\x09-\x0d '"][^ \t]*`
	fragmentOpenWord   = `(?:'[^']+|"[^"]+|` + fragmentRawWord + `)`
	fragmentOptionWord = `(?:'[^']*'|"[^"]*"|` + fragmentRawWord + `)`
	fragmentMakeArgs   = FragmentTrim + `(?:-f|--file)` + fragmentGap + fragmentStageFile + FragmentTrim
)

const (
	OperandSimple uint16 = 1 << iota
	OperandStage
	OperandLaunch
)

// Whitespace surrounding an entire quoted value is part of that value.
// The three independent bits use the unmodified, case-sensitive spelling.
var optionForms = fieldplan.CompileWireForms(
	`[ \t]*`+fragmentSimple+`[ \t]*`, fragmentStage,
	fragmentLaunchHead+`[\t\x20-\x7e]+`,
)

func cookieRemainder(after, complete ragel.FactID, front string, terminal bool) ragel.CookieFragmentSuffix {
	body := front + fragmentNonTrim + fragmentAny + "*"
	end := front + fragmentNonTrim + "(?:" + fragmentAny + "*" + fragmentNonTrim + ")?"
	full := body
	if terminal {
		full += `&` + FragmentTrim
	}
	return ragel.CookieFragmentSuffix{
		After: after, Opaque: '~', Plan: ragel.CookieFragmentPlan{First: complete, Forms: fieldplan.CompileWireForms(full, body, end)},
		Span: ragel.CookieSuffixSpan{Begin: 2, Mark: 4, Previous: terminal, Forms: optionForms},
	}
}

func cookieOption(after, complete ragel.FactID, front, tail string) ragel.CookieFragmentSuffix {
	return ragel.CookieFragmentSuffix{
		After: after, Opaque: '~',
		Plan: ragel.CookieFragmentPlan{First: complete, Forms: fieldplan.CompileWireForms(front+fragmentOptionWord+fragmentGap+tail, front+fragmentOpenWord)},
		Span: ragel.CookieSuffixSpan{Begin: 2, Mark: 2, Forms: optionForms},
	}
}

// The compiler embeds the live transitions in its continuation table.
// Do not keep duplicate per-suffix tables alive after compilation.
func Suffixes() []ragel.CookieFragmentSuffix {
	return []ragel.CookieFragmentSuffix{
		Endpoint(), Reference(),
		cookieRemainder(Nice, cookieNiceBody, FragmentTrim+"-n"+fragmentGap+"[0-9]+"+fragmentGap, false),
		cookieRemainder(Buffer, cookieBufferBody, FragmentTrim+"-[oie][L0]"+fragmentGap, false),
		cookieRemainder(Lock, cookieLockBody, FragmentTrim+fragmentFile+fragmentGap, false),
		{After: Make, Plan: ragel.CookieFragmentPlan{First: MakeBody, Forms: fieldplan.CompileWireForms(fragmentMakeArgs)}},
		cookieOption(Script, cookieScriptBody, FragmentTrim+"(?:-c|--command)"+fragmentGap, fragmentFile+FragmentTrim),
		cookieOption(Parallel, cookieParallelBody, FragmentTrim, ":::(?:"+fragmentGap+fragmentAny+"*)?"+FragmentTrim),
		cookieRemainder(Detached, cookieDetachedBody, FragmentTrim, true),
	}
}

func OptionForms() *ragel.ASCIIClassifier { return optionForms }
