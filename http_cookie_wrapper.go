package secvec

import "github.com/yaklang/minirehs/ragel"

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
	fragmentMakeArgs   = fragmentTrim + `(?:-f|--file)` + fragmentGap + fragmentStageFile + fragmentTrim
)

const (
	operandSimple uint16 = 1 << iota
	operandStage
	operandLaunch
)

// Whitespace surrounding an entire quoted value is part of that value.
// The three independent bits use the unmodified, case-sensitive spelling.
var cookieOptionForms = compileWireForms(
	`[ \t]*`+fragmentSimple+`[ \t]*`, fragmentStage,
	fragmentLaunchHead+`[\t\x20-\x7e]+`,
)

func cookieRemainder(after, complete ragel.FactID, front string, terminal bool) ragel.CookieFragmentSuffix {
	body := front + fragmentNonTrim + fragmentAny + "*"
	end := front + fragmentNonTrim + "(?:" + fragmentAny + "*" + fragmentNonTrim + ")?"
	full := body
	if terminal {
		full += `&` + fragmentTrim
	}
	return ragel.CookieFragmentSuffix{
		After: after, Opaque: '~', Plan: ragel.CookieFragmentPlan{First: complete, Forms: compileWireForms(full, body, end)},
		Span: ragel.CookieSuffixSpan{Begin: 2, Mark: 4, Previous: terminal, Forms: cookieOptionForms},
	}
}

func cookieOption(after, complete ragel.FactID, front, tail string) ragel.CookieFragmentSuffix {
	return ragel.CookieFragmentSuffix{
		After: after, Opaque: '~',
		Plan: ragel.CookieFragmentPlan{First: complete, Forms: compileWireForms(front+fragmentOptionWord+fragmentGap+tail, front+fragmentOpenWord)},
		Span: ragel.CookieSuffixSpan{Begin: 2, Mark: 2, Forms: cookieOptionForms},
	}
}

// The compiler embeds the live transitions in its continuation table.
// Do not keep duplicate per-suffix tables alive after compilation.
func cookieSuffixes() []ragel.CookieFragmentSuffix {
	return []ragel.CookieFragmentSuffix{
		cookieEndpoint(), cookieReference(),
		cookieRemainder(cookieNice, cookieNiceBody, fragmentTrim+"-n"+fragmentGap+"[0-9]+"+fragmentGap, false),
		cookieRemainder(cookieBuffer, cookieBufferBody, fragmentTrim+"-[oie][L0]"+fragmentGap, false),
		cookieRemainder(cookieLock, cookieLockBody, fragmentTrim+fragmentFile+fragmentGap, false),
		{After: cookieMake, Plan: ragel.CookieFragmentPlan{First: cookieMakeBody, Forms: compileWireForms(fragmentMakeArgs)}},
		cookieOption(cookieScript, cookieScriptBody, fragmentTrim+"(?:-c|--command)"+fragmentGap, fragmentFile+fragmentTrim),
		cookieOption(cookieParallel, cookieParallelBody, fragmentTrim, ":::(?:"+fragmentGap+fragmentAny+"*)?"+fragmentTrim),
		cookieRemainder(cookieDetached, cookieDetachedBody, fragmentTrim, true),
	}
}
