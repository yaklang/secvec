package fieldplan

import "github.com/yaklang/minirehs/ragel"

// Time spellings are lexical. Calendar validation belongs to the
// application. The wire profile accepts escapes only after the date.
const (
	timeDate  = "[0-9]{3}-[0-9]{2}-[0-9]{2}[Tt]"
	timeFrac  = "(?:[.][0-9]{1,9})?"
	timeBody  = timeDate + "[0-9]{2}:[0-9]{2}:[0-9]{2}" + timeFrac + "(?:[Zz]|-[0-9]{2}:?[0-9]{2})"
	timeColon = "(?::|%3[aA])"
	timeEsc   = "[0-9]" + timeDate + "[0-9]{2}" + timeColon + "[0-9]{2}" + timeColon + "[0-9]{2}" + timeFrac + "(?:[Zz]|(?:-|%2[dD])[0-9]{2}" + timeColon + "?[0-9]{2})"
)
const (
	DirectTime uint64 = 1 << iota
	WireTime
)

var scalarTime = CompileWireForms("[0-9]"+timeBody, timeEsc)

func TimeForms() *ragel.ASCIIClassifier { return scalarTime }
