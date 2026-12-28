package fieldplan

import "github.com/yaklang/minirehs/ragel"

// Shared lexical shapes. A complete form alone carries no action.
const (
	FilePattern       = `/[a-zA-Z0-9_/.-]*`
	StagedFilePattern = `/(?:tmp|var/tmp|dev/shm)/[a-zA-Z0-9_/.-]*[a-zA-Z0-9_.-]`
	SimpleOperation   = ProgramPrefix + SimpleUnqualified
	plainNames        = `(?:id|whoami|hostname|pwd|groups|env|uname(?:[ \t]+-[a-zA-Z])?|printenv(?:[ \t]+[a-zA-Z][a-zA-Z0-9_]*)?)`
	simpleListing     = `ls(?:[ \t]+-[a-zA-Z]+)?`
	SimpleNoPath      = "(?:" + plainNames + "|" + simpleListing + ")"
	SimpleUnqualified = "(?:" + plainNames + "|" + simpleListing + "(?:[ \t]+" + FilePattern + ")?)"
)

const (
	OptionSwitch  = "(?:--(?:login|norc|noprofile|restricted|posix)|-[seilxurfampv]{1,11})"
	OptionValue   = "[-+][oO]"
	OptionBody    = "-[seilxurfampv]{0,10}c"
	OptionSetting = "extglob|globstar|nullglob|errexit|noglob|nounset|pipefail|posix|xtrace"
	SimpleHead    = ProgramPrefix + "(?:id|whoami|hostname|pwd|groups|env|uname|printenv|ls)"
)

// Unit is a set of overlapping whole-token shapes. A staging path is
// always also a path. A letter can be a name and an identifier. Retain
// every applicable bit so a change of consumer does not require replay.
type Unit uint16

const (
	UnitFile Unit = 1 << iota
	UnitStage
	UnitOperation
	UnitSetting
	UnitOption
	UnitValue
	UnitBody
	UnitDecimal
	UnitNativeName
	UnitNativePath
	UnitVariable
	UnitExtended
	UnitAccess
	UnitNativeStage
	UnitKey
)

const (
	SimplePadded       = "[ \t]*" + SimpleOperation + "[ \t]*"
	VariablePattern    = "[A-Za-z_][A-Za-z0-9_]*"
	DecimalPattern     = "[0-9]+"
	NativeStagePattern = "(?s:(?:.*[/\\\\])?(?i:temp|tmp|downloads|public|cache)[/\\\\].*)"
	KeyPattern         = "[^;|&<>]*"
)

var unitLexical = CompileBoundedWireForms(1024,
	FilePattern, StagedFilePattern, SimplePadded, OptionSetting, OptionSwitch,
	OptionValue, OptionBody, DecimalPattern, NativeNamePattern, nativeSpacedPath, VariablePattern, "ls|uname|printenv", accessFiles,
)
var unitOpaque = CompileWireForms(NativeStagePattern, KeyPattern)

// The isolated-token entry serves consumers for which a token has
// already been delimited. Phrase grammars use the same declarations
// directly, with no invocation of this entry on their committed output.
func TokenUnit(w []byte) Unit {
	return boundedUnit(Unit(unitLexical.Classify(w)), len(w))
}

func TokenPath(w []byte) Unit {
	base, opaque := unitLexical.ClassifyWithOpaque(w, unitOpaque, 0)
	return boundedUnit(Unit(base), len(w)) | Unit(opaque)*UnitNativeStage
}

func boundedUnit(u Unit, n int) Unit {
	if n > 128 {
		u &^= UnitOperation
	}
	if n > 24 {
		u &^= UnitVariable
	}
	return u
}

func (u Unit) HasAny(mask Unit) bool { return u&mask != 0 }
func (u Unit) HasAll(mask Unit) bool { return u&mask == mask }

// UnitClassifiers returns the compiled lexical and opaque token unit classifiers.
func UnitClassifiers() (lexical, opaque *ragel.ASCIIClassifier) {
	return unitLexical, unitOpaque
}
