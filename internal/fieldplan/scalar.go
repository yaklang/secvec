package fieldplan

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
)

// 6 byte-level syntax role classes for the 6x6 Markov transition spectrum:
// 0=Alpha, 1=Digit, 2=Quote, 3=Bracket, 4=Op/Punct, 5=Space/Ctrl
const (
	SyntaxAlpha   = 0
	SyntaxDigit   = 1
	SyntaxQuote   = 2
	SyntaxBracket = 3
	SyntaxOp      = 4
	SyntaxSpace   = 5
)

// TransitionMasks projects the 6x6 byte-role Markov transitions together with the
// 12x12 minirehs/ragel operator Bigram transition matrix into the 8 grey-box dimensions [40..47].
// Uses exact zero-sum, pairwise-orthogonal rows from a 36x36 Paley Hadamard matrix and H16 rows.
func TransitionMasks() [8]uint64 {
	return [8]uint64{0xd18b3462f, 0xa316a8c5f, 0x462d918bf, 0x8c5b2317d,
		0x2e747462d, 0x5ce868c5b, 0xb9d0518b7, 0x73a0e316d,
	}
}

const (
	LaneDigits = iota
	LaneLower
	LaneUpper
	LaneHex
	LaneVowels
	LaneFlips
	LaneAlphaPairs
	LaneSwitches
)
const (
	HasDash = 1 << iota
	HasUnderscore
	HasDot
	HasTilde
	HasPlus
	HasColon
	HasPipe
	HasComma
	HasPercent
	HasSlash
	HasEqual
	HasAmp
)

// scalarSpec declares the statistics for a single admitted
// scalar view. Its alphabet is a union, never a proof of scalar syntax.
// Use the weight constants directly: engine plans can be built before
// package init functions populate any derived tables.
func scalarSpec(extended bool) ragel.RollupSpec {
	const (
		lower = iota + 1
		upper
		digit
		operator
		underscore
	)
	s := ragel.RollupSpec{MaxWidth: 64, Window: 24, FoldedSketch: true}
	for i := range s.Symbols {
		b := byte(i)
		a := &s.Symbols[i]
		switch {
		case b >= 'a' && b <= 'z':
			a.Class, a.Counts = lower, 1<<LaneLower
		case b >= 'A' && b <= 'Z':
			a.Class, a.Counts = upper, 1<<LaneUpper
		case b >= '0' && b <= '9':
			a.Class, a.Counts, a.Split = digit, 1<<LaneDigits, 1
		case b == '-':
			a.Class, a.Tags, a.Split = operator, HasDash, 2
		case b == '+' || b == '.' || b == '~' || b == ':':
			a.Class = operator
		case extended && (b == '|' || b == ',' || b == '%' || b == '/' || b == '=' || b == '&'):
			a.Class = operator
		case b == '_':
			a.Class, a.Tags = underscore, HasUnderscore
		default:
			continue
		}
		if extended && a.Class == operator {
			a.Split = 2
		}
		c := b | 32
		if a.Class == digit || c >= 'a' && c <= 'f' {
			a.Counts |= 1 << LaneHex
		}
		if c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u' {
			a.Counts |= 1 << LaneVowels
		}
	}
	// The underscore contributes to symbol density but has the alpha
	// transition role. Case pairs require two actual letters.
	roles := [...]int{lower: SyntaxAlpha, upper: SyntaxAlpha, digit: SyntaxDigit, operator: SyntaxOp, underscore: SyntaxAlpha}
	declareEdges(&s, roles[:])
	return s
}

// TextRollup keeps the scalar counters and extends the transition
// alphabet to arbitrary text. The classifier still decides admission.
func TextRollup() *ragel.RollupPlan {
	s := scalarSpec(false)
	s.Observations = TextPopulation()
	s.WideEntropy = true
	s.AlternativeLag2['/'], s.AlternativeLag2['.'] = true, true
	s.Edges = [8][8]ragel.RollupEdge{}
	s.ExtendedEdges = new([16][16]ragel.RollupEdge)
	roles := [...]int{0, SyntaxAlpha, SyntaxAlpha, SyntaxDigit, SyntaxOp, SyntaxAlpha, SyntaxBracket, SyntaxQuote, SyntaxSpace}
	alphabet := SyntaxRoles()
	s.Partition = &alphabet
	for i, role := range alphabet {
		sym := &s.Symbols[i]
		if sym.Class != 0 {
			continue
		}
		switch role {
		case SyntaxBracket:
			sym.Class = 6
		case SyntaxQuote:
			sym.Class = 7
		case SyntaxSpace:
			sym.Class = 8
		case SyntaxAlpha:
			sym.Class = 5
		default:
			sym.Class = 4
		}
	}
	declareEdges(&s, roles[:])
	p, err := ragel.CompileRollup(s)
	if err != nil {
		panic(err)
	}
	return p
}

func ScalarRollup() *ragel.RollupPlan {
	p, err := ragel.CompileRollup(scalarSpec(false))
	if err != nil {
		panic(err)
	}
	return p
}

// DetectorRollup retains the exact bounded scalar statistics and TextPopulation
// surface counters for internal HTTP detection while disabling wide histograms
// and non-scalar alphabet classes so non-scalar fields retire Rollup immediately.
func DetectorRollup() *ragel.RollupPlan {
	s := scalarSpec(false)
	for _, b := range []byte{'.', '~', ':'} {
		s.Symbols[b] = ragel.RollupSymbol{}
	}
	s.Observations = TextPopulation()
	s.WideEntropy = true
	s.RetireToHistogram = true
	p, err := ragel.CompileRollup(s)
	if err != nil {
		panic(err)
	}
	return p
}

var detectorBinding = sync.OnceValue(func() ragel.FlowBinding {
	forms, err := ragel.CompileASCIIClassifier([]string{
		"[+-]?[0-9]+",
		HexWordPattern,
		LetterWordPattern,
		UUIDPattern,
		"[Tt][Rr][Uu][Ee]|[Ff][Aa][Ll][Ss][Ee]",
		"-[A-Za-z0-9_-]*",
		"P[DH][A-Za-z0-9_-]*",
		"[A-Za-z]+",
	}, 1024)
	if err == nil {
		forms, err = forms.WithOutputs(
			ScalarInteger, ScalarDigest, ScalarLettersAF, ScalarUUID,
			ScalarBoolean, ScalarDash, ScalarCarrier, TextWord,
		)
	}
	if err != nil {
		panic(err)
	}
	return ragel.FlowBinding{
		Part:      ragel.FlowContent,
		Role:      1,
		Forms:     forms,
		WholeWord: textIdentifiers(),
		Rollup:    DetectorRollup(),
	}
})

// DetectorBinding declares only the scalar terminal forms and bounded rollup
// consumed by internal HTTP detection when full payload actions are bound.
func DetectorBinding() ragel.FlowBinding { return detectorBinding() }

const MaxScalarWidth = 2047

func scalarDistribution(syntax bool) *ragel.DistributionPlan {
	s := ragel.DistributionSpec{Syntax: syntax, RollupSpec: scalarSpec(true), AdaptiveAfter: 512, Divisor: 32}
	s.MaxWidth = MaxScalarWidth
	for i, b := range [...]byte{'-', '_', '.', '~', '+', ':', '|', ',', '%', '/', '=', '&'} {
		tag := uint16(1) << i
		s.Symbols[b].Tags = uint8(tag)
		s.ExtraTags[b] = uint8(tag >> 8)
	}
	s.AlternativeLag2['.'] = true
	p, err := ragel.CompileDistribution(s)
	if err != nil {
		panic(err)
	}
	return p
}

const (
	ScalarInteger uint64 = 1 << iota
	ScalarDigest
	ScalarLettersAF
	ScalarUUID
	ScalarBoolean
	ScalarDash
	ScalarCarrier
	ScalarUnsigned
	ScalarJSONLiteral
	ScalarSerialHeader
	TextBool
	TextInteger
	TextFloat
	TextAlpha
	TextIdent
	TextUUID
	TextHex
	TextPhrase
	TextCalls
	TextPadded
	TextDigitsPoint
	TextWord
	TextGroupPrefix
	TextEscapedPhrase
	TextPlusPhrase
	// A complete word with both separators inside a lower-case phrase.
	// This is an unfinished sequence, never evidence of a full call.
	TextInnerConnective
	TextLargeNumber
)

func fieldBinding(text bool) ragel.FlowBinding { return makeTerminalBinding(text, false) }

func CountBinding() ragel.FlowBinding { return countBinding() }

var countBinding = sync.OnceValue(func() ragel.FlowBinding { return makeTerminalBinding(true, true) })

func makeTerminalBinding(text, count bool) ragel.FlowBinding {
	// One terminal DFA shares the digit prefix between all the numeric,
	// digest and identifier projections. Class bits can overlap.
	patterns := []string{
		"[+-]?[0-9]+", HexWordPattern, LetterWordPattern,
		UUIDPattern,
		"[Tt][Rr][Uu][Ee]|[Ff][Aa][Ll][Ss][Ee]", "-[A-Za-z0-9_-]*", "P[DH][A-Za-z0-9_-]*", "[0-9]+", "true|false|null", "[aA][cC][eE][dD][a-fA-F0-9-]*",
	}
	if text {
		const ws = "[ \t\r\n\v\f]*"
		const id = "[A-Za-z0-9_-]"
		const digit = "[0-9]"
		// Full-spelling forms share a single deterministic recognizer. Whitespace
		// belongs to the spelling and can be ignored by a form without slicing.
		patterns = append(patterns,
			ws+"([Tt][Rr][Uu][Ee]|[Ff][Aa][Ll][Ss][Ee])"+ws,
			ws+"[+-]?"+digit+"+"+ws,
			ws+"([+-]?[0-9]+[.][0-9]*|[+-][.][0-9]*|[.][0-9]+)"+ws,
			ws+"[a-zA-Z]+"+ws, ws+id+"*[a-zA-Z]"+id+"*"+ws,
			ws+UUIDPattern+ws, ws+"[0-9A-Fa-f]+"+ws,
			"[a-z]+( +[a-z]+)+",
			"([a-z]+[(])+[a-z]+[)]+",
			"[A-Za-z0-9_+/=-]*=",
			"[0-9]+[.][0-9]+",
			"[A-Za-z]+",
			"([a-z]+[(])+[a-z]+[)]*",
			"[a-z]+((%20)+[a-z]+)+",
			"[a-z]+([+]+[a-z]+)+",
			"[a-z]+( +[a-z]+)* +(and|or|xor|having) +[a-z]+( +[a-z]+)*",
		)
	}
	if count {
		patterns = append(patterns, LargeNumberForm)
	}
	forms, err := ragel.CompileASCIIClassifier(patterns, 1024)
	if err != nil {
		panic(err)
	}
	binding := ragel.FlowBinding{Part: ragel.FlowContent, Role: 1, Forms: forms, WholeWord: Identifiers()}
	if text {
		binding.WholeWord = textIdentifiers()
		binding.Rollup = TextRollup()
	} else {
		binding.Rollup = ScalarRollup()
	}
	return binding
}

var terminalBinding = sync.OnceValue(func() ragel.FlowBinding { return fieldBinding(false) })

func TextBinding() ragel.FlowBinding { return richTextBinding() }

var richTextBinding = sync.OnceValue(func() ragel.FlowBinding { return fieldBinding(true) })

// Compiling a single terminal never loads the HTTP grammars.
var standaloneColumn = sync.OnceValue(func() *ragel.FlowPlan {
	p, err := ragel.CompileFlow(ragel.FlowSchema{Bindings: []ragel.FlowBinding{terminalBinding()}})
	if err != nil {
		panic(err)
	}
	return p
})

func ScalarBinding() ragel.FlowBinding { return terminalBinding() }
func Standalone() *ragel.FlowPlan      { return standaloneColumn() }

var wideColumn = sync.OnceValue(func() *ragel.FlowPlan {
	b := terminalBinding()
	b.Rollup = nil
	b.Distribution = scalarDistribution(false)
	p, err := ragel.CompileFlow(ragel.FlowSchema{Bindings: []ragel.FlowBinding{b}})
	if err != nil {
		panic(err)
	}
	return p
})

func WideColumn() *ragel.FlowPlan { return wideColumn() }

// SyntaxRoles is shared by column and segment projections. Return a
// value to keep the compiled plans detached from caller changes.
func SyntaxRoles() (roles [256]uint8) {
	for i := 0; i < 256; i++ {
		b := byte(i)
		switch {
		case (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b >= 0x80:
			roles[i] = SyntaxAlpha
		case b >= '0' && b <= '9':
			roles[i] = SyntaxDigit
		case b == '\'' || b == '"' || b == '`':
			roles[i] = SyntaxQuote
		case b == '(' || b == ')' || b == '[' || b == ']' || b == '{' || b == '}' || b == '<' || b == '>':
			roles[i] = SyntaxBracket
		case b <= 0x20 || b == 0x7f:
			roles[i] = SyntaxSpace
		default:
			roles[i] = SyntaxOp
		}
	}
	return
}

// The first two wire classes distinguish lower and upper case letters.
func declareEdges(s *ragel.RollupSpec, roles []int) {
	for from := 1; from < len(roles); from++ {
		for to := 1; to < len(roles); to++ {
			var e *ragel.RollupEdge
			if s.ExtendedEdges != nil {
				e = &s.ExtendedEdges[from][to]
			} else {
				e = &s.Edges[from][to]
			}
			column := uint(roles[from]*6 + roles[to])
			for k, mask := range TransitionMasks() {
				e.Channels |= uint8(mask>>column&1) << k
			}
			if roles[from] != roles[to] {
				e.Counts |= 1 << LaneSwitches
			}
			if from <= 2 && to <= 2 {
				e.Counts |= 1 << LaneAlphaPairs
				if from != to {
					e.Counts |= 1 << LaneFlips
				}
			}
		}
	}
}
