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

func ScalarRollup() *ragel.RollupPlan {
	p, err := ragel.CompileRollup(scalarSpec(false))
	if err != nil {
		panic(err)
	}
	return p
}

const MaxScalarWidth = 2047

func scalarDistribution() *ragel.DistributionPlan {
	s := ragel.DistributionSpec{RollupSpec: scalarSpec(true), AdaptiveAfter: 512, Divisor: 32}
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
)

var terminalBinding = sync.OnceValue(func() ragel.FlowBinding {
	// One terminal DFA shares the digit prefix between all the numeric,
	// digest and identifier projections. Class bits can overlap.
	forms, err := ragel.CompileASCIIClassifier([]string{
		"[+-]?[0-9]+", "[0-9a-fA-F]+", "[a-fA-F]+",
		"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}",
		"[Tt][Rr][Uu][Ee]|[Ff][Aa][Ll][Ss][Ee]", "-[A-Za-z0-9_-]*", "P[DH][A-Za-z0-9_-]*", "[0-9]+", "true|false|null", "[aA][cC][eE][dD][a-fA-F0-9-]*",
	}, 256)
	if err != nil {
		panic(err)
	}
	return ragel.FlowBinding{Part: ragel.FlowContent, Role: 1, Forms: forms, WholeWord: Identifiers(), Rollup: ScalarRollup()}
})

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
	b.Distribution = scalarDistribution()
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
			e := &s.Edges[from][to]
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
