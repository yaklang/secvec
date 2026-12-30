package vecplan

import "github.com/yaklang/minirehs/ragel"

// HeaderCues summarizes the value only. The HTTP consumer determines the
// field role and whether the cues participate in a decision.
type HeaderCues uint8

const (
	sharedDelimiter HeaderCues = 1 << iota
	clientDelimiter
	navigationDelimiter
)

func (c HeaderCues) Client() bool     { return c&(sharedDelimiter|clientDelimiter) != 0 }
func (c HeaderCues) Navigation() bool { return c&(sharedDelimiter|navigationDelimiter) != 0 }

// Distinct outputs share the same automaton. Punctuation remains literal
// while textual markers use ASCII case folding.
var headerCues = func() *ragel.BytePatternPlan {
	var patterns []ragel.BytePattern
	for i, set := range []string{"'\"<>\\", "${};|\x60%", "@"} {
		for j := 0; j < len(set); j++ {
			patterns = append(patterns, ragel.BytePattern{ID: i, Text: set[j : j+1]})
		}
	}
	for _, marker := range []string{"evil.", "attacker.", "interact.sh", "oast."} {
		patterns = append(patterns, ragel.BytePattern{ID: 2, Text: marker, FoldASCII: true})
	}
	p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{Patterns: patterns})
	if err != nil {
		panic(err)
	}
	return p
}()

func ReadHeaderCues(value string) HeaderCues { return HeaderCues(headerCues.ScanString(value)) }
