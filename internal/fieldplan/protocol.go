package fieldplan

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
)

const (
	ProtocolAlpha uint64 = 1 << iota
	ProtocolIdent
	ProtocolKeyValue
	ProtocolContainer
)

const LaneSlashes = LaneHex // mutually exclusive plans

// The protocol dictionary is a finite vocabulary. A declaration may
// only use the printable wire grammar whose projections we collect.
func protocolColumn() *ragel.FlowPlan {
	roles := SyntaxRoles()
	s := ragel.DistributionSpec{
		RollupSpec: ragel.RollupSpec{MaxWidth: 128, Window: 24, FoldedSketch: true},
		Syntax:     true, Groups: &roles,
	}
	for c := byte(32); c < 127; c++ {
		op := &s.Symbols[c]
		switch roles[c] {
		case SyntaxAlpha:
			if c == '_' {
				continue
			}
			if c >= 'a' {
				op.Class = 1
				op.Counts = 1 << LaneLower
			} else {
				op.Class = 2
				op.Counts = 1 << LaneUpper
			}
			switch c | 32 {
			case 'a', 'e', 'i', 'o', 'u':
				op.Counts |= 1 << LaneVowels
			}
		case SyntaxDigit:
			op.Class = 3
			op.Counts = 1 << LaneDigits
		case SyntaxQuote:
			op.Class = 4
		case SyntaxBracket:
			op.Class = 5
		case SyntaxOp:
			op.Class = 6
			if c == '/' {
				op.Counts = 1 << LaneSlashes
			}
		case SyntaxSpace:
			op.Class = 7
		}
	}
	s.AlternativeLag2['/'], s.AlternativeLag2['.'] = true, true
	declareEdges(&s.RollupSpec, []int{0, SyntaxAlpha, SyntaxAlpha, SyntaxDigit, SyntaxQuote, SyntaxBracket, SyntaxOp, SyntaxSpace})
	d, err := ragel.CompileDistribution(s)
	if err != nil {
		panic(err)
	}
	forms := CompileWireForms("[a-zA-Z]+", "[a-zA-Z0-9_-]+", "[a-zA-Z][a-zA-Z0-9_.-]+=[a-zA-Z0-9_.-]+", "\\[\\]|[{][}]")
	p, err := ragel.CompileFlow(ragel.FlowSchema{Bindings: []ragel.FlowBinding{{
		Part: ragel.FlowContent, Role: 1, Forms: forms, WholeWord: Identifiers(), Distribution: d,
	}}})
	if err != nil {
		panic(err)
	}
	return p
}

// ProtocolLiterals owns the exact spellings and their aggregate facts.
// IDs are one-based and assigned in source order, regardless of map order.
type ProtocolLiterals struct {
	names   map[string]*ragel.ExactWords
	columns []ragel.ColumnFacts
}

func (b *ProtocolLiterals) Len() int                                 { return len(b.columns) }
func (b *ProtocolLiterals) Column(id int) ragel.ColumnFacts          { return b.columns[id-1] }
func (b *ProtocolLiterals) Dictionary(name string) *ragel.ExactWords { return b.names[name] }

// BindHeaders resolves field names during schema construction. Empty
// names designate the separate Cookie value dictionary.
func (b *ProtocolLiterals) BindHeaders(p *ragel.HeaderPlan) (*ragel.HeaderValues, error) {
	names := make(map[string]*ragel.ExactWords, len(b.names))
	for name, d := range b.names {
		if name != "" {
			names[name] = d
		}
	}
	return p.CompileValues(names)
}
func ProtocolBook() *ProtocolLiterals { return protocolBook() }

var protocolBook = sync.OnceValue(func() *ProtocolLiterals {
	seeds := []struct{ name, val string }{
		{"sec-ch-ua-platform", `"Windows"`},
		{"sec-ch-ua-platform", `"macOS"`},
		{"sec-ch-ua-platform", `"Linux"`},
		{"sec-ch-ua-platform", `"Android"`},
		{"sec-ch-ua-platform", `"iOS"`},
		{"sec-ch-ua-platform", `"Chrome OS"`},
		{"sec-ch-ua-platform", `"Chromium OS"`},
		{"sec-ch-ua-platform", `"Unknown"`},
		{"sec-ch-ua-platform", `""`},
		{"sec-ch-ua-mobile", "?0"},
		{"sec-ch-ua-mobile", "?1"},
		{"priority", "u=0"}, {"priority", "u=1"}, {"priority", "u=2"}, {"priority", "u=3"},
		{"priority", "u=4"}, {"priority", "u=5"}, {"priority", "u=6"}, {"priority", "u=7"},
		{"priority", "u=0, i"}, {"priority", "u=1, i"}, {"priority", "u=2, i"}, {"priority", "u=3, i"},
		{"priority", "u=4, i"}, {"priority", "u=5, i"}, {"priority", "u=6, i"}, {"priority", "u=7, i"},
		{"priority", "i"},
		{"cache-control", "max-age=0"},
		{"cache-control", "no-cache"},
		{"cache-control", "no-store"},
		{"cache-control", "no-cache, no-store, must-revalidate"},
		{"cache-control", "no-cache, no-store"},
		{"accept-encoding", "gzip, deflate, br"},
		{"accept-encoding", "gzip, deflate, br, zstd"},
		{"accept-encoding", "gzip, deflate"},
		{"accept-encoding", "gzip"},
		{"accept", "*/*"},
		{"accept", "application/json"},
		{"accept", "application/json, text/plain, */*"},
		{"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
		{"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8"},
		{"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"},
		{"accept-language", "en-US,en;q=0.9"},
		{"accept-language", "en-US,en;q=0.5"},
		{"accept-language", "en-GB,en;q=0.9"},
		{"accept-language", "zh-CN,zh;q=0.9"},
		{"content-type", "application/json"},
		{"content-type", "application/json; charset=utf-8"},
		{"content-type", "application/json;charset=UTF-8"},
		{"content-type", "application/x-www-form-urlencoded"},
		{"content-type", "application/x-www-form-urlencoded; charset=UTF-8"},
		{"content-type", "text/plain;charset=UTF-8"},
		{"content-type", "text/plain; charset=utf-8"},

		{"", "{}"}, {"", "[]"}, {"", "*"},
	}
	plan := protocolColumn()
	b := &ProtocolLiterals{names: make(map[string]*ragel.ExactWords), columns: make([]ragel.ColumnFacts, len(seeds))}
	ids := make(map[string][]uint16)
	values := make(map[string][]string)
	for i, item := range seeds {
		c, ok := plan.ProjectColumn(ragel.FlowContent, []byte(item.val))
		if !ok || !c.Distribution.Complete {
			panic("unsupported protocol literal")
		}
		b.columns[i] = c
		ids[item.name] = append(ids[item.name], uint16(i+1))
		values[item.name] = append(values[item.name], item.val)
	}
	for name, words := range values {
		idx, err := ragel.CompileExactIDs(words, ids[name])
		if err != nil {
			panic(err)
		}
		b.names[name] = idx
	}
	return b
})
