// Package fieldplan declares the vocabularies and subscriptions consumed
// by Minirehs. It has no dependency on the SecVec detector or rule engine.
package fieldplan

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
)

const IdentifierStride = 39

type Trigrams [IdentifierStride * IdentifierStride]uint64

const (
	HasLetter = 1 << iota
	NonAlpha
)

// The scalar exclusion vocabulary is an explicit projection of the
// established lexical declarations. Changes to full grammar productions
// have no side effects on scalar admission. Each terminal names three
// alphabet codes. This is not the literal vocabulary for full scans.
// Each row names a conservative lower bound for the size of an
// all-letter spelling that can satisfy a terminal. Round down to the
// nearest bucket. Unconstrained or reserved triggers stay in the first
// row. A required non-letter makes a pattern unreachable within the
// short all-letter domain (the last row). The union remains the full
// identifier vocabulary for general input.
var identifierLanes = [...]struct {
	minimum  int
	prefixes []string
}{
	{3, []string{
		"_0x", "__e", "__v", "__w", "cod", "eyj", "gas", "ro0", "web",
		"ywr",
	}},
	{4, []string{
		"bce", "evi", "jnd", "oas", "pws",
	}},
	{5, []string{
		"msh", "ngr", "una",
	}},
	{6, []string{
		"cms", "cyc", "dns", "gpt", "joi", "lip", "omg", "pyt", "row",
		"sel", "sql", "who", "wps", "you",
	}},
	{7, []string{
		"app", "bin", "dif", "god", "net", "nex", "ope", "pin", "ssl",
		"tes",
	}},
	{8, []string{
		"acu", "ahr", "ama", "ass", "att", "aut", "bai", "bit", "bur",
		"byt", "cer", "cla", "cra", "dee", "dir", "dis", "dro", "duc",
		"exf", "fer", "fin", "fir", "gob", "goo", "hak", "ifc", "ipc",
		"jai", "joo", "lin", "loc", "met", "nsl", "pet", "pow", "qua",
		"rus", "sem", "sla", "sta", "sys", "tel", "tim", "twi", "upt",
		"ver", "xss", "yan", "yis",
	}},
	{12, []string{
		"all", "cen", "cob", "dow", "fac", "fro", "get", "int", "inv",
		"jdb", "los", "obj", "per", "pro", "tem", "typ", "xml",
	}},
	{24, []string{
		"--s", "-co", "-en", "-no", "-ur", "-wi", "017", "0x6", "0x7",
		"0xa", "213", "285", "360", "__b", "__c", "__d", "__g", "__i",
		"__m", "__p", "__r", "__s", "__t", "_me", "_ns", "_te", "_wi",
		"ads", "ant", "cal", "cha", "chi", "clo", "coh", "cre", "dbm",
		"elb", "etc", "id_", "inf", "ip6", "kno", "med", "mis", "mj1",
		"new", "oai", "pg_", "reg", "run", "sp_", "utl", "x-i", "xp_",
	}},
}
var terminals = func() (all []string) {
	for _, lane := range identifierLanes {
		all = append(all, lane.prefixes...)
	}
	return
}()

func Alphabet() (code [256]uint8) {
	for i := range code {
		b := byte(i)
		switch {
		case b >= 'a' && b <= 'z':
			code[i] = b - 'a' + 1
		case b >= 'A' && b <= 'Z':
			code[i] = b - 'A' + 1
		case b >= '0' && b <= '9':
			code[i] = 27 + (b - '0')
		case b == '_':
			code[i] = 37
		case b == '-':
			code[i] = 38
		}
	}
	return
}

func IdentifierTable() Trigrams { return identifierTable(terminals) }

func identifierTable(prefixes []string) (out Trigrams) {
	code := Alphabet()
	for _, w := range prefixes {
		a, b, c := code[w[0]], code[w[1]], code[w[2]]
		if len(w) != 3 || a == 0 || b == 0 || c == 0 {
			panic("invalid identifier terminal")
		}
		out[int(a)*IdentifierStride+int(b)] |= 1 << c
	}
	return
}

func WordPlan(t *Trigrams) *ragel.WordPlan { return compileWordPlan([][]uint64{t[:]}) }

func compileWordPlan(rows [][]uint64) *ragel.WordPlan {
	spec := ragel.WordSpec{FollowedBy: [4]uint64{1 << '('}, Stride: IdentifierStride, Code: Alphabet(), Trigrams: rows}
	for c, id := range spec.Code {
		if id > 0 && id <= 26 {
			spec.Tags[c] = HasLetter
		} else {
			spec.Tags[c] = NonAlpha
		}
	}
	p, err := ragel.CompileWordPlan(spec)
	if err != nil {
		panic(err)
	}
	return p
}

var identifiers = sync.OnceValue(func() *ragel.WordPlan {
	table := IdentifierTable()
	return WordPlan(&table)
})

func Identifiers() *ragel.WordPlan { return identifiers() }

// Text projections can discharge an impossible prefix at commit. The
// eight masks share one transition, without a second search or buffer.
var textIdentifiers = sync.OnceValue(func() *ragel.WordPlan {
	var lanes [len(identifierLanes)][]uint64
	for i, group := range identifierLanes {
		table := identifierTable(group.prefixes)
		lanes[i] = table[:]
	}
	return compileWordPlan(lanes[:])
})

var alphaMask = func() (mask [24]uint8) {
	for n := range mask {
		for i, row := range identifierLanes {
			if n >= row.minimum {
				mask[n] |= 1 << i
			}
		}
	}
	return
}()

// AlphaMask returns the per-width identifier trigger relevance mask.
func AlphaMask() [24]uint8 { return alphaMask }

// RelevantHits is valid only for the whole-field word from TextBinding.
// Other alphabets and longer words retain every original trigger.
func RelevantHits(hits uint8, n int) uint8 {
	if uint(n) >= uint(len(alphaMask)) {
		return hits
	}
	return hits & alphaMask[n]
}
