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
var terminals = [...]string{
	"--s", "-co", "-en", "-no", "-ur", "-wi", "017", "0x6", "0x7",
	"0xa", "213", "285", "360", "_0x", "__b", "__c", "__d", "__e",
	"__g", "__i", "__m", "__p", "__r", "__s", "__t", "__v", "__w",
	"_me", "_ns", "_te", "_wi", "acu", "ads", "ahr", "all", "ama",
	"ant", "app", "ass", "att", "aut", "bai", "bce", "bin", "bit",
	"bur", "byt", "cal", "cen", "cer", "cha", "chi", "cla", "clo",
	"cms", "cob", "cod", "coh", "cra", "cre", "cyc", "dbm", "dee",
	"dif", "dir", "dis", "dns", "dow", "dro", "duc", "elb", "etc",
	"evi", "exf", "eyj", "fac", "fer", "fin", "fir", "fro", "gas",
	"get", "gob", "god", "goo", "gpt", "hak", "id_", "ifc", "inf",
	"int", "inv", "ip6", "ipc", "jai", "jdb", "jnd", "joi", "joo",
	"kno", "lin", "lip", "loc", "los", "med", "met", "mis", "mj1",
	"msh", "net", "new", "nex", "ngr", "nsl", "oai", "oas", "obj",
	"omg", "ope", "per", "pet", "pg_", "pin", "pow", "pro", "pws",
	"pyt", "qua", "reg", "ro0", "row", "run", "rus", "sel", "sem",
	"sla", "sp_", "sql", "ssl", "sta", "sys", "tel", "tem", "tes",
	"tim", "twi", "typ", "una", "upt", "utl", "ver", "web", "who",
	"wps", "x-i", "xml", "xp_", "xss", "yan", "yis", "you", "ywr",
}

// Alphabet returns a copy. Zero is reserved for delimiters.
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

func IdentifierTable() (out Trigrams) {
	code := Alphabet()
	for _, w := range terminals {
		a, b, c := code[w[0]], code[w[1]], code[w[2]]
		if len(w) != 3 || a == 0 || b == 0 || c == 0 {
			panic("invalid identifier terminal")
		}
		out[int(a)*IdentifierStride+int(b)] |= 1 << c
	}
	return
}

func WordPlan(t *Trigrams) *ragel.WordPlan {
	spec := ragel.WordSpec{Stride: IdentifierStride, Code: Alphabet(), Trigrams: [][]uint64{t[:]}}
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
