package fieldplan

import (
	"github.com/yaklang/minirehs/ragel"
	"regexp"
	"strings"
)

// EncodedPrefixes returns private copies in stable feature order.
func EncodedPrefixes() [19][]byte {
	return [...][]byte{
		[]byte("H4sI"),    // Gzip 0x1f 0x8b 0x08 (all FLG/MTIME/XFL variants)
		[]byte("rO0AB"),   // Java 0xac 0xed 0x00 0x05
		[]byte("clO0AB"),  // Prefixed Java stream
		[]byte("AAEAAAD"), // .NET BinaryFormatter
		[]byte("/wEP"),    // .NET ViewState LosFormatter
		[]byte("/wEW"),    // .NET ViewState variant
		[]byte("Y29z"),    // Pickle v0 "cos"
		[]byte("Y3Bv"),    // Pickle v0 "cposix"
		[]byte("Y3N1"),    // Pickle v0 "csubprocess"
		[]byte("Y2J1"),    // Pickle v0 "cbuiltins"
		[]byte("Y19f"),    // Pickle v0 "c__builtin__"
		[]byte("Y29w"),    // Pickle v0 "coperator"
		[]byte("Y3Vy"),    // Pickle v0 "curllib"
		[]byte("KGRw"),    // Pickle v0 "(dp"
		[]byte("KGxw"),    // Pickle v0 "(lp"
		[]byte("KGlv"),    // Pickle v0 "(io..."
		[]byte("HByb3Rv"), // CRS 944300 raw classdesc fragment ("...\x1cprototypeclonefactory")
		[]byte("aW52b2tlcnRyYW5zZm9ybWVy"),
		[]byte("Y19v"), // Pickle v0 "c_o..." ("c_operator", "c_os")
	}
}

type EncodedRange struct{ First, Second, Lo, Hi byte }

// Order matches the six dynamic bits following the fixed prefix bits.
func EncodedRanges() [6]EncodedRange {
	return [...]EncodedRange{
		{'g', 'A', 'E', 'X'}, {'B', 'A', 'g', 'j'}, {'e', 'A', 'E', 'H'},
		{'e', 'F', '4', '7'}, {'e', 'J', 'w', 'z'}, {'e', 'N', 'o', 'r'},
	}
}

// Section recognition is specific to the HTTP word alphabet. Separators
// outside a word already terminate all lookbehind. There is no need to
// retain text or to run independent prefix lookups on word slices.
func encodedStarts() *ragel.ASCIIClassifier {
	var fixed, dynamic []string
	for _, v := range EncodedPrefixes() {
		fixed = append(fixed, regexp.QuoteMeta(string(v)))
	}
	for _, v := range EncodedRanges() {
		dynamic = append(dynamic, string([]byte{v.First, v.Second, '[', v.Lo, '-', v.Hi, ']'}))
	}
	return CompileWireForms(strings.Join(fixed, "|"), strings.Join(dynamic, "|"))
}

var leadingEncoding = encodedStarts()

func EncodedStarts() *ragel.ASCIIClassifier { return leadingEncoding }

func encodedSections() *ragel.WordSections {
	p, err := ragel.CompileWordSections(ragel.WordSectionSpec{
		Forms:      EncodedStarts(),
		Separators: "_-", Guarded: 2, Window: 24,
		Context: [3]string{"ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789"},
	})
	if err != nil {
		panic(err)
	}
	return p
}
