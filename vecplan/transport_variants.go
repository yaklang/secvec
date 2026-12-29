//go:build minirehs_regions

package vecplan

import "github.com/yaklang/minirehs/ragel"

// CompileVariants declares the languages, budgets and interpretation of
// the two literal dictionaries on alternate transport spellings.
func (s TransportSignals) CompileVariants(form, literal *ragel.PercentPlan, escape *ragel.EscapePlan, formOnly, literalOnly uint64, limits [ragel.MaxFieldRoles]int) *ragel.VariantPlan {
	dfa := func(expr string) *ragel.ASCIIClassifier {
		p, err := ragel.CompileASCIIClassifier([]string{expr}, 512)
		if err != nil {
			panic(err)
		}
		return p
	}
	var ident [4]uint64
	for _, b := range []byte("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-") {
		ident[b>>6] |= 1 << (b & 63)
	}
	const ws = "[ \\t\\r\\n\\v\\f]*"
	p, err := ragel.CompileVariantPlan(ragel.VariantSpec{
		SourceLimit: limits, FormOnly: formOnly, LiteralOnly: literalOnly, FoldTriggers: [4]uint64{1 << 8},
		Base: s.Base, Extra: s.Nested, Form: form, Literal: literal, Fold: PlainFold(), Escape: escape,
		Search: dfa("[\\x00-\\x7f]*[0-9'\")][ \\t]*(?i:or|and|xor)[ \\t(]*[0-9]+[ \\t]*[=<>!][=>]?[ \\t]*[0-9]+"),
		First:  dfa(ws + "[0-9]+ *[-*/+] *[0-9]+" + ws), Start: [2]byte{'{', '{'}, End: [2]byte{'}', '}'},
		Ident: ident, Quote: '"', OptionalLead: '/', MinPrefix: 64, MinWidth: 256, Window: 4096, Tail: 8192, Limit: 24576,
		MinPattern: 7, SearchLimit: 512, FirstLimit: 256, Rewrite: 2048,
		Radix: 6144, InnerRadix: 2048, MinQuoted: 12, MaxQuoted: 512, MinPrintable: 85,
	})
	if err != nil {
		panic(err)
	}
	return p
}
