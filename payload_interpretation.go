package secvec

import "github.com/yaklang/minirehs/ragel"

// PayloadInterpretationOptions returns the fixed observation profile for
// the whole-value interpretation export. All six alternatives share the
// original byte budget. A new profile is returned on every call.
func PayloadInterpretationOptions() ragel.SyntaxOptions {
	return ragel.SyntaxOptions{
		Languages: ragel.SyntaxAll, InnerLanguages: ragel.SyntaxAll,
		Sequence: true, Footprint: true, SQLRelations: true,
		MarkupRelations: true, HTMLAttributes: true, JavaScriptRelations: true,
		FieldAlternatives: ragel.AllFieldEncodings,
	}
}

// PayloadInterpretations holds one raw segment and all supported field
// readings in FieldEncoding order. It is suitable for a short, separately
// framed input. A document with multiple segments is never a single value.
type PayloadInterpretations [ragel.FieldHTMLReferences + 1]Interpretation

// Alternatives identifies whole-component hypotheses and the subset
// without a further supported decoding step. The raw input remains
// separate. Neither set asserts how an application interprets the bytes.
// A successfully decoded hypothesis may have limited syntax or source
// coverage. Check Complete on every participating view before using it.
func (p *PayloadInterpretations) Alternatives() (all, terminal ragel.FieldSet) {
	if p == nil {
		return 0, 0
	}
	raw := &p[ragel.FieldIdentity]
	if !raw.Complete() {
		return 0, 0
	}
	for mode := ragel.FieldPercent; mode <= ragel.FieldHTMLReferences; mode++ {
		v := &p[mode]
		if v.Encoding != mode || v.ErrorAt >= 0 || v.Vector[45] == 0 {
			continue
		}
		switch mode {
		case ragel.FieldPercent:
			if !raw.ComponentAlphabet || raw.Vector[14] == 0 {
				continue
			}
		case ragel.FieldForm:
			if all&(1<<ragel.FieldPercent) == 0 || raw.Vector[15] == 0 {
				continue
			}
		case ragel.FieldJSONString:
			if v.Changes == 0 || v.Vector[19] == 0 {
				continue
			}
		case ragel.FieldPercentBase64:
			if !v.TextBytes || p[ragel.FieldPercent].Track.Bytes < 8 {
				continue
			}
		case ragel.FieldDoublePercent:
			if all&(1<<ragel.FieldPercent) == 0 || v.Track.Bytes >= p[ragel.FieldPercent].Track.Bytes {
				continue
			}
		case ragel.FieldHTMLReferences:
			if v.Changes == 0 {
				continue
			}
		}
		all |= 1 << mode
	}
	terminal = all
	if all&(1<<ragel.FieldPercentBase64|1<<ragel.FieldDoublePercent) != 0 {
		terminal &^= 1 << ragel.FieldPercent
	}
	return all, terminal
}
