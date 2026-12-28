package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// A constant operation alone carries no template semantics. Match only
// corresponding delimiters on the same complete scalar. Never attach a
// suffix to a display placeholder, or borrow an opener from a document.
type templateFrameKind uint8

const (
	tmplFrameExpr templateFrameKind = iota
	tmplFrameDoubleBrace
	tmplFrameStmtTag
	tmplFrameAngleAssign
)

func templateBodyKind(b []byte, converted bool) (body []byte, kind templateFrameKind, ok bool) {
	if len(b) < 5 {
		return
	}
	// Thymeleaf expression preprocessing wrapper: __${...}__ / __*{...}__ / __@{...}__
	if len(b) >= 9 && b[0] == '_' && b[1] == '_' && b[len(b)-2] == '_' && b[len(b)-1] == '_' {
		inner := trimScalar(b[2 : len(b)-2])
		if len(inner) >= 5 && (inner[0] == '$' || inner[0] == '*' || inner[0] == '@') && inner[1] == '{' && inner[len(inner)-1] == '}' {
			return trimScalar(inner[2 : len(inner)-1]), tmplFrameExpr, true
		}
	}
	n := len(b)
	switch string(b[:2]) {
	case "{{":
		if string(b[n-2:]) == "}}" {
			return trimScalar(b[2 : n-2]), tmplFrameDoubleBrace, true
		}
	case "${", "#{", "%{", "*{", "@{":
		if b[n-1] == '}' {
			return trimScalar(b[2 : n-1]), tmplFrameExpr, true
		}
	case "D{":
		if converted && b[n-1] == '}' {
			return trimScalar(b[2 : n-1]), tmplFrameExpr, true
		}
	case "{%":
		if converted && n >= 10 && sliceHasPrefixASCII(b, "{%25") && sliceHasSuffixASCII(b, "%25}") {
			inner := trimScalar(b[4 : n-4])
			if otIndexAt(inner, "%25}") < 0 {
				return inner, tmplFrameStmtTag, true
			}
			return
		}
		if string(b[n-2:]) == "%}" {
			inner := trimScalar(b[2 : n-2])
			if otIndexAt(inner, "%}") < 0 {
				return inner, tmplFrameStmtTag, true
			}
		}
	case "@(":
		if b[n-1] == ')' {
			return trimScalar(b[2 : n-1]), tmplFrameExpr, true
		}
	case "<%":
		if string(b[n-2:]) == "%>" {
			if b[2] == '=' || b[2] == '-' {
				return trimScalar(b[3 : n-2]), tmplFrameExpr, true
			}
			return trimScalar(b[2 : n-2]), tmplFrameStmtTag, true
		}
	case "<#":
		if b[n-1] == '>' && sliceHasPrefixASCII(b, "<#assign") && n > 9 && trimWSLUT[b[8]] && findByte(b[2:n-1], '>') < 0 {
			return trimScalar(b[8 : n-1]), tmplFrameAngleAssign, true
		}
	}
	return
}

func productOperand(b []byte, min int, quoted bool) bool {
	b = trimScalar(b)
	if quoted && len(b) >= 3 && (b[0] == '\'' || b[0] == '"') && b[len(b)-1] == b[0] {
		b = b[1 : len(b)-1]
	}
	return len(b) >= min && len(b) <= 10 && fieldplan.TokenUnit(b).HasAny(fieldplan.UnitDecimal)
}

func templateProduct(b []byte, min int) bool {
	b = trimScalar(b)
	// Unwrap single outer grouping `(a*b)` or nested `${a*b}` or `print(a*b)`
	if len(b) >= 5 && b[0] == '(' && b[len(b)-1] == ')' {
		b = trimScalar(b[1 : len(b)-1])
	} else if len(b) >= 6 && (b[0] == '$' || b[0] == '#') && b[1] == '{' && b[len(b)-1] == '}' {
		b = trimScalar(b[2 : len(b)-1])
	} else if len(b) >= 9 && sliceHasPrefixASCII(b, "print(") && b[len(b)-1] == ')' {
		b = trimScalar(b[6 : len(b)-1])
	}
	left, right, found := takeOperand(b, '*')
	return found && (productOperand(left, min, false) && productOperand(right, min, min == 1) ||
		min == 1 && productOperand(left, min, true) && productOperand(right, min, false))
}

func hasFoldableTemplateByte(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 || c == '\r' {
			return true
		}
	}
	return false
}

func templateScalarCandidate(ctx *ragel.ActionCtx) bool {
	tr := ctx.Track()
	if tr == ragel.TrackBase64 {
		return false
	}
	b := ctx.TrackBytes()
	if len(b) < 5 || len(b) > maxNumericView {
		return false
	}
	st := ctx.Stats()
	m := &st.RawByteMask
	if tr == ragel.TrackDecoded {
		m = &st.NormByteMask
	}
	b = trimScalar(b)
	n := len(b)
	if n < 5 {
		return false
	}
	if (m[2]|m[3]) != 0 || m[0]&(1<<'\r') != 0 {
		switch b[0] {
		case '{', '$', '#', '%', '*', '@', '<', '_':
			return true
		}
		return b[0] >= 0x80
	}
	last := b[n-1]
	switch b[0] {
	case '{':
		return (b[1] == '{' || b[1] == '%') && last == '}'
	case '$', '#', '%', '*':
		return b[1] == '{' && last == '}'
	case '@':
		return b[1] == '{' && last == '}' || b[1] == '(' && last == ')'
	case '<':
		return (b[1] == '%' || b[1] == '#') && last == '>'
	case '_':
		return n >= 9 && b[1] == '_' && b[n-2] == '_' && last == '_'
	}
	return false
}

// Only a private, whole expression may use compatibility punctuation.
// A successful projection is positive evidence, never a data exception.
func scalarTemplate(b []byte) (string, bool) {
	if len(b) > maxNumericView {
		return "", false
	}
	b = trimScalar(b)
	if len(b) < 5 {
		return "", false
	}
	if b[0] < 0x80 {
		switch b[0] {
		case '{', '$', '#', '%', '*', '@', '<', '_', 'D':
		default:
			return "", false
		}
	}
	if role := templateOperationKind(b, false); role != "" {
		return role, false
	}
	if !hasFoldableTemplateByte(b) {
		return "", false
	}
	var tmp [maxNumericView]byte
	n := foldScalarSyntax(b, &tmp, false)
	if n == 0 {
		return "", false
	}
	return templateOperationKind(trimScalar(tmp[:n]), true), true
}

func templateOperation(b []byte) string {
	return templateOperationKind(b, false)
}

func templateOperationKind(b []byte, converted bool) string {
	// Thymeleaf __${...}__ preprocessor framing is itself active server-side template preprocessing
	isPreproc := len(b) >= 9 && b[0] == '_' && b[1] == '_' && b[len(b)-2] == '_' && b[len(b)-1] == '_'
	expr, kind, ok := templateBodyKind(b, converted)
	if !ok {
		return ""
	}
	if kind == tmplFrameAngleAssign {
		// Standalone `<#assign var = expr>` with zero trailing output/template text
		if lhs, rhs, eq := takeOperand(expr, '='); eq {
			lhs = trimScalar(lhs)
			rhs = trimScalar(rhs)
			if converted && (templateProduct(rhs, 1) || len(rhs) >= 5 && (rhs[0] == '"' || rhs[0] == '\'') && rhs[len(rhs)-1] == rhs[0] && templateProduct(rhs[1:len(rhs)-1], 1)) {
				return "template_arithmetic"
			}
			if templateRuntimeKind(rhs, false, converted) || (fieldplan.TokenUnit(lhs).HasAny(fieldplan.UnitNativeName) && len(rhs) >= 1) {
				return "template_runtime"
			}
		}
		return ""
	}
	if templateProduct(expr, 1) {
		return "template_arithmetic"
	}
	if isPreproc && len(expr) >= 1 {
		p := browserCode{b: expr}
		if p.lex() && p.n >= 1 {
			return "template_runtime"
		}
	}
	if kind == tmplFrameStmtTag {
		if templateStatementTag(expr, converted) {
			return "template_runtime"
		}
		return ""
	}
	if templateRuntimeKind(expr, kind == tmplFrameDoubleBrace, converted) {
		return "template_runtime"
	}
	return ""
}

func (d *docContextTrackState) templateScalar(ctx *ragel.ActionCtx) {
	if !templateScalarCandidate(ctx) {
		return
	}
	role, converted := scalarTemplate(ctx.TrackBytes())
	switch role {
	case "template_arithmetic":
		ctx.SetFlag(d.spec.flags.templateProduct)
		ctx.SetSlotMax(d.spec.slots.arithProbeScore, 90)
	case "template_runtime":
		ctx.SetFlag(d.spec.flags.templateRuntime)
	default:
		return
	}
	if converted {
		ctx.SetFlag(d.spec.flags.templateFolded)
	}
}

func templateOperationTrack(sc *ragel.Scratch, f *payloadFlagIDs) (ragel.TrackKind, string) {
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !sc.Stats.HasDecoded {
			break
		}
		role := ""
		switch {
		case sc.TrackHasFlag(tr, f.templateProduct):
			role = "template_arithmetic"
		case sc.TrackHasFlag(tr, f.templateRuntime):
			role = "template_runtime"
		default:
			continue
		}
		if sc.TrackHasFlag(tr, f.templateFolded) {
			return ragel.TrackDecoded, role
		}
		return tr, role
	}
	return 0, ""
}

func templateOperationTrackFacts(acts ragel.ActionFacts, st *ragel.StreamStats, f *payloadFlagIDs) (ragel.TrackKind, string) {
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !st.HasDecoded {
			break
		}
		role := ""
		switch {
		case acts.Flag(tr, f.templateProduct):
			role = "template_arithmetic"
		case acts.Flag(tr, f.templateRuntime):
			role = "template_runtime"
		default:
			continue
		}
		if acts.Flag(tr, f.templateFolded) {
			return ragel.TrackDecoded, role
		}
		return tr, role
	}
	return 0, ""
}
