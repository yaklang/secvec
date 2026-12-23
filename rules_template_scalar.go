package secvec

import "github.com/yaklang/minirehs/ragel"

// A constant operation alone carries no template semantics. Match only
// corresponding delimiters on the same complete scalar. Never attach a
// suffix to a display placeholder, or borrow an opener from a document.
func templateBody(b []byte) (body []byte, ok bool) {
	if len(b) < 5 {
		return
	}
	n := len(b)
	switch string(b[:2]) {
	case "{{":
		if string(b[n-2:]) == "}}" {
			return trimScalar(b[2 : n-2]), true
		}
	case "${", "#{", "%{", "*{":
		if b[n-1] == '}' {
			return trimScalar(b[2 : n-1]), true
		}
	case "@(":
		if b[n-1] == ')' {
			return trimScalar(b[2 : n-1]), true
		}
	case "<%":
		if (b[2] == '=' || b[2] == '-') && string(b[n-2:]) == "%>" {
			return trimScalar(b[3 : n-2]), true
		}
	}
	return
}

func productOperand(b []byte, min int, quoted bool) bool {
	b = trimScalar(b)
	if quoted && len(b) >= 3 && (b[0] == '\'' || b[0] == '"') && b[len(b)-1] == b[0] {
		b = b[1 : len(b)-1]
	}
	return len(b) >= min && len(b) <= 10 && decimalWord(b)
}

func templateProduct(b []byte, min int) bool {
	left, right, found := takeOperand(b, '*')
	return found && (productOperand(left, min, false) && productOperand(right, min, min == 1) ||
		min == 1 && productOperand(left, min, true) && productOperand(right, min, false))
}

func templateScalarCandidate(ctx *ragel.ActionCtx) bool {
	if ctx.Track() == ragel.TrackBase64 {
		return false
	}
	b := ctx.TrackBytes()
	if len(b) < 5 || len(b) > maxNumericView {
		return false
	}
	b = trimScalar(b)
	if len(b) < 5 {
		return false
	}
	switch b[0] {
	case '{', '$', '#', '%', '*', '@', '<':
		return true
	}
	return b[0] >= 0x80
}

// Only a private, whole expression may use compatibility punctuation.
// A successful projection is positive evidence, never a data exception.
func scalarTemplateProduct(b []byte) (bool, bool) {
	if len(b) > maxNumericView {
		return false, false
	}
	b = trimScalar(b)
	if expr, ok := templateBody(b); ok && templateProduct(expr, 1) {
		return true, false
	}
	var tmp [maxNumericView]byte
	n := foldScalarSyntax(b, &tmp, false)
	if n == 0 {
		return false, false
	}
	expr, ok := templateBody(trimScalar(tmp[:n]))
	return ok && templateProduct(expr, 1), true
}

func (d *docContextTrackState) templateScalar(ctx *ragel.ActionCtx) {
	if !templateScalarCandidate(ctx) {
		return
	}
	if yes, converted := scalarTemplateProduct(ctx.TrackBytes()); yes {
		ctx.SetFlag(d.spec.flags.templateProduct)
		ctx.SetSlotMax(d.spec.slots.arithProbeScore, 90)
		if converted {
			ctx.SetFlag(d.spec.flags.templateFolded)
		}
	}
}

func templateProductTrack(sc *ragel.Scratch, f *payloadFlagIDs) (ragel.TrackKind, bool) {
	if sc.TrackHasFlag(ragel.TrackRaw, f.templateProduct) {
		if sc.TrackHasFlag(ragel.TrackRaw, f.templateFolded) {
			return ragel.TrackDecoded, true
		}
		return ragel.TrackRaw, true
	}
	if sc.Stats.HasDecoded && sc.TrackHasFlag(ragel.TrackDecoded, f.templateProduct) {
		return ragel.TrackDecoded, true
	}
	return 0, false
}
