package secvec

// The byte budget of a model segment isn't a lexical boundary. Keep the
// offset of the first interruption in a long, unbroken argument. Only an
// explicitly terminated predicate or a closed launch can complete it.
// Do not trim a repeated suffix: it might be part of the last word.
func fieldInterruption(raw []byte) (proof scalarProof, start, end int) {
	i, padded := fieldPrefix(raw)
	if i == 0 {
		return
	}
	if padded && (raw[i] == '\r' || raw[i] == '\n') {
		// Line breaks cannot tie a label to a short operation. A
		// complete pipeline following blank padding stands by itself.
		j := i
		for j < len(raw) && trimWSLUT[raw[j]] {
			j++
		}
		if j < len(raw) && raw[j] == ';' && transferReceiver(raw[j:]) {
			return scalarProof{ClassCMDi, "command_tail"}, j, len(raw)
		}
		return
	}
	return interruptAt(raw, i, padded)
}

func fieldPrefix(raw []byte) (int, bool) {
	if len(raw) < 256 || len(raw) > 1<<20 || !isASCIIAlphaByte(raw[0]) {
		return 0, false
	}
	i, run, longest := 1, 1, 1
	for i < len(raw) && sqlNameByte(raw[i]) {
		if raw[i] == raw[i-1] {
			run++
			longest = max(longest, run)
		} else {
			run = 1
		}
		i++
	}
	if i < 128 || i >= len(raw) {
		return 0, false
	}
	return i, longest >= 128
}

func interruptAt(raw []byte, i int, padded bool) (proof scalarProof, start, end int) {
	if padded && (raw[i] == ' ' || raw[i] == '\t') {
		for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i == len(raw) || raw[i] != '\'' && raw[i] != '"' {
			return
		}
	}
	switch raw[i] {
	case ';', '|', '&':
		// A short trailing column like "id" is ambiguous after an
		// ordinary identifier. Require an actual padding run.
		if padded && interruptedOperation(raw[i:]) || transferReceiver(raw[i:]) {
			return scalarProof{ClassCMDi, "command_tail"}, i, len(raw)
		}
	case '{', '$', '<', '#':
		if padded && len(raw)-i <= maxProofBytes {
			if role, _ := scalarTemplate(raw[i:]); role != "" {
				return scalarProof{ClassSSTI, role}, i, len(raw)
			}
		}
	case '\'', '"':
		// Keep comment syntax and require a closed right operand. The
		// rest of this physical line is inert only after the delimiter.
		b := raw[i:]
		for j := 1; j+2 < len(b) && j < maxNumericView; j++ {
			if b[j] == '\n' || b[j] == '\r' || b[j] == 0 {
				return
			}
			if b[j] != '-' || b[j+1] != '-' || b[j+2] != ' ' && b[j+2] != '\t' {
				continue
			}
			head := trimScalar(b[:j])
			if len(head) < 6 || !secVecSQLExprPlan.MatchInterruptedSQL(b[:j+2]) {
				return
			}
			if head[len(head)-1] != b[0] {
				// A string example can end at the surrounding quote.
				// This branch requires two complete decimal operands.
				s := sqlScalarReader{p: head[1:]}
				if !(s.take("or") || s.take("and") || s.take("xor")) || !s.ordinal() || !s.comparison() || !s.ordinal() || len(s.p) > 0 {
					return
				}
			}
			for _, c := range b[j+2:] {
				if !sqlNameByte(c) && c != ' ' && c != '\t' {
					return
				}
			}
			return scalarProof{ClassSQLi, "quoted_predicate"}, i, i + j + 2
		}
	}
	return
}

func interruptedFieldMask(mask *[4]uint64) bool {
	return mask[0]&(1<<';'|1<<'&'|1<<'\''|1<<'"'|1<<'$'|1<<'<'|1<<'#') != 0 || mask[1]&(1<<('|'&63)|1<<('{'&63)) != 0
}

// Index and prediction refer to the segment with the opening delimiter.
// The localized range is in the contiguous input, never a concatenation
// of segment-local normalization tracks.
func (s *payloadStream) fieldWitness(r *PayloadDetection) bool {
	if r.Prediction.AllowlistVetoed || s.sum.inCodeFence || s.sum.benignSerialized ||
		s.ws.sc.Stats.HasFences || s.ws.sc.Stats.NullBytes != 0 {
		return false
	}
	p, from, to := fieldInterruption(s.raw)
	if p.family == "" || from < s.sum.span.Start || from >= s.sum.span.End {
		return false
	}
	r.Alert, r.Review, r.Family, r.Risk, r.Source = true, false, p.family, 1, PayloadFromBehavior
	r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteStart: from, ByteEnd: to, DominantChain: p.chain}
	return true
}
