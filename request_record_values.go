package secvec

import "github.com/yaklang/minirehs/ragel"

var requestArgumentPlan = func() *ragel.RequestFormPlan {
	p, err := ragel.CompileRequestFormPlan(formFields, formContainerPlan, 32)
	if err != nil {
		panic(err)
	}
	return p
}()

var requestHexPlan = func() *ragel.EscapePlan {
	p, err := ragel.CompileEscapePlan(ragel.EscapeOptions{Hex8: "xX", Hex16: "uU", ByteOnly: true, KeepUnknown: true})
	if err != nil {
		panic(err)
	}
	return p
}()

var (
	requestDirectoryText = ragel.CompilePercentPlan(ragel.PercentOptions{
		AllowMalformed: true, Reject: [4]uint64{0xffffffff, 1 << 63, ^uint64(0), ^uint64(0)},
	})
	requestWithoutZero = ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: true, Reject: percentControls})
)

// A reader owns exactly one query or form. Only Next can advance across
// a separator. Retire every projection before lending storage to the next key.
func recordPairs(query []byte, off int) (out recordMatch) {
	var r ragel.RequestFormReader
	var data [3 * maxNumericView]byte
	var origins [3 * maxNumericView]uint16
	if r.Reset(requestArgumentPlan, 0, data[:], origins[:]) != nil {
		return
	}
	for pos := 0; !r.Done(); {
		var e ragel.RequestPair
		n, ok, err := r.Next(query[pos:], true, &e)
		if err != nil || !ok {
			break
		}
		pos += n
		if e.Equal <= e.Start || e.Equal-e.Start > 80 || e.End-e.Equal-1 < 4 || e.End-e.Equal-1 > len(data) {
			continue
		}
		raw := query[e.Equal+1 : e.End]
		mask := requestScalarMask(e.Value.RawMask)
		arg := requestArgument{raw: raw, mask: &mask}
		if p, decoded := arg.proof(query[e.Start:e.Equal], &e.Value); p.family != "" {
			return recordMatch{p, off + e.Equal + 1, off + e.End, decoded}
		}
	}
	return
}

// Scalar gates use the folded alphabet of computeBytePresenceMask.
// Project the exact transport mask without a second walk over the bytes.
func requestScalarMask(mask [4]uint64) [4]uint64 {
	const upper uint64 = (1<<26 - 1) << ('A' - 64)
	mask[1] = mask[1]&^upper | (mask[1]&upper)<<32
	return mask
}

type requestArgument struct {
	raw        []byte
	mask       *[4]uint64
	checkedRaw bool
}

// Rejected strict text may still have a usable compatibility spelling.
// Each spelling consumes the octets and provenance of this same layer.
func (a *requestArgument) alternate(key []byte, v *ragel.RequestValue) (scalarProof, bool) {
	var buf [maxNumericView]byte
	if len(a.raw) >= 9 && len(a.raw) <= 256 {
		if c, ok := v.WithoutNUL(buf[:], requestDirectoryText, true); ok && directoryRecordFilter(c) {
			return scalarProof{ClassNoSQLiLDAPi, "directory_nul_filter"}, true
		}
	}
	if p := uploadFilenameProof(a.raw, false); p.family != "" {
		return p, true
	}
	if len(a.raw) >= 12 {
		if c, ok := v.WithoutNUL(buf[:], requestWithoutZero, false); ok && len(c) >= 8 && transportedSQL(c, true) {
			return scalarProof{ClassSQLi, "nul_split_sql"}, true
		}
	}
	if len(a.raw) >= 8 {
		if c, ok := v.LegacyASCII(buf[:]); ok && len(c) >= 4 {
			if p, _ := a.eval(key, c, true, nil, nil); p.family != "" {
				return p, true
			}
		}
	}
	if p := a.unicode(key, v); p.family != "" {
		return p, true
	}
	return scalarProof{}, false
}

func (a *requestArgument) unicode(key []byte, v *ragel.RequestValue) scalarProof {
	var scratch [maxNumericView]byte
	if b, ok := v.UnicodeASCII(scratch[:]); ok && len(b) >= 4 {
		if p, _ := a.eval(key, b, true, nil, nil); p.family != "" {
			return p
		}
		if iisActiveTagElement(b) {
			return scalarProof{ClassXSS, "encoded_markup"}
		}
	}
	return scalarProof{}
}

func (a *requestArgument) proof(key []byte, v *ragel.RequestValue) (scalarProof, bool) {
	b, mask, ok := v.Text(formTextPlan)
	if !ok || len(b) > maxNumericView {
		return a.alternate(key, v)
	}
	// The template check and later scalar check consume the same hex
	// projection, in their original priority order.
	var ubuf [maxNumericView]byte
	hex := b
	var hexMask [4]uint64
	if maskHas(&mask, '\\') {
		if folded, _, ok := requestHexPlan.Decode(ubuf[:0], b, &hexMask); ok {
			hex = folded
			hexMask = requestScalarMask(hexMask)
		}
	}
	mask = requestScalarMask(mask)
	if p, dec := a.eval(key, b, v.Changed(), &mask, hex); p.family != "" {
		return p, dec
	}
	cur, m := b, mask
	var nested [2][maxNumericView]byte
	var origins [maxNumericView]uint16
	for pass := 0; pass < len(nested) && maskHas(&m, '%'); pass++ {
		layer := requestArgumentPlan.Value(cur, nested[pass][:], origins[:])
		if p := a.unicode(key, &layer); p.family != "" {
			return p, true
		}
		next, nextMask, ok := layer.Text(formTextPlan)
		if !ok || len(next) >= len(cur) {
			break
		}
		cur, m = next, requestScalarMask(nextMask)
		if p, _ := a.eval(key, cur, true, &m, nil); p.family != "" {
			return p, true
		}
		if eq := layer.Equal; eq >= 1 && eq <= 24 && eq+4 < len(cur) && layer.Identifier {
			if p, _ := a.eval(cur[:eq], cur[eq+1:], true, nil, nil); p.family != "" {
				return p, true
			}
		}
	}
	if len(hex) >= 4 && len(hex) < len(b) {
		if p, _ := a.eval(key, hex, true, &hexMask, nil); p.family != "" {
			return p, true
		}
	}
	if maskHas(&mask, '&') && maskHas(&mask, ';') {
		cur = b
		for i := range nested {
			n, changed := ragel.FoldRequestEntities(cur, nested[i][:])
			if !changed || n < 4 {
				break
			}
			cur = nested[i][:n]
			if p, _ := a.eval(key, cur, true, nil, nil); p.family != "" {
				return p, true
			}
		}
	}
	return scalarProof{}, false
}

func (a *requestArgument) eval(key, b []byte, changed bool, mask *[4]uint64, hex []byte) (scalarProof, bool) {
	if headerTransition(b) {
		return scalarProof{ClassCRLF, "scalar_header_transition"}, changed
	}
	if cp := encodedCRLFTracks(a.raw, b, false, a.mask, mask); cp.family != "" {
		return cp, true
	}
	full := b
	b = trimScalar(full)
	if len(b) != len(full) {
		mask = nil
	}
	if len(b) < 4 {
		return scalarProof{}, false
	}
	if role := assembledProgram(b); role != "" {
		return scalarProof{ClassCMDi, role}, changed
	}
	if role, folded := scalarTemplate(b); role != "" {
		return scalarProof{ClassSSTI, role}, changed || folded
	}
	if hex != nil && len(hex) < len(full) {
		// Only strip literal padding, not whitespace produced by the fold.
		left := len(full) - len(trimLeftWS(full))
		right := len(full) - left - len(b)
		if role, _ := scalarTemplate(hex[left : len(hex)-right]); role != "" {
			return scalarProof{ClassSSTI, role}, true
		}
	} else if hex == nil && len(b) <= maxNumericView && findByte(b, '\\') >= 0 {
		var buf [maxNumericView]byte
		if folded, _, ok := requestHexPlan.Decode(buf[:0], b, nil); ok && len(folded) < len(b) {
			if role, _ := scalarTemplate(folded); role != "" {
				return scalarProof{ClassSSTI, role}, true
			}
		}
	}
	if p, decoded := recordPredicate(b, changed); p.family != "" {
		return p, decoded
	}
	if p := foldedScalarProof(b); p.family != "" {
		return p, true
	}
	// Folding can be a no-op. Keep the original scalar too, including
	// separators that only have a role between typed operands. These
	// reducers inspect one value and never re-enter the record reader.
	if encodedBrowserDocument(b, false) {
		return scalarProof{ClassXSS, "encoded_document"}, true
	}
	if completeLaunchBytes(b) {
		return scalarProof{ClassCMDi, "inline_process"}, changed
	}
	if mask == nil {
		m := computeBytePresenceMask(b)
		mask = &m
	}
	if p := proveScalarMasked(b, mask); p.family != "" {
		return p, changed
	}
	if !a.checkedRaw {
		a.checkedRaw = true
		if p := hppScalarProof(a.raw); p.family != "" {
			return p, true
		}
	}
	use := navigationDestination
	if len(key) > 0 && !routingKey(key) && (eqFoldASCII(key, "url") || eqFoldASCII(key, "uri") ||
		eqFoldASCII(key, "src") || eqFoldASCII(key, "endpoint") || eqFoldASCII(key, "webhook") ||
		eqFoldASCII(key, "proxy") || eqFoldASCII(key, "fetch")) {
		use = fetchDestination
	}
	if p := destinationProof(b, use, nil); p.family != "" {
		return p, changed
	}
	if sliceHasPrefixASCII(b, "javascript:") {
		inner := trimScalar(b[11:])
		if encodedBrowserDocument(inner, false) || browserScalar(b) != "" {
			return scalarProof{ClassXSS, "script_destination"}, changed
		}
	}
	if p := concealedEndpoint(b); p.family != "" {
		return p, true
	}
	if len(b) >= 5 && b[0] == '<' && (inlineBrowserAction(b) || browserScalar(b) != "") {
		return scalarProof{ClassXSS, "active_markup_region"}, changed
	}
	return scalarProof{}, false
}

func directoryRecordFilter(c []byte) bool {
	if findByte(c, '*') < 0 {
		return false
	}
	if directoryEscapedFilter(c, true) {
		return true
	}
	if i := findByte(c, '('); i > 0 {
		for _, ch := range c[:i] {
			if !sqlNameByte(ch) && ch != '-' && ch != '.' {
				return false
			}
		}
		return directoryEscapedFilter(c[i:], true)
	}
	return false
}
