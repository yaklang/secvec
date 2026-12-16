package secvec

import "github.com/yaklang/minirehs/ragel"

type bindingRegisters struct{ start, end ragel.RegID }

// A binary signature in a variable, a digest, or a programming example
// is not a witness. Start only at a known consumer. Keep the entire
// path from consumer to typed data on one track, in one expression.
// Prefix acceptance proves the header, not that the object is complete.
func (m *docContextModule) binaryBindings(b *ragel.Builder) {
	bind := func(name, prefix, expr string) bindingRegisters {
		r := bindingRegisters{b.Reg(name + "_start"), b.Reg(name + "_end")}
		id, err := b.DefineASCIIPrefixDFA(name, false, expr, 256, ragel.EffectAction(func(c *ragel.ActionCtx) {
			if !c.InCodeFence() && c.RawEnd() > int(c.Reg(r.start)) && c.RawEnd()-int(c.Reg(r.start)) <= 512 {
				c.SetReg(r.end, int32(c.RawEnd()))
			}
		}))
		if err != nil {
			panic(name + ": " + err.Error())
		}
		// The inline decoder folds ASCII case on the normalized track.
		b.OnMatch(b.LitI(prefix), func(c *ragel.ActionCtx) {
			p := c.PrevByte()
			if c.Reg(r.end) != 0 || c.InCodeFence() || isASCIIAlphaByte(p) || jsonDigit(p) || p == '_' || p == '$' {
				return
			}
			c.SetReg(r.start, int32(c.RawStart()))
			c.RestartDFA(id)
		})
		return r
	}
	const (
		ws    = `[ \t]*`
		ident = `[a-zA-Z_$][a-zA-Z_$0-9]*`
		dot   = `(?:\.` + ident + `)`
		ref   = ident + dot + `+`
		set   = ws + ident + ws + "=" + ws
		rhs   = `(?:` + ident + dot + `*|[0-9]+\.class)`
		// A positive two-byte count, with a separate low nibble to
		// exclude a one-entry pool (entry zero is reserved).
		multi = `00[1-9a-f][0-9a-f]|0[1-9a-f][0-9a-f]{2}|[1-9a-f][0-9a-f]{3}`
		// JVMS 4.1 and 4.4. Check the version, a nonempty pool and
		// the first constant tag, not just four magic bytes.
		class = `(?i:cafebabe[0-9a-f]{4}00(?:2[d-f]|[3-9a-f][0-9a-f])(?:000[2-9a-f]|` + multi + `)(?:0[13456789a-cf]|1[0-4]))`
		// Serialization protocol 6.4.2. Require a new object, a class
		// descriptor and a nonempty name in the typed map value.
		obj = `(?i:HexAsciiSerializedMap:aced00057372(?:000[1-9a-f]|` + multi + `))`
	)
	m.spec.regs.classHeader = bind("reflection_class_header", "class.forName(",
		ws+`(?:'`+ref+`'|"`+ref+`")`+ws+`\)`+ws+`;(?:`+set+rhs+ws+`;)*`+set+`['"]`+class)
	m.spec.regs.streamHeader = bind("typed_stream_header", "com.mchange.v2.c3p0.",
		ident+dot+`*`+ws+`=`+ws+`\{`+ws+`"`+ident+`"`+ws+`:`+ws+`"`+obj)
}

func (s *payloadStream) binaryWitness(r *PayloadDetection) bool {
	const hints = 1<<(DimPrimTemplateExpr-24) | 1<<(DimPrimDeserMagic-24) | 1<<(Dim2xSubDeserJavaJSON-24) | 1<<(Dim2xSubSSTIEngine-24)
	if s.pre.active&hints == 0 || r.Alert || r.Prediction.AllowlistVetoed || s.sum.inCodeFence || len(s.bytes) != len(s.raw) {
		return false
	}
	sc, e := s.ws.sc, s.engine
	if sc.Stats.HasFences || !sc.Stats.ValidUTF8 || sc.Stats.NullBytes != 0 {
		return false
	}
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && (!sc.Stats.HasDecoded || !sc.Stats.NormValidUTF8 || sc.Stats.NormByteMask[0]&1 != 0) {
			break
		}
		regs := e.regs.classHeader
		family, role := ClassCodeWebShell, "reflection_class_header"
		if sc.TrackReg(tr, regs.end) == 0 {
			regs = e.regs.streamHeader
			family, role = ClassDeserialization, "typed_stream_header"
		}
		hi := int(sc.TrackReg(tr, regs.end))
		if hi == 0 || hi > len(s.bytes) || sc.TrackTotalFenceToggles(tr) != 0 {
			continue
		}
		lo := int(sc.TrackReg(tr, regs.start))
		if lo < 0 || lo >= hi {
			continue
		}
		r.Alert, r.Review = true, false
		r.Family, r.Source, r.Risk = family, PayloadFromBehavior, 1
		r.Evidence = PayloadMatch{ByteStart: lo, ByteEnd: hi, Localized: true, Decoded: tr == ragel.TrackDecoded, DominantChain: role}
		return true
	}
	return false
}
