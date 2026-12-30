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
