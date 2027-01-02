package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

var secVecTokenAssemblyPlan = vecplan.TokenAssembly()

func assemblyCandidate(c *ragel.ActionCtx) bool {
	if n := c.TrackLen(); c.Track() == ragel.TrackBase64 || n < 5 || n > 512 {
		return false
	}
	m := &c.Stats().RawByteMask
	if c.Track() == ragel.TrackDecoded {
		m = &c.Stats().NormByteMask
	}
	return m[1]&(1<<(0x60&63)|1<<('^'&63)) != 0 ||
		m[0]&(1<<'%'|1<<'!') != 0 && m[0]&(1<<'&'|1<<'(') != 0 ||
		m[0]&(1<<'$'|1<<':') == 1<<'$'|1<<':' && m[1]&(1<<('{'&63)|1<<('}'&63)) == 1<<('{'&63)|1<<('}'&63)
}

func (d *docContextTrackState) commandAssembly(c *ragel.ActionCtx) {
	if !assemblyCandidate(c) {
		return
	}
	k := secVecTokenAssemblyPlan.EvalTrack(c)
	if k == ragel.TokenAssemblySlice {
		c.SetFlag(d.spec.flags.sliceProgram)
		return
	}
	if escapedNativeProgramTrack(c) {
		c.SetFlag(d.spec.flags.nativeWord)
		return
	}
	if k == ragel.TokenAssemblyBinding {
		c.SetFlag(d.spec.flags.nativeBinding)
	}
}

func assembledProgram(b []byte) string {
	b = trimScalar(b)
	if len(b) < 4 || len(b) > 512 {
		return ""
	}
	if secVecTokenAssemblyPlan.EvalSliceBytes(b) {
		return "environment_word_assembly"
	}
	if escapedNativeProgram(b) {
		return "escaped_native_word"
	}
	if secVecTokenAssemblyPlan.EvalBindingBytes(b) {
		return "native_program_binding"
	}
	return ""
}
