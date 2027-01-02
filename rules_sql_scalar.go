package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func sqlFragmentCandidate(c *ragel.ActionCtx, quotedNameSOI ragel.FlagID) bool {
	n := c.TrackLen()
	tr := c.Track()
	if n < 3 || tr == ragel.TrackBase64 {
		return false
	}
	st := c.Stats()
	t, m, valid := c.TrackEnvelope()
	if m == nil {
		m = &st.RawByteMask
		if tr == ragel.TrackDecoded {
			m = &st.NormByteMask
		}
	}
	return sqlFragmentCandidateEnv(c, tr, n, st, t, m, valid, quotedNameSOI)
}

func sqlFragmentCandidateEnv(c *ragel.ActionCtx, tr ragel.TrackKind, n int, st *ragel.StreamStats, t ragel.TrackTrimStats, m *[4]uint64, valid bool, quotedNameSOI ragel.FlagID) bool {
	p0 := byte(' ')
	if valid && t.LeadWS == 0 {
		p0 = t.FirstByte
	}
	const gap = 1<<' ' | 1<<'\t' | 1<<'\v' | 1<<'\f' | 1<<'\r' | 1<<'\n'
	const comment = 1<<'/' | 1<<'*'
	const quote = 1<<'\'' | 1<<'"'
	const stop = 1<<'#' | 1<<'-'
	const initial = (1<<('A'-64) | 1<<('O'-64) | 1<<('X'-64) | 1<<('G'-64) |
		1<<('S'-64) | 1<<('L'-64) | 1<<('U'-64)) * 0x100000001
	if n > maxNumericView {
		return n <= 8192 && m[0]&quote != 0 && m[0]&stop != 0 && m[0]&(1<<'=') != 0 && isASCIIAlphaByte(p0)
	}
	if m[2]|m[3] == 0 && (tr != ragel.TrackDecoded || st.EvasionUnicodeHits == 0) {
		if (!valid || p0 == '\'' || p0 == '"') && c.ClassifyTrackPrefix(sqlQuotedNameSOIPlan, 2) != 0 &&
			(tr != ragel.TrackDecoded || st.CommentHits == 0 || st.URLEncBytes == 0) {
			return false
		}
		if n >= 15 && (p0|32) == 's' && m[0]&gap != 0 && m[1]&(1<<('F'-64)|1<<('f'-64)) != 0 {
			return true
		}
		if m[0]&quote != 0 && (m[0]&gap != 0 && m[0]&(1<<'='|1<<'<'|1<<'>') != 0 || jsonDigit(p0) && m[0]&stop != 0) {
			return true
		}
		if m[0]&quote != 0 && (m[0]&stop != 0 || m[0]&comment == comment) && (isASCIIAlphaByte(p0) || p0 == '\\' || m[0]&(1<<';') != 0) {
			return true
		}
		if n < 7 {
			return false
		}
		if jsonDigit(p0) && m[0]&(1<<'\r') != 0 && m[0]&(1<<'='|1<<'<'|1<<'>') != 0 {
			return true
		}
		if (p0|32 == 'u' || jsonDigit(p0)) && (m[0]&comment == comment || m[0]&(1<<'\n'|1<<'\r') != 0 ||
			tr == ragel.TrackDecoded && st.CommentHits > 0) {
			return true
		}
		if n >= 10 && (jsonDigit(p0) || p0 == '(') && (m[0]&(1<<';') != 0 || m[0]&gap != 0 && m[1]&initial != 0) {
			return true
		}
		return (m[0]&gap != 0 || m[0]&comment == comment) && m[1]&initial != 0 &&
			(m[0]&quote != 0 || jsonDigit(p0) && m[0]&stop != 0) &&
			(p0 == '\'' || p0 == '"' || jsonDigit(p0))
	}
	switch p0 | 32 {
	case 's', 'u', 'd', 'i', 'o', 'a', 'x':
		return true
	}
	return p0 >= 0x80 || p0 == '\'' || p0 == '"' || p0 == '\\' || p0 == '(' || jsonDigit(p0)
}

var scalarFoldPlan = vecplan.PlainFold()

func foldSQLSyntax(p []byte, buf *[maxNumericView]byte) int {
	return foldScalarSyntax(p, buf, true)
}

func foldScalarSyntax(p []byte, buf *[maxNumericView]byte, sql bool) int {
	return vecplan.FoldSyntax(p, buf, sql, nil)
}

func (d *docContextTrackState) sqlFragment(c *ragel.ActionCtx) {
	if !sqlFragmentCandidate(c, d.spec.flags.sqlQuotedNameSOI) {
		return
	}
	out := secVecSQLExprPlan.EvalSQLScalarTrack(c)
	switch out.Role {
	case ragel.SQLRolePredicate:
		c.SetFlag(d.spec.flags.numericPredicate)
	case ragel.SQLRoleOrdinal:
		c.SetFlag(d.spec.flags.numericOrdinals)
	case ragel.SQLRoleFragment:
		c.SetFlag(d.spec.flags.sqlFragment)
	case ragel.SQLRoleInterruptedClause:
		c.SetFlag(d.spec.flags.interruptedClause)
	default:
		return
	}
	if out.Encoded {
		c.SetFlag(d.spec.flags.encodedPredicate)
	}
}

func foldedSQLRole(p []byte) sqlTransportRole {
	return mapSQLScalarRole(secVecSQLExprPlan.EvalFoldedRoleBytes(p))
}
