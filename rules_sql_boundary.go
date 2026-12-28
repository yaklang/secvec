package secvec

import "github.com/yaklang/minirehs/ragel"

type sqlTransportRole uint8

const (
	noSQLRole sqlTransportRole = iota
	predicateSQLRole
	ordinalSQLRole
	fragmentSQLRole
)

func mapSQLScalarRole(r ragel.SQLScalarRole) sqlTransportRole {
	switch r {
	case ragel.SQLRolePredicate:
		return predicateSQLRole
	case ragel.SQLRoleOrdinal:
		return ordinalSQLRole
	case ragel.SQLRoleFragment, ragel.SQLRoleInterruptedClause:
		return fragmentSQLRole
	default:
		return noSQLRole
	}
}

func mixedQuery(p []byte) bool              { return secVecSQLExprPlan.MatchMixedQuery(p) }
func sqlOperationLead(p []byte) bool        { return secVecSQLExprPlan.HasOperationLead(p) }
func splitProjection(p []byte) bool         { return secVecSQLExprPlan.MatchSplitProjection(p) }
func carriageReturnPredicate(p []byte) bool { return secVecSQLExprPlan.MatchCarriageReturnPredicate(p) }

func transportedSQL(p []byte, obscured bool) bool {
	return transportSQLRole(p, obscured) != noSQLRole
}

func transportSQLRole(p []byte, obscured bool) sqlTransportRole {
	return mapSQLScalarRole(secVecSQLExprPlan.EvalTransportRoleBytes(p, obscured))
}
