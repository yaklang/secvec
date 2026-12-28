package secvec

func interruptedClause(b []byte) (ok, transformed bool) {
	return secVecSQLExprPlan.EvalInterruptedClauseBytes(b)
}
