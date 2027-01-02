package secvec

import (
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/vecplan"
)

func identityTarget(role vecplan.MemberRole) bool {
	switch role {
	case vecplan.MemberUser, vecplan.MemberUserName, vecplan.MemberIdentity, vecplan.MemberAdmin, vecplan.MemberIsAdmin, vecplan.MemberAccessRole, vecplan.MemberRoleList:
		return true
	}
	return false
}

func universalWildcardRegex(quoted []byte) bool {
	v := unquoteOperand(quoted)
	if len(v) < 2 || len(v) > 64 {
		return false
	}
	if findByte(v, '\\') >= 0 {
		var buf [64]byte
		n, _ := unescapeJSONIntoStackBufMasked(v, buf[:])
		v = buf[:n]
	}
	switch string(v) {
	case ".*", "^.*", ".*$", "^.*$":
		return true
	}
	return false
}

func constantEqualityTautology(quoted []byte) bool {
	v := unquoteOperand(quoted)
	if len(v) < 4 || len(v) > 64 {
		return false
	}
	if findByte(v, '\\') >= 0 {
		var buf [64]byte
		n, _ := unescapeJSONIntoStackBufMasked(v, buf[:])
		v = buf[:n]
	}
	v = trimScalar(v)
	eq := findByte(v, '=')
	if eq <= 0 || eq+2 > len(v) || v[eq+1] != '=' {
		return false
	}
	lhs := trimScalar(v[:eq])
	rest := v[eq+2:]
	if len(rest) > 0 && rest[0] == '=' {
		rest = rest[1:]
	}
	rhs := trimScalar(rest)
	if len(lhs) == 0 || string(lhs) != string(rhs) {
		return false
	}
	return fieldplan.TokenUnit(lhs).HasAny(fieldplan.UnitDecimal) || eqFoldASCII(lhs, "true")
}

// Use only direct parent edges or a typed wrapper. A sibling member,
// unrelated array, or key with no operand cannot supply a query role.
func (r *memberReader) queryOperand(depth int, value []byte, text bool) bool {
	a := &r.stack[depth]
	parent := &r.stack[depth-1]
	owner, key := a.owner, a.key
	if a.kind == '[' {
		if owner == vecplan.MemberQueryMod {
			return !text && fieldplan.TokenUnit(value).HasAny(fieldplan.UnitDecimal)
		}
		if owner == vecplan.MemberQueryList && depth == 2 && parent.kind == '{' && parent.owner == vecplan.MemberOther {
			return privilegedMember(vecplan.MemberAccessRole, value)
		}
		if owner != vecplan.MemberQueryList && owner != vecplan.MemberQueryNin && owner != vecplan.MemberQueryAll {
			return false
		}
		key, owner = owner, parent.owner
	} else {
		if owner == vecplan.MemberQueryWrite {
			return (key == vecplan.MemberAccessRole || key == vecplan.MemberRoleList) && privilegedMember(vecplan.MemberAccessRole, value) ||
				(key == vecplan.MemberAdmin || key == vecplan.MemberIsAdmin) && privilegedMember(key, value)
		}
		if key == vecplan.MemberQueryEqual && owner == vecplan.MemberQueryNor && parent.kind == '[' {
			return true
		}
		if key == vecplan.MemberQueryExec {
			return !text || len(value) > 2
		}
		if key == vecplan.MemberQueryScriptFn && text && jsFunctionLiteral(value) &&
			(owner == vecplan.MemberQueryExec || owner == vecplan.MemberQueryScriptOwner || owner == vecplan.MemberInstruction || containsFoldSlice(value, "this.") || containsFoldSlice(value, "emit(")) {
			return true
		}
		if (owner == vecplan.MemberQueryScriptOwner || owner == vecplan.MemberInstruction) &&
			(key == vecplan.MemberQueryScriptOwner || key == vecplan.MemberInstruction) && text && len(value) > 2 {
			return true
		}
		if key == vecplan.MemberQueryRegex && text && universalWildcardRegex(value) {
			return true
		}
		if depth == 1 && owner == vecplan.MemberOther && key == vecplan.MemberQueryCompare &&
			(string(value) == `""` || !text && string(value) == "null") {
			return true
		}
		if key == vecplan.MemberWhereClause && text && constantEqualityTautology(value) {
			return true
		}
		if owner == vecplan.MemberQueryWildcard && parent.owner == vecplan.MemberQueryWildcard ||
			(owner == vecplan.MemberQueryWildcard && text && string(value) == `"*"` && parent.kind == '{') {
			return true
		}
		if key == vecplan.MemberQuerySize && !text && string(value) == "0" {
			return true
		}
		if owner == vecplan.MemberQueryMutate && (identityTarget(key) || string(value) != `""`) {
			return true
		}
		notWrap := owner == vecplan.MemberQueryNot
		if notWrap {
			owner = parent.owner
		}
		if !identityTarget(owner) {
			return false
		}
		if notWrap && key == vecplan.MemberQueryEqual {
			return true
		}
	}
	if !identityTarget(owner) {
		return false
	}
	switch key {
	case vecplan.MemberQueryExists:
		return !text && (string(value) == "true" || string(value) == "false")
	case vecplan.MemberQueryType:
		return text && len(value) > 2 || fieldplan.TokenUnit(value).HasAny(fieldplan.UnitDecimal)
	case vecplan.MemberQueryList:
		// A positive list of ordinary account names is a common filter.
		return a.kind == '[' && privilegedMember(vecplan.MemberAccessRole, value)
	case vecplan.MemberQueryAll, vecplan.MemberQueryNin:
		return a.kind == '['
	case vecplan.MemberQueryCompare, vecplan.MemberQueryRegex, vecplan.MemberQueryRangeLow, vecplan.MemberQueryRangeHigh:
		return true
	}
	return false
}
