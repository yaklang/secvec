package secvec

import "github.com/yaklang/secvec/internal/fieldplan"

func identityTarget(role memberRole) bool {
	switch role {
	case userMember, userNameMember, identityMember, adminMember, isAdminMember, accessRoleMember, roleListMember:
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
		if owner == queryModMember {
			return !text && fieldplan.TokenUnit(value).HasAny(fieldplan.UnitDecimal)
		}
		if owner == queryListMember && depth == 2 && parent.kind == '{' && parent.owner == otherMember {
			return privilegedMember(accessRoleMember, value)
		}
		if owner != queryListMember && owner != queryNinMember && owner != queryAllMember {
			return false
		}
		key, owner = owner, parent.owner
	} else {
		if owner == queryWriteMember {
			return (key == accessRoleMember || key == roleListMember) && privilegedMember(accessRoleMember, value) ||
				(key == adminMember || key == isAdminMember) && privilegedMember(key, value)
		}
		if key == queryEqualMember && owner == queryNorMember && parent.kind == '[' {
			return true
		}
		if key == queryExecMember {
			return !text || len(value) > 2
		}
		if key == queryScriptFnMember && text && jsFunctionLiteral(value) &&
			(owner == queryExecMember || owner == queryScriptOwnerMember || owner == instructionMember || containsFoldSlice(value, "this.") || containsFoldSlice(value, "emit(")) {
			return true
		}
		if (owner == queryScriptOwnerMember || owner == instructionMember) &&
			(key == queryScriptOwnerMember || key == instructionMember) && text && len(value) > 2 {
			return true
		}
		if key == queryRegexMember && text && universalWildcardRegex(value) {
			return true
		}
		if depth == 1 && owner == otherMember && key == queryCompareMember &&
			(string(value) == `""` || !text && string(value) == "null") {
			return true
		}
		if key == whereClauseMember && text && constantEqualityTautology(value) {
			return true
		}
		if owner == queryWildcardMember && parent.owner == queryWildcardMember ||
			(owner == queryWildcardMember && text && string(value) == `"*"` && parent.kind == '{') {
			return true
		}
		if key == querySizeMember && !text && string(value) == "0" {
			return true
		}
		if owner == queryMutateMember && (identityTarget(key) || string(value) != `""`) {
			return true
		}
		notWrap := owner == queryNotMember
		if notWrap {
			owner = parent.owner
		}
		if !identityTarget(owner) {
			return false
		}
		if notWrap && key == queryEqualMember {
			return true
		}
	}
	if !identityTarget(owner) {
		return false
	}
	switch key {
	case queryExistsMember:
		return !text && (string(value) == "true" || string(value) == "false")
	case queryTypeMember:
		return text && len(value) > 2 || fieldplan.TokenUnit(value).HasAny(fieldplan.UnitDecimal)
	case queryListMember:
		// A positive list of ordinary account names is a common filter.
		return a.kind == '[' && privilegedMember(accessRoleMember, value)
	case queryAllMember, queryNinMember:
		return a.kind == '['
	case queryCompareMember, queryRegexMember, queryRangeLowMember, queryRangeHighMember:
		return true
	}
	return false
}
