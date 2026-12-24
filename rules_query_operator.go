package secvec

func queryMember(b []byte) memberRole {
	var name [24]byte
	if len(b) > len(name) {
		return otherMember
	}
	for i, c := range b {
		name[i] = asciiLowerLUT[c]
	}
	switch string(name[:len(b)]) {
	case "_id", "id", "uid", "user_id", "userid", "login", "email", "password", "passwd", "pwd", "pass", "secret", "token", "access_token", "api_key", "apikey", "credential", "tenant_id", "account_id", "auth":
		return identityMember
	case "roles", "permissions", "privileges", "groups":
		return roleListMember
	case "$where", "$eval", "$accumulator", "$function", "$jsonschema":
		return queryExecMember
	case "$unset", "$rename":
		return queryMutateMember
	case "mapreduce", "script":
		return queryScriptOwnerMember
	case "map", "reduce", "init", "accumulate", "finalize", "body":
		return queryScriptFnMember
	case "match_all":
		return queryMatchAllMember
	case "wildcard":
		return queryWildcardMember
	case "$size":
		return querySizeMember
	case "$ne", "$regex", "$mod":
		return queryCompareMember
	case "$in":
		return queryListMember
	case "$all":
		return queryAllMember
	case "$nin":
		return queryNinMember
	case "$not":
		return queryNotMember
	case "$nor":
		return queryNorMember
	case "$eq":
		return queryEqualMember
	case "$gt", "$gte":
		return queryRangeLowMember
	case "$lt", "$lte":
		return queryRangeHighMember
	case "$push", "$addtoset", "$set":
		return queryWriteMember
	case "$type":
		return queryTypeMember
	case "$exists":
		return queryExistsMember
	case "$elemmatch":
		return queryElementMember
	}
	return otherMember
}

func identityTarget(role memberRole) bool {
	switch role {
	case userMember, userNameMember, identityMember, adminMember, isAdminMember, accessRoleMember, roleListMember:
		return true
	}
	return false
}

// Use only direct parent edges or a typed wrapper. A sibling member,
// unrelated array, or key with no operand cannot supply a query role.
func (r *memberReader) queryOperand(depth int, value []byte, text bool) bool {
	a := &r.stack[depth]
	parent := &r.stack[depth-1]
	owner, key := a.owner, a.key
	if a.kind == '[' {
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
			(owner == queryExecMember || owner == queryScriptOwnerMember || containsFoldSlice(value, "this.") || containsFoldSlice(value, "emit(")) {
			return true
		}
		if owner == queryScriptOwnerMember && key == queryScriptOwnerMember && text && len(value) > 2 {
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
		return text && len(value) > 2 || decimalWord(value)
	case queryListMember:
		// A positive list of ordinary account names is a common filter.
		return a.kind == '[' && privilegedMember(accessRoleMember, value)
	case queryAllMember, queryNinMember:
		return a.kind == '['
	case queryCompareMember, queryRangeLowMember, queryRangeHighMember:
		return true
	}
	return false
}
