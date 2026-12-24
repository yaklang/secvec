package secvec

import "github.com/yaklang/minirehs/ragel"

// A structured argument is an entire scalar containing a record. Object
// boundaries and array elements own their state. Keep only roles and byte
// ranges, never pointers into another field, track or pooled scratch.
// This is positive evidence only, not a JSON validity or trust decision.
type memberRole uint8

const (
	otherMember memberRole = iota
	accessRoleMember
	adminMember
	isAdminMember
	actionMember
	userMember
	userNameMember
	scopeMember
	methodOverrideMember
	cmdMember
	commandMember
	algMember
	jwtPayloadMember
	permissionsMember
	contentLengthMember
	trackedMembers
	escapedProtoMember
	scriptsMember
	instructionMember
	specMember
	containersMember
	securityMember
	privilegeMember
	escalationMember
	capabilitiesMember
	addMember
	volumesMember
	hostPathMember
	pathMember
	identityMember
	roleListMember
	queryCompareMember
	queryListMember
	queryAllMember
	queryNotMember
	queryWriteMember
	queryTypeMember
	queryExistsMember
	queryRangeLowMember
	queryRangeHighMember
	queryElementMember
	queryNinMember
	queryNorMember
	queryEqualMember
	queryExecMember
	queryMutateMember
	queryScriptOwnerMember
	queryScriptFnMember
	queryMatchAllMember
	queryWildcardMember
	querySizeMember
	queryLogicalMember
	queryRegexMember
	queryModMember
	whereClauseMember
	argsMember
	jsonrpcMember
	rpcMethodMember
	patchOpMember
	kidMember
	fetchURLMember
)

func isMongoDollarOperatorRole(role memberRole) bool {
	switch role {
	case queryCompareMember, queryRegexMember, queryModMember, queryListMember,
		queryAllMember, queryNotMember, queryWriteMember, queryTypeMember,
		queryExistsMember, queryRangeLowMember, queryRangeHighMember,
		queryElementMember, queryNinMember, queryNorMember, queryLogicalMember,
		queryEqualMember, queryExecMember, queryMutateMember, querySizeMember:
		return true
	}
	return false
}

type valueSpan struct{ lo, hi uint16 }

func (v valueSpan) same(b []byte, w valueSpan) bool {
	return v.lo < v.hi && v.hi-v.lo == w.hi-w.lo && string(b[v.lo:v.hi]) == string(b[w.lo:w.hi])
}

type argumentScope struct {
	roleSlot, mountSlot                       int
	kind                                      byte
	owner, key                                memberRole
	seen                                      [trackedMembers]valueSpan
	arraySeen, arrayElevated, arrayLow        [trackedMembers]bool
	privileged, escalate, sysadmin, hostMount bool
	keyEscaped, hasRole, elevated             bool
	hasMethodOverride, hasAlgNone, hasJWTPay  bool
	hasJSONRPC, hasPatchOp                    bool
	rpcMethodSpan, patchPathSpan              valueSpan
	authElevated                              bool
	headerTupleIdx                            uint8
	headerTupleIsCL                           bool
	tupleCLVal                                int
	hasTupleCL                                bool
	name, authName, childDiffName             valueSpan
	recent                                    [4]valueSpan
	cursor                                    int
}

func argumentMember(b []byte) memberRole {
	if len(b) == 0 || len(b) > 128 {
		return otherMember
	}
	hasEscape := findByte(b, '\\') >= 0
	var decoded [128]byte
	if hasEscape {
		n, _ := unescapeJSONIntoStackBufMasked(b, decoded[:])
		b = decoded[:n]
	}
	b = trimScalar(b)
	if len(b) < 2 || len(b) > 24 {
		return otherMember
	}
	var name [24]byte
	for i, c := range b {
		name[i] = asciiLowerLUT[c]
	}
	s := string(name[:len(b)])
	if hasEscape && s == "__proto__" {
		return escapedProtoMember
	}
	switch s {
	case "role", "roles", "user_role", "account_role", "access_level":
		return accessRoleMember
	case "admin":
		return adminMember
	case "isadmin", "is_admin":
		return isAdminMember
	case "action":
		return actionMember
	case "scope":
		return scopeMember
	case "_method", "http_method", "x-http-method-override":
		return methodOverrideMember
	case "user":
		return userMember
	case "username":
		return userNameMember
	case "cmd":
		return cmdMember
	case "command":
		return commandMember
	case "args", "arguments", "argv":
		return argsMember
	case "alg":
		return algMember
	case "payload", "claims":
		return jwtPayloadMember
	case "permissions", "permission":
		return permissionsMember
	case "content-length", "content_length":
		return contentLengthMember
	case "scripts":
		return scriptsMember
	case "spec":
		return specMember
	case "containers", "initcontainers":
		return containersMember
	case "securitycontext":
		return securityMember
	case "privileged":
		return privilegeMember
	case "allowprivilegeescalation":
		return escalationMember
	case "capabilities":
		return capabilitiesMember
	case "add":
		return addMember
	case "volumes":
		return volumesMember
	case "hostpath":
		return hostPathMember
	case "path":
		return pathMember
	case "jsonrpc":
		return jsonrpcMember
	case "method":
		return rpcMethodMember
	case "op":
		return patchOpMember
	case "kid":
		return kidMember
	case "url", "uri", "endpoint", "artifact_uri":
		return fetchURLMember
	case "run", "exec", "script", "shell", "sh", "inline", "entrypoint",
		"pre_hook", "post_hook", "preinstall", "install", "postinstall",
		"execstart", "execstartpre", "execstartpost", "execstop":
		return instructionMember
	case "_id", "id", "uid", "user_id", "userid", "login", "email", "password", "passwd", "pwd", "pass", "secret", "token", "access_token", "api_key", "apikey", "credential", "tenant_id", "account_id", "auth":
		return identityMember
	case "privileges", "groups":
		return roleListMember
	case "$where", "$eval", "$accumulator", "$function", "$jsonschema":
		return queryExecMember
	case "$unset", "$rename":
		return queryMutateMember
	case "mapreduce":
		return queryScriptOwnerMember
	case "map", "reduce", "init", "accumulate", "finalize", "body":
		return queryScriptFnMember
	case "match_all":
		return queryMatchAllMember
	case "wildcard":
		return queryWildcardMember
	case "$size":
		return querySizeMember
	case "$ne":
		return queryCompareMember
	case "$regex":
		return queryRegexMember
	case "$mod":
		return queryModMember
	case "$or", "$and":
		return queryLogicalMember
	case "where":
		return whereClauseMember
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

func (a *argumentScope) observe(b []byte, lo, hi int, text bool, slot int) scalarProof {
	key := a.key
	if a.kind == '[' {
		if text && a.headerTupleIdx < 2 {
			val := trimScalar(unquoteOperand(b[lo:hi]))
			if a.headerTupleIdx == 0 {
				a.headerTupleIsCL = eqFoldASCII(val, "content-length")
			} else if a.headerTupleIdx == 1 && a.headerTupleIsCL {
				if cl, neg, ok := parseSignedHeaderInt(val); ok {
					if neg {
						return scalarProof{ClassHTTPSmuggling, "negative_content_length"}
					}
					a.hasTupleCL = true
					a.tupleCLVal = cl
				}
			}
		}
		a.headerTupleIdx++
		key = a.owner
		if key > otherMember && key < trackedMembers {
			high := privilegedMember(key, b[lo:hi])
			low := lowPrivilegeMember(key, b[lo:hi])
			a.arraySeen[key] = true
			a.arrayElevated[key] = a.arrayElevated[key] || high
			a.arrayLow[key] = a.arrayLow[key] || low
			if (key == accessRoleMember || key == adminMember || key == isAdminMember) && a.arrayElevated[key] && a.arrayLow[key] {
				return scalarProof{ClassHPP, "conflicting_role_array"}
			}
			if key == permissionsMember && a.arrayElevated[key] && a.arrayLow[key] {
				return scalarProof{ClassJSONParser, "conflicting_permission_array"}
			}
			if key == actionMember && text && len(b[lo:hi]) > 8 && transportedSQL(b[lo+1:hi-1], true) {
				return scalarProof{ClassJSONParser, "action_array_predicate"}
			}
		} else if key == argsMember && text && hi > lo+8 && cliExecOptionElement(b[lo+1:hi-1]) {
			return scalarProof{ClassCMDi, "execution_option"}
		}
	} else if key > otherMember && key < trackedMembers {
		raw := b[lo:hi]
		if key == contentLengthMember {
			val := trimScalar(unquoteOperand(raw))
			if cl, neg, ok := parseSignedHeaderInt(val); ok {
				if neg {
					return scalarProof{ClassHTTPSmuggling, "negative_content_length"}
				}
				prev := a.seen[key]
				a.seen[key] = valueSpan{uint16(lo), uint16(hi)}
				if prev.hi != 0 {
					if pcl, pneg, pok := parseSignedHeaderInt(trimScalar(unquoteOperand(b[prev.lo:prev.hi]))); pok && !pneg && pcl != cl {
						return scalarProof{ClassHTTPSmuggling, "duplicate_content_length"}
					}
				}
			}
			return scalarProof{}
		}
		high := privilegedMember(key, raw)
		if key == methodOverrideMember && high {
			a.hasMethodOverride = true
			if a.seen[key].hi == 0 && text && eqFoldASCII(trimScalar(unquoteOperand(raw)), "delete") {
				return scalarProof{ClassHTTPSmuggling, "json_method_override_delete"}
			}
		}
		if key == algMember && eqFoldASCII(trimScalar(unquoteOperand(raw)), "none") {
			a.hasAlgNone = true
		}
		if key == jwtPayloadMember {
			a.hasJWTPay = true
		}
		if key == accessRoleMember || key == adminMember || key == isAdminMember ||
			key == actionMember || key == scopeMember || key == methodOverrideMember {
			a.hasRole, a.elevated, a.roleSlot = true, a.elevated || high, slot
			if high && a.keyEscaped && (key == accessRoleMember || key == adminMember || key == isAdminMember) {
				return scalarProof{ClassAuthTamper, "escaped_privilege"}
			}
		}
		if a.hasMethodOverride && (key == accessRoleMember || key == adminMember || key == isAdminMember) && high {
			return scalarProof{ClassHTTPSmuggling, "json_method_override_privilege"}
		}
		if key == methodOverrideMember && high && a.elevated &&
			(a.seen[accessRoleMember].hi != 0 && privilegedMember(accessRoleMember, b[a.seen[accessRoleMember].lo:a.seen[accessRoleMember].hi]) ||
				a.seen[adminMember].hi != 0 && privilegedMember(adminMember, b[a.seen[adminMember].lo:a.seen[adminMember].hi]) ||
				a.seen[isAdminMember].hi != 0 && privilegedMember(isAdminMember, b[a.seen[isAdminMember].lo:a.seen[isAdminMember].hi])) {
			return scalarProof{ClassHTTPSmuggling, "json_method_override_privilege"}
		}
		if a.hasAlgNone && a.hasJWTPay {
			return scalarProof{ClassAuthTamper, "unencoded_jwt_alg_none"}
		}
		if a.arraySeen[key] && high != a.arrayElevated[key] {
			return scalarProof{ClassAuthTamper, "conflicting_member"}
		}
		prev := a.seen[key]
		a.seen[key] = valueSpan{uint16(lo), uint16(hi)}
		if prev.hi != 0 && string(b[prev.lo:prev.hi]) != string(raw) {
			if high != privilegedMember(key, b[prev.lo:prev.hi]) {
				return scalarProof{ClassAuthTamper, "conflicting_member"}
			}
		}
	}
	if a.kind == '{' {
		if text && quotedOperation(b[lo+1:hi-1]) {
			return scalarProof{ClassCMDi, "interrupted_member"}
		}
		if text && len(b[lo+1:hi-1]) >= 8 {
			rawInner := b[lo+1 : hi-1]
			inner := rawInner
			wasEscaped := findByte(rawInner, '\\') >= 0
			if wasEscaped && len(rawInner) <= 1024 {
				var ubuf [1024]byte
				n, _ := unescapeJSONIntoStackBufMasked(rawInner, ubuf[:])
				inner = ubuf[:n]
			}
			if np := nosqlScalarProof(inner); np.family != "" {
				return np
			}
			if findByte(inner, '\n') >= 0 || findByte(inner, '\r') >= 0 {
				if wasEscaped {
					if cp := inspectDecodedCRLFView(inner); cp.family != "" {
						return cp
					}
				}
				if rp := requestRecordProof(inner); rp.family != "" {
					return rp.scalarProof
				}
			}
			tInner := trimScalar(inner)
			if len(tInner) >= 8 && len(tInner) <= 512 && tInner[0] == '{' && tInner[len(tInner)-1] == '}' {
				if sp := structuredArgument(tInner); sp.family != "" {
					return sp
				}
				if jp := jsonParserDifferential(tInner, false); jp.family != "" {
					return jp
				}
				if wasEscaped && isDoubleEncodedQueryOperatorJSON(tInner) {
					return scalarProof{ClassJSONParser, "double_encoded_query_operator"}
				}
				if wasEscaped && findByte(tInner, '\\') >= 0 {
					var fbuf [512]byte
					copy(fbuf[:], tInner)
					fn := foldUnicodeHexEscapes(fbuf[:len(tInner)], fbuf[:len(tInner)])
					if fn < len(tInner) && findByte(fbuf[:fn], 0) < 0 {
						if sp := innerUnescapedStringSQLProof(fbuf[:fn]); sp.family != "" {
							return sp
						}
					}
				}
			} else if len(tInner) >= 8 && len(tInner) <= maxNumericView && operandStarts(tInner, "\xef\xbd\x9b") {
				var folded [maxNumericView]byte
				if n := foldScalarSyntax(tInner, &folded, false); n != 0 {
					fb := trimScalar(folded[:n])
					if sp := structuredArgument(fb); sp.family != "" {
						return sp
					}
				}
			}
		}
		// For ordinary keys a duplicate proves nothing by itself.
		// Require an operation in the new value, within this object.
		if text && separatedStatus(b[lo+1:hi-1]) {
			for _, prior := range a.recent {
				if a.name.same(b, prior) {
					return scalarProof{ClassCMDi, "conflicting_operation"}
				}
			}
		}
		a.recent[a.cursor%len(a.recent)] = a.name
		a.cursor++
	}
	// In a scripts object the member's value is the instruction.
	// Preserve this role for custom hook names, but never infer it for
	// a nested description, list entry, or an adjacent property.
	if a.kind == '{' && a.owner == scriptsMember && key == otherMember {
		key = instructionMember
	}
	switch key {
	case cmdMember, commandMember, instructionMember:
		if text && commandMemberValue(b[lo+1:hi-1], key == cmdMember || key == commandMember, a.owner == scriptsMember) {
			return scalarProof{ClassCMDi, "command_member"}
		}
	case privilegeMember:
		a.privileged = a.owner == securityMember && string(b[lo:hi]) == "true"
	case escalationMember:
		a.escalate = a.owner == securityMember && string(b[lo:hi]) == "true"
	case addMember:
		a.sysadmin = a.kind == '[' && text && (a.sysadmin || eqFoldASCII(b[lo+1:hi-1], "SYS_ADMIN"))
	case pathMember:
		if a.owner == hostPathMember && text {
			switch string(b[lo+1 : hi-1]) {
			case "/", "/proc", "/sys", "/dev", "/etc", "/var/run", "/var/run/docker.sock":
				a.hostMount, a.mountSlot = true, slot
			}
		}
		if text && lo+1 < hi-1 {
			a.patchPathSpan = valueSpan{uint16(lo + 1), uint16(hi - 1)}
			if a.hasPatchOp && jsonPatchTraversalPath(b[lo+1:hi-1]) {
				return scalarProof{ClassPathTraversal, "json_patch_path_traversal"}
			}
		}
	case jsonrpcMember:
		if text && (string(b[lo+1:hi-1]) == "2.0" || string(b[lo+1:hi-1]) == "1.0") {
			a.hasJSONRPC = true
			if a.rpcMethodSpan.hi > a.rpcMethodSpan.lo && jsonrpcTraversalMethod(b[a.rpcMethodSpan.lo:a.rpcMethodSpan.hi]) {
				return scalarProof{ClassPathTraversal, "jsonrpc_method_traversal"}
			}
		}
	case rpcMethodMember:
		if text && lo+1 < hi-1 {
			a.rpcMethodSpan = valueSpan{uint16(lo + 1), uint16(hi - 1)}
			if a.hasJSONRPC && jsonrpcTraversalMethod(b[lo+1:hi-1]) {
				return scalarProof{ClassPathTraversal, "jsonrpc_method_traversal"}
			}
		}
	case patchOpMember:
		if text && isJSONPatchOp(b[lo+1:hi-1]) {
			a.hasPatchOp = true
			if a.patchPathSpan.hi > a.patchPathSpan.lo && jsonPatchTraversalPath(b[a.patchPathSpan.lo:a.patchPathSpan.hi]) {
				return scalarProof{ClassPathTraversal, "json_patch_path_traversal"}
			}
		}
	case kidMember:
		if text && lo+1 < hi-1 {
			if p := sensitiveRuntimePathProof(b[lo+1 : hi-1]); p.family != "" {
				return p
			}
		}
	case fetchURLMember:
		if text && lo+1 < hi-1 && internalEndpoint(b[lo+1:hi-1], fetchDestination) {
			return scalarProof{ClassSSRF, "structured_internal_endpoint"}
		}
	}
	return scalarProof{}
}

func jsonrpcTraversalMethod(v []byte) bool {
	return hasToken(v, "..") || findByte(v, '/') >= 0 || findByte(v, '\\') >= 0 || hasToken(v, "__proto__") || hasToken(v, "constructor")
}

func isJSONPatchOp(v []byte) bool {
	return eqFoldASCII(v, "add") || eqFoldASCII(v, "replace") || eqFoldASCII(v, "remove") ||
		eqFoldASCII(v, "move") || eqFoldASCII(v, "copy") || eqFoldASCII(v, "test")
}

func jsonPatchTraversalPath(v []byte) bool {
	return hasToken(v, "__proto__") || hasToken(v, "constructor/prototype") || hasToken(v, "/../") || sliceHasSuffixASCII(v, "/..")
}

// Duplicates alone can be compatibility aliases. Require a change to a
// privileged role, administrative flag or mutating action.
func privilegedMember(key memberRole, raw []byte) bool {
	value := unquoteOperand(raw)
	switch key {
	case adminMember, isAdminMember:
		return eqFoldASCII(value, "true") || string(value) == "1"
	case accessRoleMember, userMember, userNameMember:
		return eqFoldASCII(value, "admin") || eqFoldASCII(value, "root") ||
			eqFoldASCII(value, "administrator") || eqFoldASCII(value, "superuser")
	case actionMember:
		return eqFoldASCII(value, "delete") || eqFoldASCII(value, "update") ||
			eqFoldASCII(value, "grant") || eqFoldASCII(value, "write") ||
			eqFoldASCII(value, "drop") || eqFoldASCII(value, "destroy") || eqFoldASCII(value, "exec") ||
			sliceHasPrefixASCII(value, "delete_") || sliceHasPrefixASCII(value, "drop_")
	case scopeMember:
		return eqFoldASCII(value, "write") || eqFoldASCII(value, "admin") ||
			eqFoldASCII(value, "all") || string(value) == "*" ||
			eqFoldASCII(value, "root") || eqFoldASCII(value, "superuser") ||
			eqFoldASCII(value, "delete") || sliceHasPrefixASCII(value, "admin:")
	case permissionsMember:
		return sliceHasPrefixASCII(value, "admin:") || eqFoldASCII(value, "admin") ||
			string(value) == "*" || string(value) == "*:*" ||
			eqFoldASCII(value, "root") || eqFoldASCII(value, "superuser")
	case methodOverrideMember:
		return eqFoldASCII(value, "delete") || eqFoldASCII(value, "put") || eqFoldASCII(value, "patch")
	}
	return false
}

func lowPrivilegeMember(key memberRole, raw []byte) bool {
	value := unquoteOperand(raw)
	switch key {
	case adminMember, isAdminMember:
		return isBoolFalseVal(value)
	case accessRoleMember:
		return isLowRoleVal(value)
	case permissionsMember:
		return (findByte(value, ':') > 0 && !sliceHasPrefixASCII(value, "admin:") && !sliceHasPrefixASCII(value, "*:")) ||
			eqFoldASCII(value, "read") || eqFoldASCII(value, "user") || eqFoldASCII(value, "viewer")
	}
	return false
}

func parseSignedHeaderInt(b []byte) (val int, neg bool, ok bool) {
	if len(b) == 0 || len(b) > 12 {
		return 0, false, false
	}
	i := 0
	if b[0] == '-' {
		neg = true
		i = 1
	} else if b[0] == '+' {
		i = 1
	}
	if i >= len(b) {
		return 0, false, false
	}
	for ; i < len(b); i++ {
		if !jsonDigit(b[i]) {
			return 0, false, false
		}
		val = val*10 + int(b[i]-'0')
	}
	return val, neg && val > 0, true
}

func isDoubleEncodedQueryOperatorJSON(b []byte) bool {
	if len(b) < 9 || b[0] != '{' || b[len(b)-1] != '}' {
		return false
	}
	inner := trimScalar(b[1 : len(b)-1])
	for _, op := range [...]string{`"$gt":`, `"$gte":`, `"$lt":`, `"$lte":`, `"$ne":`, `"$nin":`, `"$regex":`, `"$where":`, `"$expr":`} {
		if sliceHasPrefixASCII(inner, op) {
			val := trimScalar(inner[len(op):])
			if len(val) >= 2 && val[0] == '"' {
				_, end := readJSONStringBytes(val, 0)
				return end == len(val) && val[end-1] == '"'
			}
			return isValidJSONPrimitiveLiteral(val)
		}
	}
	return false
}

func innerUnescapedStringSQLProof(b []byte) scalarProof {
	// Inspect string values of a double-encoded JSON object after Unicode hex-escape folding
	inStr := false
	strStart := 0
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inStr {
			if c == '\\' {
				i++
				continue
			}
			if c == '"' {
				val := trimScalar(b[strStart:i])
				if len(val) >= 16 && transportedSQL(val, true) {
					return scalarProof{ClassSQLi, "encoded_statement"}
				}
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			strStart = i + 1
		}
	}
	return scalarProof{}
}

func separatedStatus(value []byte) bool {
	prefix, op, ok := takeOperand(value, ';')
	return ok && (nativeName(trimScalar(prefix)) || decimalWord(trimScalar(prefix))) && shellOperation(trimScalar(op))
}

// Propagate only through the matching parent edge. In particular two
// container definitions cannot supply pieces of one security context,
// and two workload specs cannot share permissions or mounts.
func (a *argumentScope) close(parent *argumentScope, b []byte) scalarProof {
	if a.kind == '[' && parent.kind == '[' && a.headerTupleIdx == 2 && a.hasTupleCL {
		if parent.hasTupleCL && parent.tupleCLVal != a.tupleCLVal {
			return scalarProof{ClassHTTPSmuggling, "duplicate_content_length"}
		}
		parent.hasTupleCL = true
		parent.tupleCLVal = a.tupleCLVal
	}
	if a.kind == '[' && parent.kind == '{' && a.owner > otherMember && a.owner < trackedMembers && a.arraySeen[a.owner] {
		parent.arraySeen[a.owner] = true
		parent.arrayElevated[a.owner] = parent.arrayElevated[a.owner] || a.arrayElevated[a.owner]
		if prev := parent.seen[a.owner]; prev.hi != 0 && a.arrayElevated[a.owner] != privilegedMember(a.owner, b[prev.lo:prev.hi]) {
			parent.roleSlot = a.roleSlot
			return scalarProof{ClassAuthTamper, "conflicting_member"}
		}
	}
	if a.kind == '{' && parent.kind == '{' && a.hasRole {
		if parent.name.same(b, parent.authName) && parent.authElevated != a.elevated {
			return scalarProof{ClassAuthTamper, "conflicting_authority"}
		}
		if parent.hasRole && parent.elevated != a.elevated {
			parent.childDiffName = parent.name
		}
		parent.authName, parent.authElevated = parent.name, a.elevated
	}
	if a.kind == '{' && parent.kind == '{' && a.childDiffName.hi != 0 && parent.name.same(b, a.childDiffName) {
		return scalarProof{ClassJSONParser, "self_nested_conflict"}
	}
	switch a.owner {
	case addMember:
		if parent.owner == capabilitiesMember {
			parent.sysadmin = parent.sysadmin || a.sysadmin
		}
	case capabilitiesMember:
		if parent.owner == securityMember {
			parent.sysadmin = parent.sysadmin || a.sysadmin
		}
	case securityMember:
		if parent.owner == containersMember {
			parent.privileged = parent.privileged || a.privileged || a.escalate && a.sysadmin
		}
	case containersMember:
		if parent.owner == containersMember && parent.kind == '[' || parent.owner == specMember && a.kind == '[' {
			parent.privileged = parent.privileged || a.privileged
		}
	case hostPathMember:
		if parent.owner == volumesMember {
			if a.hostMount {
				parent.hostMount, parent.mountSlot = true, a.mountSlot
			}
		}
	case volumesMember:
		if parent.owner == volumesMember && parent.kind == '[' || parent.owner == specMember && a.kind == '[' {
			if a.hostMount {
				parent.hostMount, parent.mountSlot = true, a.mountSlot
			}
		}
	case specMember:
		if a.privileged && a.hostMount {
			return scalarProof{ClassAuthTamper, "privileged_mount"}
		}
	}
	return scalarProof{}
}

func commandMemberValue(v []byte, explicit, script bool) bool {
	if len(v) > 1024 {
		return false
	}
	var buf [1024]byte
	if findByte(v, '\\') >= 0 {
		n, _ := unescapeJSONIntoStackBufMasked(v, buf[:])
		v = buf[:n]
	}
	v = trimScalar(v)
	return explicit && (shellOperation(v) || separatedStatus(v)) || instructionCommand(v) || script && scriptedTransfer(v)
}

func cliExecOptionElement(v []byte) bool {
	if len(v) < 8 || len(v) > 512 {
		return false
	}
	var buf [512]byte
	if findByte(v, '\\') >= 0 {
		n, _ := unescapeJSONIntoStackBufMasked(v, buf[:])
		v = buf[:n]
	}
	v = trimScalar(v)
	if len(v) < 8 || v[0] != '-' {
		return false
	}
	if executionOption(v) {
		return true
	}
	opt, arg, ok := takeOperand(v, '=')
	if !ok || len(arg) == 0 {
		return false
	}
	switch string(opt) {
	case "--upload-pack", "--receive-pack", "--to-command", "--use-compress-program", "--rsh-command", "--unzip-command":
		return instructionCommand(unquoteOperand(arg))
	case "--checkpoint-action":
		return operandStarts(arg, "exec=") && instructionCommand(unquoteOperand(arg[5:]))
	}
	return false
}

// Both the wire scanner and a record inside a string supply the same
// open, key, value, close events. An absent or over-budget field cannot
// own an observation. Locations refer to the leaf that established it.
type memberObservation struct {
	proof   scalarProof
	slot    int
	decoded bool
}

type memberReader struct {
	stack  [24]argumentScope
	search searchShape
	memberObservation
}

func (r *memberReader) open(depth int, c byte) {
	r.search.open(depth, c)
	parent := &r.stack[depth]
	owner := parent.key
	if parent.kind == '[' {
		owner = parent.owner
	}
	r.stack[depth+1] = argumentScope{kind: c, owner: owner}
	if (c == '{' || c == '[') && parent.keyEscaped && isMongoDollarOperatorRole(parent.key) && r.proof.family == "" {
		r.memberObservation = memberObservation{scalarProof{ClassNoSQLiLDAPi, "escaped_query_operator"}, 0, true}
	}
	if c == '{' && owner == jwtPayloadMember {
		parent.hasJWTPay = true
		if parent.hasAlgNone && r.proof.family == "" {
			r.memberObservation = memberObservation{scalarProof{ClassAuthTamper, "unencoded_jwt_alg_none"}, 0, parent.keyEscaped}
		}
	}
	if c == '{' && (owner == queryExecMember || owner == queryMatchAllMember) && r.proof.family == "" {
		r.memberObservation = memberObservation{scalarProof{ClassNoSQLiLDAPi, "query_operator_object"}, 0, parent.keyEscaped}
	}
	if c == '{' && owner == escapedProtoMember && r.proof.family == "" {
		r.memberObservation = memberObservation{scalarProof{ClassJSONParser, "escaped_proto_member"}, 0, true}
	}
}

func (r *memberReader) keyAt(depth int, v []byte, from int) {
	a := &r.stack[depth]
	a.key = argumentMember(v)
	r.search.key(depth, v, a.key)
	a.keyEscaped = findByte(v, '\\') >= 0
	a.name = valueSpan{uint16(from), uint16(from + len(v))}
}

func (r *memberReader) valueAt(depth int, b []byte, lo, hi int, text bool, slot int) {
	a := &r.stack[depth]
	r.search.value(depth, b[lo:hi], text)
	p := a.observe(b, lo, hi, text, slot)
	if p.family == "" && depth > 0 {
		switch {
		case a.kind == '{' && a.keyEscaped && isMongoDollarOperatorRole(a.key):
			p = scalarProof{ClassNoSQLiLDAPi, "escaped_query_operator"}
		case depth >= 2 && a.kind == '{' && r.stack[depth-1].kind == '[' &&
			(r.stack[depth-1].owner == queryLogicalMember || r.stack[depth-1].owner == queryNorMember) &&
			(a.key == adminMember || a.key == isAdminMember || a.key == accessRoleMember || a.key == userMember || a.key == userNameMember) &&
			privilegedMember(a.key, b[lo:hi]):
			p = scalarProof{ClassNoSQLiLDAPi, "logical_privilege_branch"}
		case r.queryOperand(depth, b[lo:hi], text):
			p = scalarProof{ClassNoSQLiLDAPi, "query_operator"}
		}
	}
	if p.family != "" && (r.proof.family == "" || r.slot == 0 && slot != 0 || p.family == ClassCMDi && r.proof.family != ClassCMDi) {
		r.memberObservation = memberObservation{p, slot, a.keyEscaped || text && findByte(b[lo:hi], '\\') >= 0}
	} else if r.proof.family != "" && r.slot == 0 && slot != 0 {
		r.slot = slot
	}
}

func (r *memberReader) closeAt(depth int, b []byte) {
	a := &r.stack[depth]
	if p := a.close(&r.stack[depth-1], b); p.family != "" && r.proof.family == "" {
		slot := a.roleSlot
		if a.owner == specMember {
			slot = a.mountSlot
		}
		r.memberObservation = memberObservation{p, slot, false}
	}
}

// Reuse the scan grammar's token ordering for a JSON document inside a
// string parameter. The outer HTTP JSON scanner still owns the envelope.
func structuredArgument(b []byte) scalarProof {
	p, _ := analyzeArgument(b)
	return p
}

func analyzeArgument(b []byte) (scalarProof, bool) {
	return readStructuredArgument(b, nil)
}

// A request excerpt can attribute a finding to the precise bytes of
// a nested scalar. Keep the match provisional until the envelope closes.
func readStructuredArgument(b []byte, match *recordMatch) (scalarProof, bool) {
	if len(b) < 8 || len(b) > maxProofBytes || b[0] != '{' && b[0] != '[' {
		return scalarProof{}, false
	}
	var r memberReader
	var leaf recordMatch
	var state ragel.JSONState
	depth := 0
	for i := 0; i < len(b); {
		c := b[i]
		a := &r.stack[depth]
		switch c {
		case ' ', '\t', '\n', '\r':
			i++
		case '{', '[':
			if depth+1 == len(r.stack) || !state.Value(c) {
				return scalarProof{}, false
			}
			r.open(depth, c)
			depth++
			i++
		case '}', ']':
			if depth == 0 || c == '}' && a.kind != '{' || c == ']' && a.kind != '[' || !state.Close(c) {
				return scalarProof{}, false
			}
			r.closeAt(depth, b)
			depth--
			i++
		case ',':
			if !state.Comma(depth, a.kind == '[') {
				return scalarProof{}, false
			}
			a.key = otherMember
			i++
		case ':':
			if !state.Colon() {
				return scalarProof{}, false
			}
			i++
		default:
			start := i
			if c == '"' {
				v, end := readJSONStringBytes(b, i)
				if end <= i+1 || end != i+len(v)+2 || b[end-1] != '"' {
					return scalarProof{}, false
				}
				i = end
				if state.WantsKey() {
					if !state.Key() {
						return scalarProof{}, false
					}
					r.keyAt(depth, v, start+1)
					continue
				}
			} else {
				for i < len(b) && b[i] != ',' && b[i] != '}' && b[i] != ']' && !trimWSLUT[b[i]] {
					i++
				}
				if i == start || !isValidJSONPrimitiveLiteral(b[start:i]) {
					return scalarProof{}, false
				}
			}
			if !state.Value('v') {
				return scalarProof{}, false
			}
			r.valueAt(depth, b, start, i, c == '"', 0)
			if match != nil && c == '"' && r.proof.family == "" && leaf.family == "" {
				leaf = recordJSONValue(b[start+1:i-1], start+1)
			}
		}
	}
	if depth != 0 || !state.AfterValue() {
		return scalarProof{}, false
	}
	if match != nil && r.proof.family == "" && leaf.family != "" {
		*match = leaf
		return leaf.scalarProof, false
	}
	return r.proof, r.proof.family == "" && r.search.closed()
}
