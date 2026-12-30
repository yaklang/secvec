package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/vecplan"
)

// A structured argument is an entire scalar containing a record. Object
// boundaries and array elements own their state. Keep only roles and byte
// ranges, never pointers into another field, track or pooled scratch.
// This is positive evidence only, not a JSON validity or trust decision.
type valueSpan struct{ lo, hi uint16 }

func (v valueSpan) same(b []byte, w valueSpan) bool {
	return v.lo < v.hi && v.hi-v.lo == w.hi-w.lo && string(b[v.lo:v.hi]) == string(b[w.lo:w.hi])
}

type argumentScope struct {
	tupleCLVal                                int
	roleSlot, mountSlot                       int32
	seen                                      [vecplan.TrackedMembers]valueSpan
	recent                                    [4]valueSpan
	rpcMethodSpan, patchPathSpan              valueSpan
	name, authName, childDiffName             valueSpan
	arraySeen, arrayElevated, arrayLow        uint16
	kind                                      byte
	owner, key                                vecplan.MemberRole
	headerTupleIdx                            uint8
	cursor                                    uint8
	privileged, escalate, sysadmin, hostMount bool
	keyEscaped, hasRole, elevated             bool
	hasMethodOverride, hasAlgNone, hasJWTPay  bool
	hasJSONRPC, hasPatchOp                    bool
	authElevated                              bool
	headerTupleIsCL                           bool
	hasTupleCL                                bool
}

var argumentVocabulary = vecplan.MemberVocabulary(byteStringPlan)

func argumentMemberCleanTrimmed(b []byte) vecplan.MemberRole {
	return vecplan.ArgumentRole(argumentVocabulary.Exact(b), false)
}

func argumentMemberKnownEscape(b []byte, hasEscape bool) vecplan.MemberRole {
	if len(b) < 2 || len(b) > 128 {
		return vecplan.MemberOther
	}
	w := argumentVocabulary.Lookup(b)
	if !hasEscape && w.Escaped {
		return vecplan.MemberOther
	}
	return vecplan.ArgumentRole(w.ID, hasEscape)
}

func argumentMember(b []byte) vecplan.MemberRole {
	if len(b) < 2 || len(b) > 128 {
		return vecplan.MemberOther
	}
	w := argumentVocabulary.Lookup(b)
	return vecplan.ArgumentRole(w.ID, w.Escaped)
}

// Text evidence is local to the exact value span. Callers which do not
// have lexical metadata retain the existing on-demand check.
type argumentText uint8

const (
	textUnobserved argumentText = iota
	textPlain
	textEscaped
)

func (s argumentText) escaped(raw []byte) bool {
	return s == textEscaped || s == textUnobserved && findByte(raw, '\\') >= 0
}

func (a *argumentScope) observe(b []byte, lo, hi int, text bool, slot int) scalarProof {
	return a.observeText(b, lo, hi, text, slot, textUnobserved)
}

func (a *argumentScope) observeText(b []byte, lo, hi int, text bool, slot int, spelling argumentText) scalarProof {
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
		if key > vecplan.MemberOther && key < vecplan.TrackedMembers {
			high := privilegedMember(key, b[lo:hi])
			low := lowPrivilegeMember(key, b[lo:hi])
			kbit := uint16(1) << key
			a.arraySeen |= kbit
			if high {
				a.arrayElevated |= kbit
			}
			if low {
				a.arrayLow |= kbit
			}
			if (key == vecplan.MemberAccessRole || key == vecplan.MemberAdmin || key == vecplan.MemberIsAdmin) && a.arrayElevated&kbit != 0 && a.arrayLow&kbit != 0 {
				return scalarProof{ClassHPP, "conflicting_role_array"}
			}
			if key == vecplan.MemberPermissions && a.arrayElevated&kbit != 0 && a.arrayLow&kbit != 0 {
				return scalarProof{ClassJSONParser, "conflicting_permission_array"}
			}
			if key == vecplan.MemberAction && text && len(b[lo:hi]) > 8 && transportedSQL(b[lo+1:hi-1], true) {
				return scalarProof{ClassJSONParser, "action_array_predicate"}
			}
		} else if key == vecplan.MemberArgs && text && hi > lo+8 && cliExecOptionText(b[lo+1:hi-1], spelling) {
			return scalarProof{ClassCMDi, "execution_option"}
		}
	} else if key > vecplan.MemberOther && key < vecplan.TrackedMembers {
		raw := b[lo:hi]
		if key == vecplan.MemberContentLength {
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
		if key == vecplan.MemberMethodOverride && high {
			a.hasMethodOverride = true
			if a.seen[key].hi == 0 && text && eqFoldASCII(trimScalar(unquoteOperand(raw)), "delete") {
				return scalarProof{ClassHTTPSmuggling, "json_method_override_delete"}
			}
		}
		if key == vecplan.MemberAlg && eqFoldASCII(trimScalar(unquoteOperand(raw)), "none") {
			a.hasAlgNone = true
		}
		if key == vecplan.MemberJwtPayload {
			a.hasJWTPay = true
		}
		if key == vecplan.MemberAccessRole || key == vecplan.MemberAdmin || key == vecplan.MemberIsAdmin ||
			key == vecplan.MemberAction || key == vecplan.MemberScope || key == vecplan.MemberMethodOverride {
			a.hasRole, a.elevated, a.roleSlot = true, a.elevated || high, int32(slot)
			if high && a.keyEscaped && (key == vecplan.MemberAccessRole || key == vecplan.MemberAdmin || key == vecplan.MemberIsAdmin) {
				return scalarProof{ClassAuthTamper, "escaped_privilege"}
			}
		}
		if a.hasMethodOverride && (key == vecplan.MemberAccessRole || key == vecplan.MemberAdmin || key == vecplan.MemberIsAdmin) && high {
			return scalarProof{ClassHTTPSmuggling, "json_method_override_privilege"}
		}
		if key == vecplan.MemberMethodOverride && high && a.elevated &&
			(a.seen[vecplan.MemberAccessRole].hi != 0 && privilegedMember(vecplan.MemberAccessRole, b[a.seen[vecplan.MemberAccessRole].lo:a.seen[vecplan.MemberAccessRole].hi]) ||
				a.seen[vecplan.MemberAdmin].hi != 0 && privilegedMember(vecplan.MemberAdmin, b[a.seen[vecplan.MemberAdmin].lo:a.seen[vecplan.MemberAdmin].hi]) ||
				a.seen[vecplan.MemberIsAdmin].hi != 0 && privilegedMember(vecplan.MemberIsAdmin, b[a.seen[vecplan.MemberIsAdmin].lo:a.seen[vecplan.MemberIsAdmin].hi])) {
			return scalarProof{ClassHTTPSmuggling, "json_method_override_privilege"}
		}
		if a.hasAlgNone && a.hasJWTPay {
			return scalarProof{ClassAuthTamper, "unencoded_jwt_alg_none"}
		}
		kbit := uint16(1) << key
		if a.arraySeen&kbit != 0 && high != (a.arrayElevated&kbit != 0) {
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
	var decoded []byte
	if a.kind == '{' {
		if text && quotedOperation(b[lo+1:hi-1]) {
			return scalarProof{ClassCMDi, "interrupted_member"}
		}
		if text && len(b[lo+1:hi-1]) >= 8 {
			rawInner := b[lo+1 : hi-1]
			inner := rawInner
			wasEscaped := spelling.escaped(rawInner)
			if wasEscaped && len(rawInner) <= 1024 {
				var ubuf [1024]byte
				n, _ := unescapeJSONIntoStackBufMasked(rawInner, ubuf[:])
				inner = ubuf[:n]
				decoded = inner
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
				if jp := jsonArgumentDifferential(tInner); jp.family != "" {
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
		a.recent[a.cursor&3] = a.name
		a.cursor++
	}
	// In a scripts object the member's value is the instruction.
	// Preserve this role for custom hook names, but never infer it for
	// a nested description, list entry, or an adjacent property.
	if a.kind == '{' && a.owner == vecplan.MemberScripts && key == vecplan.MemberOther {
		key = vecplan.MemberInstruction
	}
	switch key {
	case vecplan.MemberCmd, vecplan.MemberCommand, vecplan.MemberInstruction:
		if text {
			v := b[lo+1 : hi-1]
			if decoded != nil {
				v, spelling = decoded, textPlain
			}
			if commandMemberText(v, key == vecplan.MemberCmd || key == vecplan.MemberCommand, a.owner == vecplan.MemberScripts, spelling) {
				return scalarProof{ClassCMDi, "command_member"}
			}
		}
	case vecplan.MemberPrivilege:
		a.privileged = a.owner == vecplan.MemberSecurity && string(b[lo:hi]) == "true"
	case vecplan.MemberEscalation:
		a.escalate = a.owner == vecplan.MemberSecurity && string(b[lo:hi]) == "true"
	case vecplan.MemberAdd:
		a.sysadmin = a.kind == '[' && text && (a.sysadmin || eqFoldASCII(b[lo+1:hi-1], "SYS_ADMIN"))
	case vecplan.MemberPath:
		if a.owner == vecplan.MemberHostPath && text {
			switch string(b[lo+1 : hi-1]) {
			case "/", "/proc", "/sys", "/dev", "/etc", "/var/run", "/var/run/docker.sock":
				a.hostMount, a.mountSlot = true, int32(slot)
			}
		}
		if text && lo+1 < hi-1 {
			a.patchPathSpan = valueSpan{uint16(lo + 1), uint16(hi - 1)}
			if a.hasPatchOp && jsonPatchTraversalPath(b[lo+1:hi-1]) {
				return scalarProof{ClassPathTraversal, "json_patch_path_traversal"}
			}
		}
	case vecplan.MemberJsonrpc:
		if text && (string(b[lo+1:hi-1]) == "2.0" || string(b[lo+1:hi-1]) == "1.0") {
			a.hasJSONRPC = true
			if a.rpcMethodSpan.hi > a.rpcMethodSpan.lo && jsonrpcTraversalMethod(b[a.rpcMethodSpan.lo:a.rpcMethodSpan.hi]) {
				return scalarProof{ClassPathTraversal, "jsonrpc_method_traversal"}
			}
		}
	case vecplan.MemberRpcMethod:
		if text && lo+1 < hi-1 {
			a.rpcMethodSpan = valueSpan{uint16(lo + 1), uint16(hi - 1)}
			if a.hasJSONRPC && jsonrpcTraversalMethod(b[lo+1:hi-1]) {
				return scalarProof{ClassPathTraversal, "jsonrpc_method_traversal"}
			}
		}
	case vecplan.MemberPatchOp:
		if text && isJSONPatchOp(b[lo+1:hi-1]) {
			a.hasPatchOp = true
			if a.patchPathSpan.hi > a.patchPathSpan.lo && jsonPatchTraversalPath(b[a.patchPathSpan.lo:a.patchPathSpan.hi]) {
				return scalarProof{ClassPathTraversal, "json_patch_path_traversal"}
			}
		}
	case vecplan.MemberKid:
		if text && lo+1 < hi-1 {
			if p := sensitiveRuntimePathProof(b[lo+1 : hi-1]); p.family != "" {
				return p
			}
		}
	case vecplan.MemberFetchURL:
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
func privilegedMember(key vecplan.MemberRole, raw []byte) bool {
	value := unquoteOperand(raw)
	switch key {
	case vecplan.MemberAdmin, vecplan.MemberIsAdmin:
		return eqFoldASCII(value, "true") || string(value) == "1"
	case vecplan.MemberAccessRole, vecplan.MemberUser, vecplan.MemberUserName:
		return eqFoldASCII(value, "admin") || eqFoldASCII(value, "root") ||
			eqFoldASCII(value, "administrator") || eqFoldASCII(value, "superuser")
	case vecplan.MemberAction:
		return eqFoldASCII(value, "delete") || eqFoldASCII(value, "update") ||
			eqFoldASCII(value, "grant") || eqFoldASCII(value, "write") ||
			eqFoldASCII(value, "drop") || eqFoldASCII(value, "destroy") || eqFoldASCII(value, "exec") ||
			sliceHasPrefixASCII(value, "delete_") || sliceHasPrefixASCII(value, "drop_")
	case vecplan.MemberScope:
		return eqFoldASCII(value, "write") || eqFoldASCII(value, "admin") ||
			eqFoldASCII(value, "all") || string(value) == "*" ||
			eqFoldASCII(value, "root") || eqFoldASCII(value, "superuser") ||
			eqFoldASCII(value, "delete") || sliceHasPrefixASCII(value, "admin:")
	case vecplan.MemberPermissions:
		return sliceHasPrefixASCII(value, "admin:") || eqFoldASCII(value, "admin") ||
			string(value) == "*" || string(value) == "*:*" ||
			eqFoldASCII(value, "root") || eqFoldASCII(value, "superuser")
	case vecplan.MemberMethodOverride:
		return eqFoldASCII(value, "delete") || eqFoldASCII(value, "put") || eqFoldASCII(value, "patch")
	}
	return false
}

func lowPrivilegeMember(key vecplan.MemberRole, raw []byte) bool {
	value := unquoteOperand(raw)
	switch key {
	case vecplan.MemberAdmin, vecplan.MemberIsAdmin:
		return isBoolFalseVal(value)
	case vecplan.MemberAccessRole:
		return isLowRoleVal(value)
	case vecplan.MemberPermissions:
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

var doubleEncodedQueryOpPrefix = func() *ragel.ASCIIClassifier {
	c, err := ragel.CompileASCIIClassifier([]string{
		`(?i:"\$(?:gt|gte|lt|lte|ne|nin|regex|where|expr)":)`,
	}, 256)
	if err != nil {
		panic(err)
	}
	return c
}()

func isDoubleEncodedQueryOperatorJSON(b []byte) bool {
	if len(b) < 9 || b[0] != '{' || b[len(b)-1] != '}' {
		return false
	}
	inner := trimScalar(b[1 : len(b)-1])
	if bits, end := doubleEncodedQueryOpPrefix.LongestPrefix(inner); bits != 0 {
		val := trimScalar(inner[end:])
		if len(val) >= 2 && val[0] == '"' {
			_, qEnd := readJSONStringBytes(val, 0)
			return qEnd == len(val) && val[qEnd-1] == '"'
		}
		return isValidJSONPrimitiveLiteral(val)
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
	return ok && (fieldplan.TokenUnit(trimScalar(prefix)).HasAny(fieldplan.UnitNativeName | fieldplan.UnitDecimal)) && fieldplan.TokenUnit(trimScalar(op)).HasAny(fieldplan.UnitOperation)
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
	if a.kind == '[' && parent.kind == '{' && a.owner > vecplan.MemberOther && a.owner < vecplan.TrackedMembers && a.arraySeen&(uint16(1)<<a.owner) != 0 {
		obit := uint16(1) << a.owner
		parent.arraySeen |= obit
		parent.arrayElevated |= a.arrayElevated & obit
		if prev := parent.seen[a.owner]; prev.hi != 0 && (a.arrayElevated&obit != 0) != privilegedMember(a.owner, b[prev.lo:prev.hi]) {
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
	case vecplan.MemberAdd:
		if parent.owner == vecplan.MemberCapabilities {
			parent.sysadmin = parent.sysadmin || a.sysadmin
		}
	case vecplan.MemberCapabilities:
		if parent.owner == vecplan.MemberSecurity {
			parent.sysadmin = parent.sysadmin || a.sysadmin
		}
	case vecplan.MemberSecurity:
		if parent.owner == vecplan.MemberContainers {
			parent.privileged = parent.privileged || a.privileged || a.escalate && a.sysadmin
		}
	case vecplan.MemberContainers:
		if parent.owner == vecplan.MemberContainers && parent.kind == '[' || parent.owner == vecplan.MemberSpec && a.kind == '[' {
			parent.privileged = parent.privileged || a.privileged
		}
	case vecplan.MemberHostPath:
		if parent.owner == vecplan.MemberVolumes {
			if a.hostMount {
				parent.hostMount, parent.mountSlot = true, a.mountSlot
			}
		}
	case vecplan.MemberVolumes:
		if parent.owner == vecplan.MemberVolumes && parent.kind == '[' || parent.owner == vecplan.MemberSpec && a.kind == '[' {
			if a.hostMount {
				parent.hostMount, parent.mountSlot = true, a.mountSlot
			}
		}
	case vecplan.MemberSpec:
		if a.privileged && a.hostMount {
			return scalarProof{ClassAuthTamper, "privileged_mount"}
		}
	}
	return scalarProof{}
}

func commandMemberValue(v []byte, explicit, script bool) bool {
	return commandMemberText(v, explicit, script, textUnobserved)
}

func commandMemberText(v []byte, explicit, script bool, spelling argumentText) bool {
	if len(v) > 1024 {
		return false
	}
	var buf [1024]byte
	if spelling.escaped(v) {
		n, _ := unescapeJSONIntoStackBufMasked(v, buf[:])
		v = buf[:n]
	}
	v = trimScalar(v)
	return explicit && (fieldplan.TokenUnit(v).HasAny(fieldplan.UnitOperation) || separatedStatus(v)) || instructionCommand(v) || script && scriptedTransfer(v)
}

func cliExecOptionText(v []byte, spelling argumentText) bool {
	if len(v) < 8 || len(v) > 512 {
		return false
	}
	var buf [512]byte
	if spelling.escaped(v) {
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
	if (c == '{' || c == '[') && parent.keyEscaped && vecplan.IsQueryOperator(parent.key) && r.proof.family == "" {
		r.memberObservation = memberObservation{scalarProof{ClassNoSQLiLDAPi, "escaped_query_operator"}, 0, true}
	}
	if c == '{' && owner == vecplan.MemberJwtPayload {
		parent.hasJWTPay = true
		if parent.hasAlgNone && r.proof.family == "" {
			r.memberObservation = memberObservation{scalarProof{ClassAuthTamper, "unencoded_jwt_alg_none"}, 0, parent.keyEscaped}
		}
	}
	if c == '{' && (owner == vecplan.MemberQueryExec || owner == vecplan.MemberQueryMatchAll) && r.proof.family == "" {
		r.memberObservation = memberObservation{scalarProof{ClassNoSQLiLDAPi, "query_operator_object"}, 0, parent.keyEscaped}
	}
	if c == '{' && owner == vecplan.MemberEscapedProto && r.proof.family == "" {
		r.memberObservation = memberObservation{scalarProof{ClassJSONParser, "escaped_proto_member"}, 0, true}
	}
}

func (r *memberReader) keyAtKnownEscape(depth int, v []byte, from int, hasEscape bool) {
	r.keyWithRole(depth, v, from, hasEscape, argumentMemberKnownEscape(v, hasEscape))
}

func (r *memberReader) keyWithRole(depth int, v []byte, from int, hasEscape bool, role vecplan.MemberRole) {
	a := &r.stack[depth]
	a.key = role
	r.search.key(depth, v, a.key)
	a.keyEscaped = hasEscape
	a.name = valueSpan{uint16(from), uint16(from + len(v))}
}

func (r *memberReader) valueAt(depth int, b []byte, lo, hi int, text bool, slot int) {
	r.valueWithText(depth, b, lo, hi, text, slot, textUnobserved)
}

func (r *memberReader) valueWithText(depth int, b []byte, lo, hi int, text bool, slot int, spelling argumentText) {
	a := &r.stack[depth]
	r.search.value(depth, b[lo:hi], text)
	p := a.observeText(b, lo, hi, text, slot, spelling)
	if p.family == "" && depth > 0 {
		switch {
		case a.kind == '{' && a.keyEscaped && vecplan.IsQueryOperator(a.key):
			p = scalarProof{ClassNoSQLiLDAPi, "escaped_query_operator"}
		case depth >= 2 && a.kind == '{' && r.stack[depth-1].kind == '[' &&
			(r.stack[depth-1].owner == vecplan.MemberQueryLogical || r.stack[depth-1].owner == vecplan.MemberQueryNor) &&
			(a.key == vecplan.MemberAdmin || a.key == vecplan.MemberIsAdmin || a.key == vecplan.MemberAccessRole || a.key == vecplan.MemberUser || a.key == vecplan.MemberUserName) &&
			privilegedMember(a.key, b[lo:hi]):
			p = scalarProof{ClassNoSQLiLDAPi, "logical_privilege_branch"}
		case r.queryOperand(depth, b[lo:hi], text):
			p = scalarProof{ClassNoSQLiLDAPi, "query_operator"}
		}
	}
	if p.family != "" && (r.proof.family == "" || r.slot == 0 && slot != 0 || p.family == ClassCMDi && r.proof.family != ClassCMDi) {
		r.memberObservation = memberObservation{p, slot, a.keyEscaped || text && spelling.escaped(b[lo:hi])}
	} else if r.proof.family != "" && r.slot == 0 && slot != 0 {
		r.slot = slot
	}
}

func (r *memberReader) closeAt(depth int, b []byte) {
	a := &r.stack[depth]
	if p := a.close(&r.stack[depth-1], b); p.family != "" && r.proof.family == "" {
		slot := int(a.roleSlot)
		if a.owner == vecplan.MemberSpec {
			slot = int(a.mountSlot)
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
	if len(b) < 8 || len(b) > maxProofBytes || b[0] != '{' && b[0] != '[' {
		return scalarProof{}, false
	}
	var quotes quoteIndex
	if !quotes.requiresArgument(b) {
		return scalarProof{}, false
	}
	return readArgumentView(b, nil, nil, &quotes)
}

// With no escapes or control bytes, a complete read already verifies
// member boundaries and delimiter pairing. Retain the independent
// differential checks for exceptional depths, schema terms, exponents
// and all malformed inputs.
type argumentFacts struct{ ordinary bool }

func readArgumentView(b []byte, match *recordMatch, facts *argumentFacts, quotes *quoteIndex) (scalarProof, bool) {
	if len(b) < 8 || len(b) > maxProofBytes || b[0] != '{' && b[0] != '[' {
		return scalarProof{}, false
	}
	if quotes == nil || !quotes.covers(b) {
		return readUnindexedArgument(b, match, facts)
	}
	if !quotes.record.Complete() || quotes.record.MaxDepth() >= len(memberReader{}.stack) {
		return scalarProof{}, false
	}
	return readIndexedArgument(b, match, facts, quotes)
}

// Direct request excerpts have no prefilter. Build the index once and
// consume even an inactive record, preserving provisional leaf ownership.
func readUnindexedArgument(b []byte, match *recordMatch, facts *argumentFacts) (scalarProof, bool) {
	var quotes quoteIndex
	quotes.scan(b, false, false, false, nil)
	return readArgumentView(b, match, facts, &quotes)
}

// The protocol producer has committed a complete bounded record. No
// grammar state, delimiter search or primitive validation lives here.
func readIndexedArgument(b []byte, match *recordMatch, facts *argumentFacts, quotes *quoteIndex) (scalarProof, bool) {
	var r memberReader
	var leaf recordMatch
	ordinary := facts != nil && quotes.record.MaxDepth() < 12 && !quotes.record.Tagged()
	cursor := quotes.record.Cursor()
	var t ragel.JSONRecordToken
	for cursor.Next(&t) {
		switch t.Kind {
		case ragel.JSONOpen:
			r.open(t.Depth, t.First)
		case ragel.JSONClose:
			r.closeAt(t.Depth, b)
		case ragel.JSONComma:
			r.stack[t.Depth].key = vecplan.MemberOther
		case ragel.JSONKey, ragel.JSONStringValue:
			v := b[t.Start+1 : t.End-1]
			if ordinary && len(v) == 5 && (eqFoldASCII(v, "anyOf") || eqFoldASCII(v, "oneOf") || eqFoldASCII(v, "allOf")) {
				ordinary = false
			}
			if t.Kind == ragel.JSONKey {
				r.keyWithRole(t.Depth, v, t.Start+1, t.Escaped, quotes.member(t.Start+1, t.End-1))
				continue
			}
			spelling := textPlain
			if t.Escaped {
				spelling = textEscaped
			}
			r.valueWithText(t.Depth, b, t.Start, t.End, true, 0, spelling)
			if match != nil && r.proof.family == "" && leaf.family == "" {
				leaf = recordJSONValue(v, t.Start+1)
			}
		case ragel.JSONScalarValue:
			r.valueWithText(t.Depth, b, t.Start, t.End, false, 0, textPlain)
		}
	}
	if facts != nil {
		facts.ordinary = ordinary
	}
	if match != nil && r.proof.family == "" && leaf.family != "" {
		*match = leaf
		return leaf.scalarProof, false
	}
	return r.proof, r.proof.family == "" && r.search.closed()
}
