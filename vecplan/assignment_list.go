//go:build minirehs_regions

package vecplan

import "github.com/yaklang/minirehs/ragel"

// Key and value masks share ordinals with the JSON declaration. Roles can
// overlap. A match supplies evidence to the consumer that requested it.
const (
	KeyRole uint64 = 1 << iota
	KeyAdmin
	KeyAction
	KeyScope
	KeyMethodOverride
	KeyContentLength
	KeyAlg
	KeyTokenPayload
	KeyPerm
	KeyCmd
	KeyArgs
	KeyScriptOwner
	KeyQueryOp
	KeyQueryExec
	KeyQueryMatchAll
	KeyEscapedProto
	KeyPatchOp
	KeyPatchPath
	KeyRPCVer
	KeyRPCMethod
	KeyFetchURL
	KeySecCtx
	KeyPrivBool
	KeyEscalateBool
	KeyCapAdd
	KeyHostPath
	KeyMountPath
	KeyPrice
	KeyStatus
	KeyAccess
	KeyKid
)

const (
	ValHigh uint64 = 1 << iota
	ValLow
	ValBoolTrue
	ValBoolFalse
	ValVerbDelete
	ValVerbMutate
	ValAlgNone
	ValPatchOp
	ValSensitiveMount
	ValCapAdmin
	ValShortCmd
	ValActionDestructive
	ValActionReadOnly
	ValApprovedHigh
	ValApprovedLow
	ValAccessHigh
	ValAccessLow
	ValStatusActive
	ValStatusTerm
	ValRPCVer
)

// MemberMaskTable builds an independent mapping for one-based vocabulary IDs.
func MemberMaskTable() []uint64 {
	roleByID := make([]uint64, len(argumentKeys)+1)
	for i, kv := range argumentKeys {
		id := i + 1
		switch kv.Role {
		case MemberAccessRole, MemberUser, MemberUserName, MemberRoleList:
			roleByID[id] = KeyRole
		case MemberAdmin, MemberIsAdmin:
			roleByID[id] = KeyAdmin
		case MemberAction:
			roleByID[id] = KeyAction
		case MemberScope:
			roleByID[id] = KeyScope
		case MemberMethodOverride:
			roleByID[id] = KeyMethodOverride
		case MemberContentLength:
			roleByID[id] = KeyContentLength
		case MemberAlg:
			roleByID[id] = KeyAlg
		case MemberJwtPayload:
			roleByID[id] = KeyTokenPayload
		case MemberPermissions:
			roleByID[id] = KeyPerm
		case MemberCmd, MemberCommand, MemberInstruction:
			roleByID[id] = KeyCmd
		case MemberArgs:
			roleByID[id] = KeyArgs
		case MemberScripts:
			roleByID[id] = KeyScriptOwner
		case MemberQueryExec:
			roleByID[id] = KeyQueryExec | KeyQueryOp
		case MemberQueryMatchAll:
			roleByID[id] = KeyQueryMatchAll
		case MemberEscapedProto:
			roleByID[id] = KeyEscapedProto
		case MemberPatchOp:
			roleByID[id] = KeyPatchOp
		case MemberPath:
			roleByID[id] = KeyPatchPath | KeyMountPath
		case MemberJsonrpc:
			roleByID[id] = KeyRPCVer
		case MemberRpcMethod:
			roleByID[id] = KeyRPCMethod
		case MemberFetchURL:
			roleByID[id] = KeyFetchURL
		case MemberSecurity:
			roleByID[id] = KeySecCtx
		case MemberPrivilege:
			roleByID[id] = KeyPrivBool
		case MemberEscalation:
			roleByID[id] = KeyEscalateBool
		case MemberAdd, MemberCapabilities:
			roleByID[id] = KeyCapAdd
		case MemberHostPath, MemberVolumes:
			roleByID[id] = KeyHostPath
		default:
			if IsQueryOperator(kv.Role) {
				roleByID[id] = KeyQueryOp
			}
		}
		switch kv.Key {
		case "price", "amount":
			roleByID[id] |= KeyPrice
		case "kid":
			roleByID[id] |= KeyKid
		}
	}
	return roleByID
}

var memberValues = func() *ragel.ASCIIClassifier {
	c, err := ragel.CompileASCIIClassifier([]string{
		`(?i:admin|administrator|root|superuser|system|owner|write|all|admin:.*|\*|\*:\*)`,
		`(?i:user|guest|member|reader|viewer|read|editor|staff|anon|anonymous|normal)`,
		`(?i:true|1)`,
		`(?i:false|0)`,
		`(?i:delete)`,
		`(?i:put|patch|connect|trace)`,
		`(?i:none)`,
		`(?i:add|replace|remove|move|copy|test)`,
		`(?:/|/proc|/sys|/dev|/etc|/var/run|/var/run/docker\.sock)`,
		`(?i:sys_admin)`,
		`(?i:id|whoami|ls|pwd|uname|cat|env|sh|bash)`,
		`(?i:delete|update|grant|write|drop|destroy|purge|exec|delete_.*|drop_.*)`,
		`(?i:view|read|list|get|show|search)`,
		`(?i:approved|yes|verified)`,
		`(?i:pending|no|unverified|rejected)`,
		`(?i:private|internal|restricted)`,
		`(?i:public|open)`,
		`(?i:active|enabled)`,
		`(?i:deleted|disabled|revoked|banned)`,
		`(?:1\.0|2\.0)`,
	}, 1024)
	if err != nil {
		panic(err)
	}
	return c
}()

func MemberValues() *ragel.ASCIIClassifier { return memberValues }

const (
	assignmentOverride = iota
	assignmentMethodConflict
	assignmentPairConflict
	assignmentAfterSeparator
)
const (
	OverrideFraming    uint64 = 1 << assignmentOverride
	AssignmentConflict uint64 = 1<<assignmentMethodConflict | 1<<assignmentPairConflict | 1<<assignmentAfterSeparator
)

// AssignmentSpec declares relations, leaving transport and view policy to plans.
func AssignmentSpec(limit int) ragel.KVListSpec {
	keyRoles := MemberMaskTable()
	words := make([]string, 0, len(argumentKeys)+5)
	roles := make([]uint64, 1, len(argumentKeys)+6)
	for i, kv := range argumentKeys {
		words = append(words, kv.Key)
		roles = append(roles, keyRoles[i+1])
	}
	for _, pk := range []string{"price", "unit_price", "amount", "total", "cost"} {
		words = append(words, pk)
		roles = append(roles, KeyPrice)
	}
	vocab, err := ragel.CompileTextVocabulary(words, true, "", nil)
	if err != nil {
		panic(err)
	}
	return ragel.KVListSpec{
		MaxBytes:      limit,
		KeyVocab:      vocab,
		KeyRoleByID:   roles,
		ValClassifier: memberValues,
		Rules: []ragel.KVPairRule{
			{KeyRole: KeyMethodOverride, ValClassA: ValVerbDelete, OutBit: assignmentOverride},
			{KeyRole: KeyMethodOverride, ValClassA: ValVerbDelete | ValVerbMutate, RequireBracketOrSemi: true, RequireDistinctVals: true, OutBit: assignmentMethodConflict},
			{KeyRole: KeyRole | KeyScope | KeyPerm, ValClassA: ValHigh, ValClassB: ValLow, RequireBracketOrSemi: true, OutBit: assignmentPairConflict},
			{KeyRole: KeyAdmin, ValClassA: ValBoolTrue, ValClassB: ValBoolFalse, RequireBracketOrSemi: true, OutBit: assignmentPairConflict},
			{KeyRole: KeyAction, ValClassA: ValActionDestructive, ValClassB: ValActionReadOnly, RequireBracketOrSemi: true, OutBit: assignmentPairConflict},
			{KeyRole: KeyPrice, MinNumericRatio: 10, OutBit: assignmentPairConflict},
			{KeyRole: KeyCmd, ValClassA: ValShortCmd, RequireBracketOrSemi: true, RequireDistinctVals: true, OutBit: assignmentPairConflict},
			{KeyRole: KeyAdmin, ValClassA: ValBoolTrue, RequireAfterSemi: true, OutBit: assignmentAfterSeparator},
			{KeyRole: KeyRole, ValClassA: ValHigh, RequireAfterSemi: true, OutBit: assignmentAfterSeparator},
		},
	}
}
