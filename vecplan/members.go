package vecplan

import "github.com/yaklang/minirehs/ragel"

// MemberRole describes a key's semantic role independently of the physical
// grammar. The first TrackedMembers IDs have dedicated comparison slots.
type MemberRole uint8

const (
	MemberOther MemberRole = iota
	MemberAccessRole
	MemberAdmin
	MemberIsAdmin
	MemberAction
	MemberUser
	MemberUserName
	MemberScope
	MemberMethodOverride
	MemberCmd
	MemberCommand
	MemberAlg
	MemberJwtPayload
	MemberPermissions
	MemberContentLength
	TrackedMembers
	MemberEscapedProto
	MemberScripts
	MemberInstruction
	MemberSpec
	MemberContainers
	MemberSecurity
	MemberPrivilege
	MemberEscalation
	MemberCapabilities
	MemberAdd
	MemberVolumes
	MemberHostPath
	MemberPath
	MemberIdentity
	MemberRoleList
	MemberQueryCompare
	MemberQueryList
	MemberQueryAll
	MemberQueryNot
	MemberQueryWrite
	MemberQueryType
	MemberQueryExists
	MemberQueryRangeLow
	MemberQueryRangeHigh
	MemberQueryElement
	MemberQueryNin
	MemberQueryNor
	MemberQueryEqual
	MemberQueryExec
	MemberQueryMutate
	MemberQueryScriptOwner
	MemberQueryScriptFn
	MemberQueryMatchAll
	MemberQueryWildcard
	MemberQuerySize
	MemberQueryLogical
	MemberQueryRegex
	MemberQueryMod
	MemberWhereClause
	MemberArgs
	MemberJsonrpc
	MemberRpcMethod
	MemberPatchOp
	MemberKid
	MemberFetchURL
)

func IsQueryOperator(role MemberRole) bool {
	switch role {
	case MemberQueryCompare, MemberQueryRegex, MemberQueryMod, MemberQueryList,
		MemberQueryAll, MemberQueryNot, MemberQueryWrite, MemberQueryType,
		MemberQueryExists, MemberQueryRangeLow, MemberQueryRangeHigh,
		MemberQueryElement, MemberQueryNin, MemberQueryNor, MemberQueryLogical,
		MemberQueryEqual, MemberQueryExec, MemberQueryMutate, MemberQuerySize:
		return true
	}
	return false
}

// Member is a declaration. The one-based vocabulary ID is the ordinal
// in this table, shared between escaped strings and delimited fields.
type Member struct {
	Key  string
	Role MemberRole
}

var argumentKeys = [...]Member{
	{"role", MemberAccessRole}, {"roles", MemberAccessRole}, {"user_role", MemberAccessRole}, {"account_role", MemberAccessRole}, {"access_level", MemberAccessRole},
	{"admin", MemberAdmin},
	{"isadmin", MemberIsAdmin}, {"is_admin", MemberIsAdmin},
	{"action", MemberAction},
	{"scope", MemberScope},
	{"_method", MemberMethodOverride}, {"http_method", MemberMethodOverride}, {"x-http-method-override", MemberMethodOverride},
	{"user", MemberUser},
	{"username", MemberUserName},
	{"cmd", MemberCmd},
	{"command", MemberCommand},
	{"args", MemberArgs}, {"arguments", MemberArgs}, {"argv", MemberArgs},
	{"alg", MemberAlg},
	{"payload", MemberJwtPayload}, {"claims", MemberJwtPayload},
	{"permissions", MemberPermissions}, {"permission", MemberPermissions},
	{"content-length", MemberContentLength}, {"content_length", MemberContentLength},
	{"scripts", MemberScripts},
	{"spec", MemberSpec},
	{"containers", MemberContainers}, {"initcontainers", MemberContainers},
	{"securitycontext", MemberSecurity},
	{"privileged", MemberPrivilege},
	{"allowprivilegeescalation", MemberEscalation},
	{"capabilities", MemberCapabilities},
	{"add", MemberAdd},
	{"volumes", MemberVolumes},
	{"hostpath", MemberHostPath},
	{"path", MemberPath},
	{"jsonrpc", MemberJsonrpc},
	{"method", MemberRpcMethod},
	{"op", MemberPatchOp},
	{"kid", MemberKid},
	{"url", MemberFetchURL}, {"uri", MemberFetchURL}, {"endpoint", MemberFetchURL}, {"artifact_uri", MemberFetchURL},
	{"run", MemberInstruction}, {"exec", MemberInstruction}, {"script", MemberInstruction}, {"shell", MemberInstruction}, {"sh", MemberInstruction},
	{"inline", MemberInstruction}, {"entrypoint", MemberInstruction}, {"pre_hook", MemberInstruction}, {"post_hook", MemberInstruction},
	{"preinstall", MemberInstruction}, {"install", MemberInstruction}, {"postinstall", MemberInstruction},
	{"execstart", MemberInstruction}, {"execstartpre", MemberInstruction}, {"execstartpost", MemberInstruction}, {"execstop", MemberInstruction},
	{"_id", MemberIdentity}, {"id", MemberIdentity}, {"uid", MemberIdentity}, {"user_id", MemberIdentity}, {"userid", MemberIdentity},
	{"login", MemberIdentity}, {"email", MemberIdentity}, {"password", MemberIdentity}, {"passwd", MemberIdentity}, {"pwd", MemberIdentity},
	{"pass", MemberIdentity}, {"secret", MemberIdentity}, {"token", MemberIdentity}, {"access_token", MemberIdentity}, {"api_key", MemberIdentity},
	{"apikey", MemberIdentity}, {"credential", MemberIdentity}, {"tenant_id", MemberIdentity}, {"account_id", MemberIdentity}, {"auth", MemberIdentity},
	{"privileges", MemberRoleList}, {"groups", MemberRoleList},
	{"$where", MemberQueryExec}, {"$eval", MemberQueryExec}, {"$accumulator", MemberQueryExec}, {"$function", MemberQueryExec}, {"$jsonschema", MemberQueryExec},
	{"$unset", MemberQueryMutate}, {"$rename", MemberQueryMutate},
	{"mapreduce", MemberQueryScriptOwner},
	{"map", MemberQueryScriptFn}, {"reduce", MemberQueryScriptFn}, {"init", MemberQueryScriptFn}, {"accumulate", MemberQueryScriptFn}, {"finalize", MemberQueryScriptFn}, {"body", MemberQueryScriptFn},
	{"match_all", MemberQueryMatchAll},
	{"wildcard", MemberQueryWildcard},
	{"$size", MemberQuerySize},
	{"$ne", MemberQueryCompare},
	{"$regex", MemberQueryRegex},
	{"$mod", MemberQueryMod},
	{"$or", MemberQueryLogical}, {"$and", MemberQueryLogical},
	{"where", MemberWhereClause},
	{"$in", MemberQueryList},
	{"$all", MemberQueryAll},
	{"$nin", MemberQueryNin},
	{"$not", MemberQueryNot},
	{"$nor", MemberQueryNor},
	{"$eq", MemberQueryEqual},
	{"$gt", MemberQueryRangeLow}, {"$gte", MemberQueryRangeLow},
	{"$lt", MemberQueryRangeHigh}, {"$lte", MemberQueryRangeHigh},
	{"$push", MemberQueryWrite}, {"$addtoset", MemberQueryWrite}, {"$set", MemberQueryWrite},
	{"$type", MemberQueryType},
	{"$exists", MemberQueryExists},
	{"$elemmatch", MemberQueryElement},
	{"__proto__", MemberEscapedProto},
}

// Members returns a copy in vocabulary order for declaration consumers.
func Members() [len(argumentKeys)]Member { return argumentKeys }

func MemberName(id uint16) string {
	if id == 0 || int(id) > len(argumentKeys) {
		return ""
	}
	return argumentKeys[id-1].Key
}

func MemberVocabulary(escapes *ragel.EscapePlan) *ragel.TextVocabulary {
	words := make([]string, len(argumentKeys))
	for i, v := range argumentKeys {
		words[i] = v.Key
	}
	p, err := ragel.CompileTextVocabulary(words, true, " \t\r\n\v\f", escapes)
	if err != nil {
		panic(err)
	}
	return p
}

func ArgumentRole(id uint16, escaped bool) MemberRole {
	if id == 0 || int(id) > len(argumentKeys) {
		return MemberOther
	}
	v := argumentKeys[id-1].Role
	if v == MemberEscapedProto && !escaped {
		return MemberOther
	}
	return v
}
