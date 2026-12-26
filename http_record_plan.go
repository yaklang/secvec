//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// Keep role-specific vocabulary in SecVec. The compiled plan owns key
// boundaries, scope, number formats, nesting and string projections.
var cookieRecordKeys = []string{
	"constructor", "prototype", "classloader",
	"role", "roles", "user_role", "account_role", "access_level",
	"admin", "isadmin", "is_admin",
	"permissions", "permission", "privileges",
	"http_method", "x-http-method-override",
	"content-length", "content_length", "transfer-encoding", "transfer_encoding",
	"cmd", "command", "args", "arguments", "argv",
	"alg", "jku", "x5u", "kid",
	"run", "exec", "script", "shell", "sh", "inline", "entrypoint",
	"eval", "evalsha", "loadstring", "function", "sleep",
	"phar", "machinekey", "binaryformatter", "serialize_handler",
	"php_session_upload_progress", "hessian", "ysoserial", "unicastref",
	"dgcimpl_stub", "remoteobjectinvocationhandler", "unserialize", "nd_func",
	"channelservices", "crossappdomaindelegate", "objectinputstream",
	"enabledefaulttyping", "xstream", "kryo", "readclassandobject",
	"setregistrationrequired", "marshal", "keras", "onnx", "onnxruntime",
	"torch", "tokenizer_config", "antbuilder", "ognl", "trust_remote_code",
}
var argumentRecordKeys = []string{
	"constructor", "prototype",
	"role", "roles", "user_role", "account_role", "access_level",
	"admin", "isadmin", "is_admin",
	"action", "scope",
	"http_method", "x-http-method-override",
	"user", "username",
	"cmd", "command", "args", "arguments", "argv",
	"alg", "payload", "claims",
	"permissions", "permission",
	"content-length", "content_length", "transfer-encoding", "transfer_encoding",
	"scripts", "spec", "containers", "initcontainers",
	"securitycontext", "privileged", "allowprivilegeescalation",
	"capabilities", "add", "volumes", "hostpath", "path",
	"jsonrpc", "method", "op", "kid",
	"url", "uri", "endpoint", "artifact_uri", "callback",
	"run", "exec", "script", "shell", "sh", "inline", "entrypoint",
	"pre_hook", "post_hook", "preinstall", "install", "postinstall",
	"execstart", "execstartpre", "execstartpost", "execstop",
	"id", "uid", "user_id", "userid", "login", "email",
	"password", "passwd", "pwd", "pass", "secret", "token",
	"access_token", "api_key", "apikey", "credential",
	"tenant_id", "account_id", "auth",
	"privileges", "groups",
	"mapreduce", "map", "reduce", "init", "accumulate", "finalize", "body",
	"match_all", "wildcard", "where",
	"eval", "evalsha", "config", "flushall", "flushdb", "slaveof", "replicaof",
	"module", "keys", "redis", "loadstring", "function", "sleep", "fragment",
	"classloader", "phar", "machinekey", "binaryformatter", "serialize_handler",
	"php_session_upload_progress", "hessian", "ysoserial", "unicastref",
	"dgcimpl_stub", "remoteobjectinvocationhandler", "unserialize", "nd_func",
	"channelservices", "crossappdomaindelegate", "objectinputstream",
	"enabledefaulttyping", "xstream", "kryo", "readclassandobject",
	"setregistrationrequired", "marshal", "keras", "onnx", "onnxruntime",
	"torch", "tokenizer_config", "antbuilder", "base64", "ognl", "validation",
	"trust_remote_code",
}

const (
	recPrefixTransfer = iota
	recPrefixProtocol
	recPrefixHTTP
)
const (
	recDot byte = 1 << (iota + 3)
	recHyphen
	recSlash
	recRich
)

func compileFieldRecord(spaces bool) *ragel.RecordPlan {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	const token = letters + "0123456789_-"
	s := ragel.RecordSpec{
		KeyInitial: letters, KeyBytes: token, MemberBytes: token + ".", ElementBytes: token + ".:/",
		KeyNames: argumentRecordKeys, Tags: httpB64TokenClass,
		Spaces: spaces, NestedArrays: spaces, Signed: spaces, EmptyRoot: true, RootArray: true, RootScalars: true,
		AllowArrayTrailingComma: true, AllowPaddedNestedIntegers: true,
		MaxBytes: 4096, KeyLimit: 48, ObjectDepth: 5, ArrayObjectDepth: 3,
		IntegerDigits: 16, ElementFraction: 8, MaxKeys: 64, MaxElements: 32, MaxObjectIndex: 16,
	}
	cookie := ragel.RecordProfile{
		KeyInitial: s.KeyInitial + "_", KeyBytes: s.KeyBytes + ".", RootInfix: ";",
		KeyNames: cookieRecordKeys, KeyParts: []string{"proto", "constructor"},
	}
	s.Tags['.'] |= recDot
	s.Tags['-'] |= recHyphen
	s.Tags['/'] |= recSlash
	if spaces {
		const rich = " :/+=,?&~|"
		s.MemberBytes += rich
		s.MemberFraction = 10
		for i := range rich {
			s.Tags[rich[i]] |= recRich
		}
	}
	for bit, words := range [][]string{
		recPrefixTransfer: {"eyj", "ro0a", "gasv", "aced"},
		recPrefixProtocol: {"http/", "data:", "phar:", "file:", "gopher:", "dict:", "ldap:", "javascript:", "vbscript:", "jar:"},
		recPrefixHTTP:     {"https://", "http://"},
	} {
		for _, word := range words {
			s.StringPrefixes = append(s.StringPrefixes, ragel.LiteralBit{Bit: bit, Text: word})
		}
	}
	p, err := ragel.CompileRecordProfiles(s, cookie)
	if err != nil {
		panic(err)
	}
	return p
}

var fieldRecordPlans = [2]*ragel.RecordPlan{compileFieldRecord(false), compileFieldRecord(true)}

const (
	recordChecked byte = 1 << iota
	recordObject
	recordObjectList
	recordAny
)

func recordStringOK(view []byte, f *ragel.RecordString, spaces bool) bool {
	v := view[f.Start:f.End]
	n := len(v)
	if n >= 4 && f.Prefixes&(1<<recPrefixTransfer) != 0 {
		return false
	}
	if f.Tags&recDot != 0 && (f.Repeated&recDot != 0 || !f.Element && v[0] == '.' || v[n-1] == '.' || hasTailExecExt(v)) {
		return false
	}
	if f.Element || f.Tags&recRich != 0 {
		if n > 512 || n >= 4 && f.Prefixes&(1<<recPrefixProtocol) != 0 || f.Repeated&recHyphen != 0 || f.RepeatedAgain&recSlash != 0 {
			return false
		}
		if f.Tags&recSlash != 0 && n > 1 && f.Prefixes&(1<<recPrefixHTTP) == 0 {
			if f.Repeated&recSlash != 0 {
				return false
			}
			mask := f.Mask
			foldPreScanMask(&mask)
			if uploadFilenameMasked(v, false, &mask).family != "" || fieldResourcePathProofMasked(v, "", &mask).family != "" {
				return false
			}
		}
		return true
	}
	if n > 128 {
		return false
	}
	if !spaces && n >= 16 && n%4 != 1 && f.Tags&(httpB64Upper|httpB64Other) == httpB64Upper|httpB64Other &&
		(f.Tags&httpB64Punct != 0 || n >= 24) && httpSegmentTriggersBase64Peek(v, f.Tags) {
		return false
	}
	return true
}

// A record can satisfy several consumers. Do not let a provisional
// value or an incomplete parse certify a whole field.
const checkedRecordRoles = recordChecked | recordChecked<<4

// A complete record produces both independent roles. The low nibble is
// the argument profile, the high nibble is the cookie profile. Only
// committed structure may supply facts to either consumer.
func fieldRecordRoles(view []byte, spaces bool) byte {
	n := len(view)
	if n < 2 || n > 4096 || !(view[0] == '{' && view[n-1] == '}' || view[0] == '[' && view[n-1] == ']') {
		return checkedRecordRoles
	}
	plan := fieldRecordPlans[0]
	if spaces {
		plan = fieldRecordPlans[1]
	}
	r := plan.Read(view)
	var v ragel.RecordString
	for r.Next(&v) {
		if !recordStringOK(view, &v, spaces) {
			return checkedRecordRoles
		}
	}
	profiles := r.AcceptedProfiles()
	if profiles == 0 {
		return checkedRecordRoles
	}
	form := recordAny
	if !r.HasRootScalar() {
		form |= recordObjectList
		if view[0] == '{' && n >= 7 {
			form |= recordObject
		}
	}
	roles := checkedRecordRoles
	if profiles&1 != 0 && (spaces || view[0] != '{' || n <= 1536) {
		roles |= form
	}
	if profiles&2 != 0 {
		roles |= form << 4
	}
	return roles
}

func fieldRecordShape(view []byte, spaces, cookie bool) byte {
	roles := fieldRecordRoles(view, spaces)
	if cookie {
		return roles >> 4
	}
	return roles & 15
}

// Complete raw and normalized tracks are the only cache keys. Private
// decoders and subspans always use a separate, uncached reader. Each
// role has a nibble so a permissive cookie shape cannot certify a body.
func (m *httpFieldMeta) recordForm(view []byte, decoded, cookie bool, required byte) bool {
	if len(view) < 2 || (view[0] != '{' && (view[0] != '[' || required == recordObject)) {
		return false
	}
	slot := &m.rawRecord
	if decoded {
		slot = &m.normRecord
	}
	if *slot == 0 {
		*slot = fieldRecordRoles(view, true)
	}
	if cookie {
		required <<= 4
	}
	return *slot&required != 0
}
