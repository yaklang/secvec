//go:build minirehs_regions

package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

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
	RecPrefixTransfer = iota
	RecPrefixProtocol
	RecPrefixHTTP
	RecPrefixRootGroup
)
const (
	RecDot byte = 1 << (iota + 3)
	RecHyphen
	RecSlash
	RecRich
)

func FieldRecord(spaces bool, extensionTails *ragel.LiteralMask, artifactPath *ragel.LabelPlan) *ragel.RecordPlan {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	const token = letters + "0123456789_-"
	s := ragel.RecordSpec{
		KeyInitial: letters, KeyBytes: token, MemberBytes: token + ".", ElementBytes: token + ".:/",
		KeyNames: argumentRecordKeys, Tags: ragel.Base64WordTags(),
		Spaces: spaces, NestedArrays: spaces, Signed: spaces, EmptyRoot: true, RootArray: true, RootScalars: true,
		AllowArrayTrailingComma: true, AllowPaddedNestedIntegers: true,
		MaxBytes: 4096, KeyLimit: 48, ObjectDepth: 5, ArrayObjectDepth: 3,
		IntegerDigits: 16, ElementFraction: 8, MaxKeys: 64, MaxElements: 32, MaxObjectIndex: 16,
	}
	cookie := ragel.RecordProfile{
		KeyInitial: s.KeyInitial + "_", KeyBytes: s.KeyBytes + ".", RootInfix: ";",
		KeyNames: cookieRecordKeys, KeyParts: []string{"proto", "constructor"},
	}
	s.Tags['.'] |= RecDot
	s.Tags['-'] |= RecHyphen
	s.Tags['/'] |= RecSlash
	if spaces {
		const rich = " :/+=,?&~|"
		s.MemberBytes += rich
		s.MemberFraction = 10
		for i := range rich {
			s.Tags[rich[i]] |= RecRich
		}
	}
	for bit, words := range [][]string{
		RecPrefixTransfer: {"eyj", "ro0a", "gasv", "aced"},
		RecPrefixProtocol: {"http/", "data:", "phar:", "file:", "gopher:", "dict:", "ldap:", "javascript:", "vbscript:", "jar:"},
		RecPrefixHTTP:     {"https://", "http://"},
		// First directory groups consumed by sensitiveRuntimePathProofClean.
		RecPrefixRootGroup: {"/t", "/v", "/r", "/p"},
	} {
		for _, word := range words {
			s.StringPrefixes = append(s.StringPrefixes, ragel.LiteralBit{Bit: bit, Text: word})
		}
	}
	p, err := ragel.CompileRecordProfiles(s, cookie)
	if err != nil {
		panic(err)
	}
	// The ordinary member alphabet is the URL word alphabet plus a dot.
	// A dot terminates preview eligibility and starts terminal matching.
	t := ragel.RecordTextSpec{Terminal: extensionTails, TerminalFrom: '.', Path: artifactPath, FollowedBy: fieldplan.ExtTail}
	if !spaces {
		t.MemberPreviewMax = 128
	}
	p, err = p.WithText(t)
	if err != nil {
		panic(err)
	}
	return p
}

var execExtOnlyMask = func() *ragel.LiteralMask {
	var specs []ragel.LiteralBit
	for i := 0; i < len(fieldplan.ExecSpellings); {
		j := i
		for j < len(fieldplan.ExecSpellings) && fieldplan.ExecSpellings[j] != '|' {
			j++
		}
		if j > i {
			specs = append(specs, ragel.LiteralBit{Bit: 0, Text: fieldplan.ExecSpellings[i:j]})
		}
		i = j + 1
	}
	m, err := ragel.CompileLiteralMask(specs)
	if err != nil {
		panic(err)
	}
	return m
}()

func RecordForms(plan *ragel.RecordPlan, lexicon *ragel.LiteralMask) *ragel.RecordSubscription {
	r, err := ragel.CompileRecordSubscription(plan, ragel.RecordSpanRule{
		TriggerMask:     [4]uint64{1<<'.' | 1<<'/' | 1<<':', 1 << ('\\' - 64)},
		RejectTerminals: execExtOnlyMask,
		RejectMask:      lexicon})
	if err != nil {
		panic(err)
	}
	return r
}
