package secvec

import "github.com/yaklang/minirehs/ragel"

type reactiveProtocolIOSpec struct {
	cmdMask        [4]uint64
	uploadMask     [4]uint64
	pathMask       [4]uint64
	hppMask        [4]uint64
	serverMask     [4]uint64
	jsonParserMask [4]uint64
	anyMask        [4]uint64

	uploadExtMask  [4]uint64
	uploadCfgMask  [4]uint64
	uploadPartMask [4]uint64
	cmdShellRule   ragel.MorphemeRuleID
	objDeserRule   ragel.MorphemeRuleID
}

func registerReactiveProtocolIO(b *ragel.Builder, s *embedRulesSpec) {
	p := &s.reactive.proto
	add := func(dst *[4]uint64, name string, steps ...ragel.MorphemeStep) ragel.MorphemeRuleID {
		id := b.AddMorphemeRule(name, steps...)
		reactiveSetRuleBit(dst, id)
		reactiveSetRuleBit(&p.anyMask, id)
		return id
	}

	// 1. Upload extensions, configuration directives, and multipart headers (3 classes).
	clsUploadExt := b.MorphemeClass("proto_upload_ext",
		"pl", "sh", "php", "pht", "asp", "asa", "cer", "cdx",
		"jsp", "war", "exe", "dll", "bat", "cmd", "msi", "scr",
		"vbs", "ps1", "cgi", "vsi", "cfm", "cfc", "hta", "cpl",
		"php3", "php4", "php5", "php6", "php7", "php8",
		"phar", "phps", "aspx", "ashx", "asmx", "asax",
		"jspx", "jspf", "jspa", "phtml",
		"htaccess", "htpasswd", "web", "config", "user", "ini",
		"svg", "shtml", "xhtml", "inc",
	)
	clsUploadCfg := b.MorphemeClass("proto_upload_cfg",
		"addtype", "addhandler", "sethandler", "forcetype",
		"auto_prepend_file", "auto_append_file", "allow_url_include",
		"php_value", "php_flag", "php_admin_value", "php_admin_flag",
		"open_basedir", "include_path", "options", "errordocument",
		"setenv", "setenvif", "setenvifnocase", "rewritemap", "rewriterule",
		"fastcgi_pass", "configuration", "httphandlers", "handlers",
		"mkcol", "move", "copy", "proppatch", "post", "put",
		"upload_dir", "target_dir", "linkname", "ustar", "pk",
	)
	clsUploadADS := b.MorphemeClass("proto_upload_ads", "data", "index_allocation")

	rDotExt := add(&p.uploadMask, "proto_upload_dot_ext",
		ragel.MorphStepIdentClass(clsUploadExt).Adjacent().Lookbehind(1, ragel.MorphLBPrevChEq, '.'))
	reactiveSetRuleBit(&p.uploadExtMask, rDotExt)

	rADS := add(&p.uploadMask, "proto_upload_ntfs_ads",
		ragel.MorphStepIdentClass(clsUploadADS).Adjacent().Lookbehind(1, ragel.MorphLBPrevChEq, '$'))
	reactiveSetRuleBit(&p.uploadExtMask, rADS)

	rCfg := add(&p.uploadMask, "proto_upload_cfg", ragel.MorphStepClass(clsUploadCfg))
	reactiveSetRuleBit(&p.uploadCfgMask, rCfg)

	rCDisp := add(&p.uploadMask, "proto_upload_cdisp",
		ragel.MorphStepIdentWord(b.MorphemeWord("disposition")).Adjacent().Lookbehind(1, ragel.MorphLBPrevChEq, '-'))
	reactiveSetRuleBit(&p.uploadPartMask, rCDisp)
	reactiveSetRuleBit(&p.hppMask, rCDisp)

	rFname := add(&p.uploadMask, "proto_upload_filename", ragel.MorphStepWord(b.MorphemeWord("filename")))
	reactiveSetRuleBit(&p.uploadPartMask, rFname)

	rH2Method := add(&p.uploadMask, "proto_upload_h2_method",
		ragel.MorphStepIdentWord(b.MorphemeWord("method")).Adjacent().Lookbehind(1, ragel.MorphLBPrevChEq, ':'),
		ragel.MorphStepPunct(':').Adjacent())
	reactiveSetRuleBit(&p.uploadPartMask, rH2Method)
	reactiveSetRuleBit(&p.hppMask, rH2Method)

	add(&p.uploadMask, "proto_upload_ctype",
		ragel.MorphStepIdentWord(b.MorphemeWord("type")).Adjacent().Lookbehind(1, ragel.MorphLBPrevChEq, '-'))

	// 2. HPP authority keys and HTTP smuggling / trust headers (2 classes).
	clsHPPKey := b.MorphemeClass("proto_hpp_key",
		"role", "roles", "user_role", "account_role", "scope",
		"permission", "permissions", "privilege", "privileges",
		"group", "type", "access_level", "level", "tier",
		"admin", "is_admin", "isadmin", "superuser",
		"debug", "debug_mode", "auth", "authorized",
		"access", "visibility", "action", "op", "operation",
		"status", "approved", "verified", "authenticated",
		"cmd", "command", "exec",
		"price", "unit_price", "amount", "total", "cost",
		"_method", "http_method", "method", "content_length",
	)
	clsHPPHdr := b.MorphemeClass("proto_hpp_hdr",
		"chunked", "xchunked", "host", "forwarded", "upgrade",
		"trailer", "te", "pri", "connect", "trace", "track",
		"http", "bearer", "alg", "kid", "jku", "x5u", "websocket", "h2c",
	)

	add(&p.hppMask, "proto_hpp_auth_eq",
		ragel.MorphStepPunct('=').Lookbehind(1, ragel.MorphLBPrevClassBit, uint16(clsHPPKey)))
	add(&p.hppMask, "proto_hpp_auth_brack",
		ragel.MorphStepPunct('[').Lookbehind(1, ragel.MorphLBPrevClassBit, uint16(clsHPPKey)))
	add(&p.hppMask, "proto_hpp_hdr_tok", ragel.MorphStepClass(clsHPPHdr))
	add(&p.hppMask, "proto_hpp_cl",
		ragel.MorphStepIdentWord(b.MorphemeWord("length")).Adjacent().Lookbehind(1, ragel.MorphLBPrevChEq, '-'))
	add(&p.hppMask, "proto_hpp_te",
		ragel.MorphStepIdentWord(b.MorphemeWord("encoding")).Adjacent().Lookbehind(1, ragel.MorphLBPrevChEq, '-'))
	rFwd := add(&p.hppMask, "proto_hpp_xff",
		ragel.MorphStepIdentWord(b.MorphemeWord("forwarded")).Adjacent().Lookbehind(1, ragel.MorphLBPrevChEq, '-'))
	add(&p.hppMask, "proto_hpp_ip",
		ragel.MorphStepIdentWord(b.MorphemeWord("ip")).Adjacent().Lookbehind(1, ragel.MorphLBPrevChEq, '-'))
	add(&p.hppMask, "proto_hpp_xhmo",
		ragel.MorphStepIdentWord(b.MorphemeWord("override")).Adjacent().Lookbehind(1, ragel.MorphLBPrevChEq, '-'))

	// 3. Server script keywords and request/superglobal sinks (2 classes).
	clsServerKw := b.MorphemeClass("proto_server_kw",
		"php", "eval", "assert", "system", "passthru", "shell_exec",
		"popen", "proc_open", "pcntl_exec", "create_function",
		"call_user_func", "call_user_func_array", "preg_replace",
		"file_put_contents", "move_uploaded_file",
		"runtime", "getruntime", "processbuilder", "execute",
		"wscript", "createobject",
		"webservice", "webhandler", "assembly", "executeglobal",
		"classloader", "loadclass", "child_process",
		"exec", "execsync", "spawn", "spawnsync", "execfile", "execfilesync",
		"constructor", "function", "process", "spawn_sync", "fromcharcode",
		"groovyshell", "evaluate", "loadstring", "kernel", "subprocess",
		"pkgutil", "compile", "qx", "frombase64string", "downloadstring",
		"webclient", "powershell", "iex", "chr", "sh", "bash",
	)
	clsServerVar := b.MorphemeClass("proto_server_var",
		"_get", "_post", "_request", "_cookie", "argv",
		"pagecontext", "request", "response",
	)

	add(&p.serverMask, "proto_srv_kw", ragel.MorphStepClass(clsServerKw))
	add(&p.serverMask, "proto_srv_dollar_var",
		ragel.MorphStepIdentClass(clsServerVar).Adjacent().Lookbehind(1, ragel.MorphLBPrevChEq, '$'))
	add(&p.serverMask, "proto_srv_var_dot",
		ragel.MorphStepPunct('.').Lookbehind(1, ragel.MorphLBPrevClassBit, uint16(clsServerVar)))
	add(&p.serverMask, "proto_srv_var_brack",
		ragel.MorphStepPunct('[').Lookbehind(1, ragel.MorphLBPrevClassBit, uint16(clsServerVar)))
	add(&p.serverMask, "proto_srv_var_call", ragel.MorphStepIdentClass(clsServerVar).AsCallee())

	// 4. Shell / command launch binaries and options (3 classes).
	clsCmdShell := b.MorphemeClass("proto_cmd_shell",
		"sh", "ash", "bash", "dash", "ksh", "zsh", "mksh", "csh", "tcsh", "fish",
	)
	clsCmdBin := b.MorphemeClass("proto_cmd_bin",
		"id", "whoami", "uname", "pwd", "hostname", "groups", "env", "printenv",
		"ls", "cat", "sleep", "su", "busybox", "curl", "wget", "nc", "ncat",
		"netcat", "socat", "ping", "ping6", "nslookup", "dig", "host", "getent",
		"find", "findstr", "chmod", "mv", "cp", "dd", "rm", "mkdir", "rmdir",
		"touch", "tar", "ssh", "eval", "exec", "set", "while", "nice", "stdbuf",
		"flock", "make", "script", "parallel", "nohup", "tclsh", "base64",
		"printf", "echo", "cmd", "powershell", "pwsh", "certutil", "bitsadmin",
		"mshta", "rundll32", "regsvr32", "wmic", "cscript", "wscript",
		"ipconfig", "systeminfo", "tasklist", "dir", "iex",
	)
	clsCmdOpt := b.MorphemeClass("proto_cmd_opt",
		"proxycommand", "write18", "input", "ifs", "bash_env", "checkpoint",
	)

	p.cmdShellRule = add(&p.cmdMask, "proto_cmd_shell", ragel.MorphStepIdentClass(clsCmdShell))
	add(&p.cmdMask, "proto_cmd_bin", ragel.MorphStepClass(clsCmdBin))
	add(&p.cmdMask, "proto_cmd_opt", ragel.MorphStepClass(clsCmdOpt))

	// 5. Resource wrapper schemes, sensitive paths, and SSRF tokens (2 classes).
	clsPathScheme := b.MorphemeClass("proto_path_scheme",
		"php", "phar", "rar", "zip", "zlib", "bzip2", "compress", "expect",
		"ogg", "jar", "jrt", "classpath", "content", "file", "ftp",
		"http", "https", "gopher", "models",
	)
	clsPathSeg := b.MorphemeClass("proto_path_seg",
		"etc", "passwd", "shadow", "hosts", "proc", "self", "environ", "cmdline",
		"maps", "mounts", "docker", "containerd", "crio", "secrets", "kubernetes",
		"serviceaccount", "spool", "cron", "root", "www", "windows", "system32",
		"inetpub", "wwwroot", "con", "prn", "aux",
		"com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
		"lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
		"jsessionid", "htaccess",
		"aws_container_credentials_relative_uri",
		"aws_container_credentials_full_uri",
		"aws_lambda_runtime_api",
		"proxy", "proxy_url", "endpoint", "webhook", "artifact_uri", "uesdb", "curl",
		"get", "post", "put", "delete", "patch", "propfind", "forwarded", "x8201",
	)

	add(&p.pathMask, "proto_path_scheme",
		ragel.MorphStepPunct(':').Adjacent().Lookbehind(1, ragel.MorphLBPrevClassBit, uint16(clsPathScheme)))
	add(&p.pathMask, "proto_path_seg", ragel.MorphStepClass(clsPathSeg))
	add(&p.pathMask, "proto_path_set_cookie",
		ragel.MorphStepIdentWord(b.MorphemeWord("cookie")).Adjacent().Lookbehind(1, ragel.MorphLBPrevChEq, '-'))
	reactiveSetRuleBit(&p.pathMask, rFwd)

	// 6. JSON parser-differential & object/deserialization gadget triggers (2 classes).
	clsJSONKey := b.MorphemeClass("proto_json_key",
		"$ref", "$defs", "$id", "ref", "defs", "definitions",
		"anyof", "oneof", "allof", "properties", "type",
		"cmd", "command", "exec", "admin", "is_admin", "role",
		"action", "user", "username", "scope", "_method",
		"nan", "infinity",
	)
	clsObjDeser := b.MorphemeClass("proto_obj_deser",
		"deserialize", "classloader", "prototype", "__proto__", "constructor",
		"serialize_handler", "php_session_upload_progress",
		"__viewstate", "__eventvalidation", "validation", "enableviewstatemac",
		"priorityqueue", "hashmap", "stdclass", "ysoserial",
		"dgcimpl_stub", "remoteobjectinvocationhandler", "serialize",
		"nd_func", "channelservices", "objectinputstream", "objectmapper",
		"xstream", "setregistrationrequired", "kryo", "marshal",
		"__lambda__", "keras", "onnx", "onnxruntime", "torch",
		"tokenizer_config", "hessian", "gasv", "ywnlzdawwdu", "java",
	)

	add(&p.jsonParserMask, "proto_json_key", ragel.MorphStepClass(clsJSONKey))
	p.objDeserRule = add(&p.anyMask, "proto_obj_deser", ragel.MorphStepClass(clsObjDeser))
}
