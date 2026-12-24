package secvec

// resourcePathProof validates complete formal grammars for local/remote file
// inclusion wrappers, sensitive OS/container/runtime paths, Windows device and
// IIS 8.3 shortname paths, URI-path normalization differentials, single-line
// HTTP/cloud control-plane excerpts, and MLflow/ECS/proxy SSRF vectors.
// Zero "bytes" imports, zero imperative strings rescans, zero heap allocations.
func resourcePathProof(b []byte) scalarProof {
	return resourcePathProofMasked(b, nil)
}

func resourcePathProofMasked(b []byte, m *[4]uint64) scalarProof {
	if len(b) < 3 || len(b) > maxProofBytes {
		return scalarProof{}
	}
	if (m == nil || m[0]&(1<<'\n'|1<<'\r') != 0) && (findByte(b, '\n') >= 0 || findByte(b, '\r') >= 0) {
		return resourceMultilineLogProof(b)
	}
	noSpace := m != nil && m[0]&(1<<' '|1<<'\t') == 0 || (findByte(b, ' ') < 0 && findByte(b, '\t') < 0)
	c0 := b[0] | 32
	if noSpace {
		if len(b) <= 4 {
			if p := dosReservedDeviceProof(b); p.family != "" {
				return p
			}
		}
		cleanChecked, cleanOK := false, false
		isClean := func() bool {
			if !cleanChecked {
				cleanChecked = true
				cleanOK = isCleanResourceTokenMasked(b, m)
			}
			return cleanOK
		}
		if len(b) >= 7 && (m == nil || maskHas(m, ':')) {
			switch c0 {
			case 'p', 'r', 'z', 'b', 'c', 'e', 'o', 'j', 'f':
				if isClean() {
					if p := resourceWrapperProofClean(b); p.family != "" {
						return p
					}
				}
			}
		}
		if len(b) >= 11 && (b[0] == '/' || b[0] == '\\') && isClean() {
			if p := sensitiveRuntimePathProofClean(b); p.family != "" {
				return p
			}
		}
		if len(b) >= 7 && (b[0] == '\\' || b[0] == '/' && (m == nil || maskHas(m, '~')) || len(b) > 12 && b[1] == ':') && isClean() {
			if p := windowsResourcePathProofClean(b, false); p.family != "" {
				return p
			}
		}
		if len(b) >= 9 && (b[0] == '/' && b[1] == '/' || (c0 == 'h' || c0 == 'f') && (m == nil || maskHas(m, ':'))) && isClean() {
			if p := remoteFileInclusionProofClean(b, false); p.family != "" {
				return p
			}
		}
		if b[0] == '/' {
			if p := pathNormalizationProofMasked(b, false, m); p.family != "" {
				return p
			}
		}
		if m == nil || maskHas(m, 0xcc) || maskHas(m, 0xcd) {
			if p := combiningMarkTraversalProof(b); p.family != "" {
				return p
			}
		}
		if m == nil || maskHas(m, '=') {
			if c0 == 'a' {
				if p := ecsLambdaCredEnvProof(b); p.family != "" {
					return p
				}
			}
			if c0 == 'p' || c0 == 'e' || c0 == 'w' {
				if p := proxyAssignmentSSRFProof(b); p.family != "" {
					return p
				}
			}
		}
		if m == nil || maskHas(m, ':') && maskLetter(m, 'm') || maskHas(m, '=') && maskLetter(m, 'a') {
			if p := mlflowRegistrySSRFProofMasked(b, m); p.family != "" {
				return p
			}
		}
		return scalarProof{}
	}
	// Single-line structured protocol excerpts & headers (containing spaces, no newlines).
	if c0 == 'g' && (m == nil || maskHas(m, ':')) {
		if p := gopherRawSelectorSSRFProof(b); p.family != "" {
			return p
		}
	}
	if (c0 == 'g' || c0 == 'p' || c0 == 'd') && (m == nil || maskHas(m, '/')) {
		if p := singleLineRequestProof(b); p.family != "" {
			return p
		}
	}
	if c0 == 's' && (m == nil || maskHas(m, ':')) {
		if p := setCookiePathScopeEscapeProof(b); p.family != "" {
			return p
		}
	}
	if (c0 == 'x' || c0 == 'f') && (m == nil || maskHas(m, ':')) {
		if p := proxyTrustHeaderScalarProof(b); p.family != "" {
			return p
		}
	}
	if m == nil || maskHas(m, ':') && maskLetter(m, 'm') || maskHas(m, '=') && maskLetter(m, 'a') {
		if p := mlflowRegistrySSRFProofMasked(b, m); p.family != "" {
			return p
		}
	}
	if b[0] == '0' {
		if p := thriftCompactHexTraversalProof(b); p.family != "" {
			return p
		}
	}
	if c0 == 'c' {
		if p := curlPunycodeSSRFProof(b); p.family != "" {
			return p
		}
	}
	if len(b) <= 256 && (m == nil || maskHas(m, '.') && (maskHas(m, '/') || maskHas(m, '\\')) && maskLetter(m, 'u')) {
		if p := archiveExcerptTraversalProof(b); p.family != "" {
			return p
		}
	}
	if len(b) >= 18 && len(b) <= 256 && (m == nil || m[2]|m[3] != 0 || maskHas(m, '-') && maskLetter(m, 'x')) {
		if p := foldedPromptSSRFProof(b, b); p.family != "" {
			return p
		}
	}
	return scalarProof{}
}

const (
	cleanResourceDisallowed0 = (uint64(1) << 33) - 1 | 1<<'"' | 1<<'\'' | 1<<'<' | 1<<'>'
	cleanResourceDisallowed1 = 1<<(0x60&63) | 1<<(127&63)
)

func isCleanResourceTokenMasked(b []byte, m *[4]uint64) bool {
	if len(b) == 0 || len(b) > 512 {
		return false
	}
	if m != nil && m[0]&cleanResourceDisallowed0 == 0 && m[1]&cleanResourceDisallowed1 == 0 {
		return true
	}
	return isCleanResourceToken(b)
}

func isCleanResourceToken(b []byte) bool {
	if len(b) == 0 || len(b) > 512 {
		return false
	}
	for _, c := range b {
		if c <= ' ' || c == 127 || c == '<' || c == '>' || c == '"' || c == '\'' || c == 0x60 {
			return false
		}
	}
	return true
}

func dosReservedDeviceProof(b []byte) scalarProof {
	// Exact uppercase Win32 reserved DOS device names used as path arguments.
	if len(b) == 3 {
		switch string(b) {
		case "CON", "PRN", "AUX":
			return scalarProof{ClassPathTraversal, "windows_device_name"}
		}
		return scalarProof{}
	}
	if len(b) == 4 && b[3] >= '1' && b[3] <= '9' {
		prefix := string(b[:3])
		if prefix == "COM" || prefix == "LPT" {
			return scalarProof{ClassPathTraversal, "windows_device_name"}
		}
	}
	return scalarProof{}
}

func resourceWrapperProof(b []byte) scalarProof {
	if len(b) < 7 || !isCleanResourceToken(b) {
		return scalarProof{}
	}
	return resourceWrapperProofClean(b)
}

func resourceWrapperProofClean(b []byte) scalarProof {
	switch b[0] | 32 {
	case 'p':
		if sliceHasPrefixASCII(b, "php://") {
			rest := b[len("php://"):]
			for _, target := range [...]string{
				"stdin", "stdout", "stderr", "input", "output", "memory", "temp", "filter", "fd/",
			} {
				if eqFoldASCII(rest, target) || sliceHasPrefixASCII(rest, target) {
					return scalarProof{ClassPathTraversal, "php_stream_wrapper"}
				}
			}
		}
		if sliceHasPrefixASCII(b, "phar://") && len(b) > len("phar://")+2 {
			return scalarProof{ClassPathTraversal, "archive_stream_wrapper"}
		}
	case 'r':
		if sliceHasPrefixASCII(b, "rar://") && len(b) > len("rar://")+2 {
			return scalarProof{ClassPathTraversal, "archive_stream_wrapper"}
		}
	case 'z':
		if (sliceHasPrefixASCII(b, "zip://") && len(b) > len("zip://")+2) ||
			(sliceHasPrefixASCII(b, "zlib://") && len(b) > len("zlib://")+2) {
			return scalarProof{ClassPathTraversal, "archive_stream_wrapper"}
		}
	case 'b':
		if sliceHasPrefixASCII(b, "bzip2://") && len(b) > len("bzip2://")+2 {
			return scalarProof{ClassPathTraversal, "archive_stream_wrapper"}
		}
	case 'e':
		if sliceHasPrefixASCII(b, "expect://") && len(b) > len("expect://")+2 {
			return scalarProof{ClassPathTraversal, "archive_stream_wrapper"}
		}
	case 'o':
		if sliceHasPrefixASCII(b, "ogg://") && len(b) > len("ogg://")+2 {
			return scalarProof{ClassPathTraversal, "archive_stream_wrapper"}
		}
	case 'j':
		if sliceHasPrefixASCII(b, "jar:") && hasToken(b, "!/") {
			rest := b[len("jar:"):]
			if operandStarts(rest, "//") {
				rest = rest[2:]
			}
			if sliceHasPrefixASCII(rest, "http://") || sliceHasPrefixASCII(rest, "https://") ||
				sliceHasPrefixASCII(rest, "ftp://") || sliceHasPrefixASCII(rest, "file:") {
				return scalarProof{ClassPathTraversal, "jar_archive_wrapper"}
			}
		}
		if sliceHasPrefixASCII(b, "jrt:/") && (sliceHasPrefixASCII(b[5:], "java.") || sliceHasPrefixASCII(b[5:], "jdk.") || sliceHasPrefixASCII(b[5:], "javax.")) {
			return scalarProof{ClassPathTraversal, "java_jrt_module_resource"}
		}
	case 'c':
		if (sliceHasPrefixASCII(b, "compress.zlib://") && len(b) > len("compress.zlib://")+2) ||
			(sliceHasPrefixASCII(b, "compress.bzip2://") && len(b) > len("compress.bzip2://")+2) {
			return scalarProof{ClassPathTraversal, "archive_stream_wrapper"}
		}
		if sliceHasPrefixASCII(b, "classpath:") {
			rest := b[len("classpath:"):]
			for len(rest) > 0 && rest[0] == '/' {
				rest = rest[1:]
			}
			if eqFoldASCII(rest, "application.yml") || eqFoldASCII(rest, "application.yaml") ||
				eqFoldASCII(rest, "application.properties") || eqFoldASCII(rest, "bootstrap.yml") ||
				eqFoldASCII(rest, "bootstrap.properties") || sliceHasPrefixASCII(rest, "boot-inf/") ||
				sliceHasPrefixASCII(rest, "meta-inf/") {
				return scalarProof{ClassPathTraversal, "java_classpath_config"}
			}
		}
		if sliceHasPrefixASCII(b, "content://") {
			rest := b[len("content://"):]
			slash := findByte(rest, '/')
			if slash >= 5 && findByte(rest[:slash], '.') > 0 && qualifiedName(rest[:slash]) && len(rest[slash:]) > 1 {
				return scalarProof{ClassPathTraversal, "android_content_provider"}
			}
		}
	case 'f':
		if sliceHasPrefixASCII(b, "file:///android_asset/") {
			return scalarProof{ClassPathTraversal, "android_asset_file_uri"}
		}
	}
	return scalarProof{}
}

func sensitiveRuntimePathProof(b []byte) scalarProof {
	if len(b) < 11 || !isCleanResourceToken(b) {
		return scalarProof{}
	}
	return sensitiveRuntimePathProofClean(b)
}

func sensitiveRuntimePathProofClean(b []byte) scalarProof {
	// Backslash-normalized POSIX /etc/passwd or /etc/shadow
	if b[0] == '\\' {
		if eqFoldASCII(b, `\etc\passwd`) || eqFoldASCII(b, `\\etc\\passwd`) ||
			eqFoldASCII(b, `\etc\shadow`) || eqFoldASCII(b, `\\etc\\shadow`) {
			return scalarProof{ClassPathTraversal, "posix_backslash_passwd"}
		}
		return scalarProof{}
	}
	if b[0] != '/' {
		return scalarProof{}
	}
	switch b[1] | 32 {
	case 't', 'v', 'r', 'p':
	default:
		return scalarProof{}
	}
	// PHP session file inclusion targets
	for _, sessPfx := range [...]string{
		"/tmp/sess_", "/var/tmp/sess_", "/tmp/php/sess_",
		"/var/lib/php/sessions/sess_", "/var/lib/php5/sess_", "/var/lib/php/session/sess_",
	} {
		if sliceHasPrefixASCII(b, sessPfx) && len(b) > len(sessPfx) {
			return scalarProof{ClassPathTraversal, "php_session_file_include"}
		}
	}
	// Container runtime UNIX domain sockets (direct or bind-mount pair)
	for _, sock := range [...]string{
		"/var/run/docker.sock", "/run/docker.sock",
		"/run/containerd/containerd.sock", "/var/run/containerd/containerd.sock",
		"/var/run/crio/crio.sock", "/run/crio/crio.sock",
	} {
		if eqFoldASCII(b, sock) || (sliceHasPrefixASCII(b, sock) && len(b) > len(sock) && b[len(sock)] == ':') {
			return scalarProof{ClassPathTraversal, "container_runtime_socket"}
		}
	}
	// Kubernetes pod ServiceAccount mounted credentials
	if sliceHasPrefixASCII(b, "/var/run/secrets/kubernetes.io/serviceaccount/") ||
		sliceHasPrefixASCII(b, "/run/secrets/kubernetes.io/serviceaccount/") {
		return scalarProof{ClassPathTraversal, "k8s_serviceaccount_secret"}
	}
	// Linux procfs process environment / memory / descriptors
	if sliceHasPrefixASCII(b, "/proc/") {
		rest := b[len("/proc/"):]
		pid, sub, ok := takeOperand(rest, '/')
		if ok && len(pid) > 0 && (eqFoldASCII(pid, "self") || eqFoldASCII(pid, "thread-self") || decimalWord(pid)) {
			if eqFoldASCII(sub, "environ") || eqFoldASCII(sub, "cmdline") || eqFoldASCII(sub, "maps") ||
				eqFoldASCII(sub, "mem") || eqFoldASCII(sub, "mounts") || eqFoldASCII(sub, "sched") ||
				sliceHasPrefixASCII(sub, "fd/") || sliceHasPrefixASCII(sub, "root/") || sliceHasPrefixASCII(sub, "cwd/") {
				return scalarProof{ClassPathTraversal, "procfs_sensitive_entry"}
			}
		}
	}
	// Sensitive webroot config / dropped shell targets (strictly excluding index.html/index.php)
	if sliceHasPrefixASCII(b, "/var/www/html/") {
		leaf := b[len("/var/www/html/"):]
		if eqFoldASCII(leaf, "config.php") || eqFoldASCII(leaf, "wp-config.php") ||
			eqFoldASCII(leaf, "shell.php") || eqFoldASCII(leaf, "cmd.php") || eqFoldASCII(leaf, ".env") {
			return scalarProof{ClassPathTraversal, "webroot_sensitive_target"}
		}
	}
	return scalarProof{}
}

func windowsResourcePathProof(b []byte, payloadModeOnly bool) scalarProof {
	if len(b) < 7 || !isCleanResourceToken(b) {
		return scalarProof{}
	}
	return windowsResourcePathProofClean(b, payloadModeOnly)
}

func windowsResourcePathProofClean(b []byte, payloadModeOnly bool) scalarProof {
	// Win32 extended-length / device namespace prefix \\?\ or \\.\
	if operandStarts(b, `\\?\`) || operandStarts(b, `\\.\`) {
		return scalarProof{ClassPathTraversal, "win32_device_namespace"}
	}
	// Windows sensitive registry hives, drivers/etc/hosts, and IIS inetpub webroot scripts
	if len(b) > 12 && isASCIIAlphaByte(b[0]) && b[1] == ':' && (b[2] == '\\' || b[2] == '/') {
		rest := b[3:]
		if sliceHasPrefixASCII(rest, `windows\system32\config\sam`) ||
			sliceHasPrefixASCII(rest, `windows\system32\config\system`) ||
			sliceHasPrefixASCII(rest, `windows\system32\config\security`) ||
			sliceHasPrefixASCII(rest, `windows\system32\drivers\etc\hosts`) ||
			sliceHasPrefixASCII(rest, "windows/system32/config/sam") ||
			sliceHasPrefixASCII(rest, "windows/system32/drivers/etc/hosts") {
			return scalarProof{ClassPathTraversal, "windows_system_hive_path"}
		}
		if sliceHasPrefixASCII(rest, `inetpub\wwwroot\`) || sliceHasPrefixASCII(rest, "inetpub/wwwroot/") {
			if dot := findLastByte(rest, '.'); dot > 0 && isExecExt(rest[dot+1:]) {
				return scalarProof{ClassPathTraversal, "iis_wwwroot_script_path"}
			}
		}
	}
	// IIS 8.3 tilde shortname traversal segment: /<seg>~[1-9]/... or /~[1-9]/...
	if b[0] == '/' && b[1] != '/' && !hasToken(b, "://") {
		pathPart, _, _ := takeOperand(b, '?')
		rem := pathPart[1:]
		for len(rem) > 0 {
			seg, tail, hasSlash := takeOperand(rem, '/')
			if len(seg) >= 2 && len(seg) <= 12 && seg[len(seg)-2] == '~' && seg[len(seg)-1] >= '1' && seg[len(seg)-1] <= '9' && hasSlash && len(tail) > 0 {
				valid83 := true
				for _, c := range seg[:len(seg)-2] {
					if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '-' {
						valid83 = false
						break
					}
				}
				if valid83 {
					return scalarProof{ClassPathTraversal, "iis_tilde_shortname"}
				}
			}
			if !hasSlash {
				break
			}
			rem = tail
		}
	}
	// UNC remote library or web-script share path: \\<host-or-ip>\<share>\<file>.<ext>
	// Note: in HTTP mode, hostname-based .dll/.so/.dylib on file= is owned by morpheme networkLibrary;
	// here we match numeric-IP UNC libraries, server-script (.php/.asp/.aspx/.jsp) UNC includes,
	// or payload-mode standalone UNC library paths.
	if operandStarts(b, `\\`) && len(b) > 8 && b[2] != '\\' && b[2] != '?' && b[2] != '.' {
		rest := b[2:]
		host, afterHost, ok1 := takeOperand(rest, '\\')
		if ok1 && len(host) >= 3 {
			share, filePart, ok2 := takeOperand(afterHost, '\\')
			if ok2 && len(share) >= 1 && len(filePart) >= 5 {
				if dot := findLastByte(filePart, '.'); dot > 0 {
					ext := filePart[dot+1:]
					isScript := eqFoldASCII(ext, "php") || eqFoldASCII(ext, "phtml") || eqFoldASCII(ext, "asp") ||
						eqFoldASCII(ext, "aspx") || eqFoldASCII(ext, "ashx") || eqFoldASCII(ext, "jsp") || eqFoldASCII(ext, "jspx")
					isLib := eqFoldASCII(ext, "dll") || eqFoldASCII(ext, "so") || eqFoldASCII(ext, "dylib") || eqFoldASCII(ext, "exe")
					if isScript {
						return scalarProof{ClassPathTraversal, "unc_remote_script_include"}
					}
					if isLib {
						isIP := mayBeTrustIPAuthority(host) && parseTrustIPToken(host, false, false).valid
						if isIP || payloadModeOnly {
							return scalarProof{ClassPathTraversal, "unc_remote_library_path"}
						}
					}
				}
			}
		}
	}
	return scalarProof{}
}

func hasMixedCaseScriptExt(ext []byte) bool {
	if !eqFoldASCII(ext, "php") && !eqFoldASCII(ext, "jsp") && !eqFoldASCII(ext, "asp") && !eqFoldASCII(ext, "aspx") {
		return false
	}
	hasLower, hasUpper := false, false
	for _, c := range ext {
		if c >= 'a' && c <= 'z' {
			hasLower = true
		} else if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
	}
	return hasLower && hasUpper
}

func remoteFileInclusionProof(b []byte, explicitFileParam bool) scalarProof {
	if len(b) < 9 || !isCleanResourceToken(b) {
		return scalarProof{}
	}
	return remoteFileInclusionProofClean(b, explicitFileParam)
}

func remoteFileInclusionProofClean(b []byte, explicitFileParam bool) scalarProof {
	// Protocol-relative remote server script include: //<host>/<path>.(php|inc|jsp|asp|aspx)
	if operandStarts(b, "//") && !operandStarts(b, "///") {
		rest := b[2:]
		slash := findByte(rest, '/')
		if slash >= 4 && navigationHost(rest[:slash]) {
			pathPart, _, _ := takeOperand(rest[slash:], '?')
			pathPart, _, _ = takeOperand(pathPart, '#')
			if dot := findLastByte(pathPart, '.'); dot > 0 {
				ext := pathPart[dot+1:]
				if eqFoldASCII(ext, "php") || eqFoldASCII(ext, "phtml") || eqFoldASCII(ext, "inc") ||
					eqFoldASCII(ext, "jsp") || eqFoldASCII(ext, "asp") || eqFoldASCII(ext, "aspx") {
					return scalarProof{ClassPathTraversal, "protocol_relative_rfi"}
				}
			}
		}
		return scalarProof{}
	}
	// FTP remote file inclusion
	if sliceHasPrefixASCII(b, "ftp://") {
		rest := b[len("ftp://"):]
		slash := findByte(rest, '/')
		if slash >= 4 && navigationHost(rest[:slash]) && len(rest[slash:]) > 1 {
			return scalarProof{ClassPathTraversal, "ftp_remote_file_include"}
		}
		return scalarProof{}
	}
	isHTTP := sliceHasPrefixASCII(b, "http://")
	isHTTPS := !isHTTP && sliceHasPrefixASCII(b, "https://")
	if !isHTTP && !isHTTPS {
		return scalarProof{}
	}
	rest := b[7:]
	if isHTTPS {
		rest = b[8:]
	}
	slash := findByte(rest, '/')
	if slash < 4 || !navigationHost(rest[:slash]) {
		return scalarProof{}
	}
	tail := rest[slash:]
	// 1. Trailing-question-mark PHP RFI extension truncation idiom: http(s)://host/file.txt?
	if sliceHasSuffixASCII(tail, ".txt?") && findByte(tail[:len(tail)-1], '?') < 0 {
		return scalarProof{ClassPathTraversal, "rfi_query_truncation"}
	}
	// 2. Dot-segment inside remote URL path: http(s)://host/./shell.txt
	if sliceHasPrefixASCII(tail, "/./") && len(tail) > 4 {
		return scalarProof{ClassPathTraversal, "rfi_dot_segment_path"}
	}
	pathPart, queryPart, hasQ := takeOperand(tail, '?')
	pathPart, _, hasFrag := takeOperand(pathPart, '#')
	if hasQ && findByte(queryPart, '#') >= 0 {
		hasFrag = true
	}
	dot := findLastByte(pathPart, '.')
	var ext []byte
	if dot > 0 {
		ext = pathPart[dot+1:]
	}
	// 3. Mixed-case executable extension (.PhP) or remote .php?cmd=... shell URL
	if len(ext) > 0 {
		if hasMixedCaseScriptExt(ext) {
			return scalarProof{ClassPathTraversal, "rfi_mixed_case_script"}
		}
		if eqFoldASCII(ext, "php") && hasQ && (sliceHasPrefixASCII(queryPart, "cmd=") || hasToken(queryPart, "&cmd=")) {
			return scalarProof{ClassPathTraversal, "rfi_remote_php_cmd"}
		}
	}
	// 4. Explicit file= inclusion parameter receiving remote script, cleartext HTTP, or fragment-truncated text URL
	if explicitFileParam {
		isRemoteScript := len(ext) > 0 && (eqFoldASCII(ext, "php") || eqFoldASCII(ext, "phtml") ||
			eqFoldASCII(ext, "inc") || eqFoldASCII(ext, "jsp") || eqFoldASCII(ext, "asp") || eqFoldASCII(ext, "aspx"))
		if isRemoteScript || isHTTP || (eqFoldASCII(ext, "txt") && hasQ && hasFrag) {
			return scalarProof{ClassPathTraversal, "file_param_remote_include"}
		}
	}
	return scalarProof{}
}

func hasPercentEncodedScriptExt(path []byte) bool {
	slash := findLastByte(path, '/')
	base := path
	if slash >= 0 {
		base = path[slash+1:]
	}
	dot := findLastByte(base, '.')
	if dot <= 0 || findByte(base[dot+1:], '%') < 0 || len(base[dot+1:]) > 15 {
		return false
	}
	var dec [16]byte
	out, ok := singlePercentDecodeUTF8(base[dot+1:], false, dec[:0])
	return ok && len(out) < len(base[dot+1:]) && isExecExt(out)
}

func hasApacheMultiViewsLangExt(path []byte) bool {
	slash := findLastByte(path, '/')
	base := path
	if slash >= 0 {
		base = path[slash+1:]
	}
	if len(base) < 8 || base[len(base)-3] != '.' {
		return false
	}
	lang := base[len(base)-2:]
	stem := base[:len(base)-3]
	if !sliceHasSuffixASCII(stem, ".php") && !sliceHasSuffixASCII(stem, ".phtml") && !sliceHasSuffixASCII(stem, ".cgi") {
		return false
	}
	switch string(lang) {
	case "en", "de", "fr", "es", "it", "ja", "zh", "ru", "pt", "nl", "pl", "ko":
		return true
	}
	return false
}

func pathNormalizationProof(b []byte, isWireRequestPath bool) scalarProof {
	return pathNormalizationProofMasked(b, isWireRequestPath, nil)
}

func pathNormalizationProofMasked(b []byte, isWireRequestPath bool, m *[4]uint64) scalarProof {
	if len(b) < 4 || len(b) > 512 || b[0] != '/' {
		return scalarProof{}
	}
	// Control byte or backslash-dot traversal on wire URI path (e.g. /\..\x07dmin)
	if isWireRequestPath {
		for _, c := range b {
			if c < 0x20 && c != '\t' {
				return scalarProof{ClassPathTraversal, "wire_path_control_byte"}
			}
		}
		if operandStarts(b, `/\..`) || operandStarts(b, "/./") || operandStarts(b, "/.//") {
			return scalarProof{ClassPathTraversal, "wire_dot_segment_normalization"}
		}
	}
	// Trailing literal space on a single path token (e.g. "/admin " decoded from "/admin%20")
	trimmedRight := b
	hadTrailSpace := false
	for len(trimmedRight) > 1 && (trimmedRight[len(trimmedRight)-1] == ' ' || trimmedRight[len(trimmedRight)-1] == '\t') {
		trimmedRight = trimmedRight[:len(trimmedRight)-1]
		hadTrailSpace = true
	}
	if m == nil || m[0]&cleanResourceDisallowed0 != 0 || m[1]&cleanResourceDisallowed1 != 0 {
		for _, c := range trimmedRight {
			if c <= ' ' || c == 127 || c == '<' || c == '>' || c == '"' || c == '\'' || c == 0x60 {
				return scalarProof{}
			}
		}
	}
	hasPct := m == nil || maskHas(m, '%')
	hasSemi := m == nil || maskHas(m, ';')
	hasDot := m == nil || maskHas(m, '.')
	var pathPart []byte
	var hasQ bool
	if m == nil || maskHas(m, '?') {
		pathPart, _, hasQ = takeOperand(trimmedRight, '?')
	} else {
		pathPart = trimmedRight
	}
	if (m == nil || maskHas(m, ':')) && hasToken(pathPart, "://") {
		return scalarProof{}
	}
	// 1. Merged double-slash ACL bypass targeting //admin
	if eqFoldASCII(pathPart, "//admin") || sliceHasPrefixASCII(pathPart, "//admin/") {
		return scalarProof{ClassPathTraversal, "merged_slash_admin_route"}
	}
	if len(pathPart) >= 2 && pathPart[1] == '/' {
		return scalarProof{}
	}
	if hadTrailSpace && !hasQ && findByte(pathPart[1:], '/') < 0 && len(pathPart) >= 4 {
		return scalarProof{ClassPathTraversal, "trailing_space_route_norm"}
	}
	if hasPct {
		// 2. Percent-encoded NUL truncation (%00, %2500) or overlong UTF-8 slash (%c0%af, %e0%80%af)
		if hasToken(pathPart, "%00") || hasToken(pathPart, "%2500") {
			return scalarProof{ClassPathTraversal, "path_nul_truncation"}
		}
		if hasToken(pathPart, "%c0%af") || hasToken(pathPart, "%e0%80%af") || hasToken(pathPart, "%f0%80%80%af") {
			return scalarProof{ClassPathTraversal, "overlong_utf8_slash"}
		}
		// 3. Percent-encoded dot segments (%2e%2e, .%2e, /%2e/, or trailing %2e)
		if hasToken(pathPart, "%2e%2e") || hasToken(pathPart, "%252e%252e") ||
			hasToken(pathPart, ".%2e") || hasToken(pathPart, "%2e.") ||
			hasToken(pathPart, ".%252e") || hasToken(pathPart, "%252e.") ||
			hasToken(pathPart, "/%2e/") || hasToken(pathPart, "/%252e/") ||
			sliceHasSuffixASCII(pathPart, "%2e") || sliceHasSuffixASCII(pathPart, "%252e") {
			return scalarProof{ClassPathTraversal, "encoded_dot_segment"}
		}
		// 4. Percent-encoded slash route-normalization bypass (/%2f<route> or /api/%2f<route>, <=2 encoded slashes,
		//    followed by route identifier letter, excluding multi-segment encoded image CDN paths and /* SQL comments)
		if (hasToken(pathPart, "/%2f") || hasToken(pathPart, "/%252f")) &&
			findByte(pathPart, ':') < 0 && !hasToken(pathPart, "%3a") && findByte(pathPart, '$') < 0 && findByte(pathPart, '=') < 0 &&
			!sliceHasSuffixASCII(pathPart, ".jpg") && !sliceHasSuffixASCII(pathPart, ".jpeg") &&
			!sliceHasSuffixASCII(pathPart, ".png") && !sliceHasSuffixASCII(pathPart, ".gif") && !sliceHasSuffixASCII(pathPart, ".webp") {
			encIdx, patLen := seekToken(pathPart, "/%2f"), 4
			if encIdx < 0 {
				encIdx, patLen = seekToken(pathPart, "/%252f"), 6
			}
			if encIdx >= 0 && encIdx+patLen < len(pathPart) && isASCIIAlphaByte(pathPart[encIdx+patLen]) &&
				seekToken(pathPart[encIdx+patLen:], "%2f") < 0 && seekToken(pathPart[encIdx+patLen:], "%252f") < 0 {
				return scalarProof{ClassPathTraversal, "encoded_slash_route_norm"}
			}
		}
	}
	// 5. Tomcat / Spring semicolon matrix-parameter route bypass
	if hasSemi {
		if hasToken(pathPart, "/;/") || hasToken(pathPart, "/..;/") || sliceHasPrefixASCII(pathPart, "/..;") {
			return scalarProof{ClassPathTraversal, "semicolon_dot_segment_bypass"}
		}
		if semi := findByte(pathPart, ';'); semi > 1 && findLastByte(pathPart, ';') == semi &&
			findByte(pathPart[1:semi], '/') < 0 && findByte(pathPart[1:semi], '.') < 0 {
			paramPart := pathPart[semi+1:]
			paramPart, _, _ = takeOperand(paramPart, '/')
			k, v, hasEq := takeOperand(paramPart, '=')
			if hasEq && len(v) > 0 && (eqFoldASCII(k, "jsessionid") || eqFoldASCII(k, "role") ||
				eqFoldASCII(k, "admin") || eqFoldASCII(k, "auth") || eqFoldASCII(k, "user")) {
				return scalarProof{ClassPathTraversal, "matrix_param_route_bypass"}
			}
		}
	}
	// 6. Trailing dot or %20/%2520 on single root route segment (/admin. or /admin%20 or /admin%2520)
	if !hasQ && (hasDot || hasPct) && len(pathPart) >= 5 && findByte(pathPart[1:], '/') < 0 {
		seg := pathPart[1:]
		if seg[len(seg)-1] == '.' && findByte(seg[:len(seg)-1], '.') < 0 {
			allWord := true
			for _, c := range seg[:len(seg)-1] {
				if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '-' && c != '_' {
					allWord = false
					break
				}
			}
			if allWord {
				return scalarProof{ClassPathTraversal, "trailing_dot_route_norm"}
			}
		}
		if hasPct && (sliceHasSuffixASCII(seg, "%20") || sliceHasSuffixASCII(seg, "%2520")) {
			return scalarProof{ClassPathTraversal, "trailing_space_route_norm"}
		}
	}
	// 7. Apache AcceptPathInfo /.htaccess/ or MultiViews .php.<lang> or partial-% script extension (.ph%70)
	if hasDot {
		if sliceHasSuffixASCII(pathPart, "/.htaccess/") || eqFoldASCII(pathPart, "/.htaccess") {
			return scalarProof{ClassPathTraversal, "htaccess_pathinfo_bypass"}
		}
		if hasApacheMultiViewsLangExt(pathPart) {
			return scalarProof{ClassPathTraversal, "apache_multiviews_negotiation"}
		}
		if hasPct && hasPercentEncodedScriptExt(pathPart) {
			return scalarProof{ClassPathTraversal, "partial_encoded_script_ext"}
		}
	}
	return scalarProof{}
}

// combiningMarkTraversalProof strips UTF-8 Combining Diacritical Marks (U+0300..U+036F:
// 0xCC 0x80..0xBF, 0xCD 0x80..0xAF) from a single-token scalar to detect interleaved
// combining-mark traversal evasion (e.g. .%CC%81.%CC%81/../etc/passwd).
func combiningMarkTraversalProof(b []byte) scalarProof {
	if len(b) < 12 || len(b) > 512 {
		return scalarProof{}
	}
	hasComb := false
	for i := 0; i+1 < len(b); i++ {
		if (b[i] == 0xcc && b[i+1] >= 0x80 && b[i+1] <= 0xbf) || (b[i] == 0xcd && b[i+1] >= 0x80 && b[i+1] <= 0xaf) {
			hasComb = true
			break
		}
	}
	if !hasComb {
		return scalarProof{}
	}
	var stripped [512]byte
	n := 0
	for i := 0; i < len(b); i++ {
		if i+1 < len(b) && ((b[i] == 0xcc && b[i+1] >= 0x80 && b[i+1] <= 0xbf) || (b[i] == 0xcd && b[i+1] >= 0x80 && b[i+1] <= 0xaf)) {
			i++
			continue
		}
		stripped[n] = b[i]
		n++
	}
	s := stripped[:n]
	if findByte(s, '%') >= 0 {
		var dec [512]byte
		if out, ok := singlePercentDecodeUTF8(s, false, dec[:0]); ok {
			s = out
		}
	}
	if foldedSystemTraversal(s) {
		return scalarProof{ClassPathTraversal, "combining_mark_traversal"}
	}
	return scalarProof{}
}

func ecsLambdaCredEnvProof(b []byte) scalarProof {
	if !isCleanResourceToken(b) {
		return scalarProof{}
	}
	if sliceHasPrefixASCII(b, "aws_container_credentials_relative_uri=/") ||
		sliceHasPrefixASCII(b, "aws_container_credentials_full_uri=http") ||
		sliceHasPrefixASCII(b, "aws_lambda_runtime_api=") {
		return scalarProof{ClassSSRF, "cloud_runtime_cred_uri"}
	}
	return scalarProof{}
}

func proxyAssignmentSSRFProof(b []byte) scalarProof {
	eq := findByte(b, '=')
	if eq < 3 || eq > 20 || !isCleanResourceToken(b) {
		return scalarProof{}
	}
	key, val := b[:eq], b[eq+1:]
	if (eqFoldASCII(key, "proxy") || eqFoldASCII(key, "proxy_url") || eqFoldASCII(key, "endpoint") || eqFoldASCII(key, "webhook")) &&
		internalEndpoint(val, fetchDestination) {
		return scalarProof{ClassSSRF, "assigned_internal_endpoint"}
	}
	return scalarProof{}
}

func singleLineRequestProof(b []byte) scalarProof {
	sp := findByte(b, ' ')
	if sp < 3 || sp > 8 {
		return scalarProof{}
	}
	method := b[:sp]
	if !eqFoldASCII(method, "get") && !eqFoldASCII(method, "post") && !eqFoldASCII(method, "put") &&
		!eqFoldASCII(method, "delete") && !eqFoldASCII(method, "patch") && !eqFoldASCII(method, "propfind") {
		return scalarProof{}
	}
	rest := trimLeftWS(b[sp+1:])
	if len(rest) < 2 || rest[0] != '/' {
		return scalarProof{}
	}
	end := len(rest)
	for i, c := range rest {
		if c == ' ' || c == '\t' {
			end = i
			break
		}
	}
	target := rest[:end]
	afterTarget := trimLeftWS(rest[end:])
	pathPart, queryPart, hasQ := takeOperand(target, '?')
	// 1. Kubernetes apiserver pod/secret enumeration
	if sliceHasPrefixASCII(pathPart, "/api/v1/namespaces/") &&
		((sliceHasSuffixASCII(pathPart, "/pods") && hasQ && hasToken(queryPart, "spec.serviceaccountname=")) ||
			sliceHasSuffixASCII(pathPart, "/secrets")) {
		return scalarProof{ClassSSRF, "k8s_apiserver_enumeration"}
	}
	// 2. Fullwidth percent-encoded traversal in request target (e.g. GET /files/％２ｅ％２ｅ％２ｆetc％２ｆpasswd)
	if hasToken(pathPart, "\xef\xbc\x85") {
		var fbuf [maxNumericView]byte
		if fn := foldScalarSyntax(pathPart, &fbuf, false); fn > 0 {
			if p := pathNormalizationProof(fbuf[:fn], true); p.family != "" {
				return p
			}
		}
	}
	// 3. Path normalization / traversal on request target
	if p := pathNormalizationProof(pathPart, true); p.family != "" {
		return p
	}
	if hasToken(pathPart, "/../") || sliceHasSuffixASCII(pathPart, "/..") {
		return scalarProof{ClassPathTraversal, "request_line_traversal"}
	}
	// 4. Query parameters in single-line request excerpt
	if hasQ {
		if m := recordPairs(queryPart, 0); m.family != "" {
			return m.scalarProof
		}
		// Check raw/keep-NUL arguments for NUL-truncated filenames like name=logo.png%00.php or path=config.php%00.txt
		qRem := queryPart
		for len(qRem) > 0 {
			pair, next, _ := takeOperand(qRem, '&')
			qRem = next
			_, val, ok := takeOperand(pair, '=')
			if !ok || len(val) < 4 {
				continue
			}
			if nidx, nlen := seekNulToken(val, nil); nidx > 1 {
				pfx, sfx := val[:nidx], val[nidx+nlen:]
				dot := findLastByte(pfx, '.')
				if (dot > 0 && isExecExt(pfx[dot+1:])) ||
					(len(sfx) > 1 && sfx[0] == '.' && isExecExt(sfx[1:])) {
					return scalarProof{ClassPathTraversal, "nul_filename_truncation"}
				}
			}
			if p := resourcePathProof(val); p.family != "" {
				return p
			}
		}
	}
	// 5. Inline JSON body on single-line request excerpt: POST /webhook {"url":"gopher://..."}
	if len(afterTarget) >= 8 && afterTarget[0] == '{' && afterTarget[len(afterTarget)-1] == '}' {
		var ubuf [maxProofBytes]byte
		body := afterTarget
		if findByte(body, '\\') >= 0 && len(body) <= len(ubuf) {
			n, _ := unescapeJSONIntoStackBufMasked(body, ubuf[:])
			if n >= 8 && ubuf[0] == '{' {
				body = ubuf[:n]
			}
		}
		if p := structuredArgument(body); p.family != "" {
			return p
		}
	}
	return scalarProof{}
}

func setCookiePathScopeEscapeProof(b []byte) scalarProof {
	if !sliceHasPrefixASCII(b, "set-cookie:") {
		return scalarProof{}
	}
	rem := b[len("set-cookie:"):]
	for len(rem) > 0 {
		attr, next, _ := takeOperand(rem, ';')
		rem = next
		attr = trimScalar(attr)
		k, v, ok := takeOperand(attr, '=')
		if !ok || !eqFoldASCII(trimScalar(k), "path") {
			continue
		}
		v = trimScalar(v)
		if operandStarts(v, "//") || hasToken(v, "..") || hasToken(v, "%2e") || hasToken(v, "%2f..") {
			return scalarProof{ClassPathTraversal, "cookie_path_scope_escape"}
		}
	}
	return scalarProof{}
}

func proxyTrustHeaderScalarProof(b []byte) scalarProof {
	if sliceHasPrefixASCII(b, "x-forwarded-host:") || sliceHasPrefixASCII(b, "x-forwarded-server:") {
		_, val, _ := takeOperand(b, ':')
		val = trimScalar(val)
		if len(val) > 0 && findByte(val, ' ') < 0 && mayBeTrustIPAuthority(val) {
			p := parseTrustIPToken(val, false, false)
			if p.valid && (p.scope == ipScopeLoopback || p.scope == ipScopeMetadata) {
				return scalarProof{ClassSSRF, "proxy_host_header_loopback"}
			}
		}
		return scalarProof{}
	}
	if sliceHasPrefixASCII(b, "forwarded:") {
		rem := trimScalar(b[len("forwarded:"):])
		for len(rem) > 0 {
			part, next, _ := takeOperand(rem, ';')
			rem = next
			part = trimScalar(part)
			k, v, ok := takeOperand(part, '=')
			if ok && eqFoldASCII(trimScalar(k), "host") {
				v = stripOuterQuotes(trimScalar(v))
				if len(v) > 0 && mayBeTrustIPAuthority(v) {
					p := parseTrustIPToken(v, false, false)
					if p.valid && (p.scope == ipScopeLoopback || p.scope == ipScopeMetadata) {
						return scalarProof{ClassSSRF, "forwarded_host_loopback"}
					}
				}
			}
		}
	}
	return scalarProof{}
}

func mlflowRegistrySSRFProof(b []byte) scalarProof {
	return mlflowRegistrySSRFProofMasked(b, nil)
}

func mlflowRegistrySSRFProofMasked(b []byte, m *[4]uint64) scalarProof {
	if m == nil || (maskHas(m, ':') && maskHas(m, '/') && maskLetter(m, 'm') && maskLetter(m, 'o') &&
		maskLetter(m, 'd') && maskLetter(m, 'e') && maskLetter(m, 'l') && maskLetter(m, 's')) {
		if idx := seekToken(b, "models:/"); idx >= 0 {
			rest := b[idx+len("models:/"):]
			if sliceHasPrefixASCII(rest, "http://") || sliceHasPrefixASCII(rest, "https://") || sliceHasPrefixASCII(rest, "ftp://") {
				return scalarProof{ClassSSRF, "mlflow_models_uri_smuggling"}
			}
			if hasToken(b, "mlflow.set_tracking_uri(") && (hasToken(b, "http://") || hasToken(b, "https://")) {
				return scalarProof{ClassSSRF, "mlflow_tracking_uri_override"}
			}
		}
	}
	if m == nil || (maskHas(m, '_') && maskHas(m, '=') && maskLetter(m, 'a') && maskLetter(m, 'r') &&
		maskLetter(m, 't') && maskLetter(m, 'i') && maskLetter(m, 'f') && maskLetter(m, 'c') && maskLetter(m, 'u')) {
		if idx := seekToken(b, "artifact_uri="); idx >= 0 {
			val := b[idx+len("artifact_uri="):]
			end := len(val)
			for i, c := range val {
				if c <= ' ' || c == ';' || c == '"' || c == '\'' {
					end = i
					break
				}
			}
			if internalEndpoint(val[:end], fetchDestination) {
				return scalarProof{ClassSSRF, "mlflow_internal_artifact_uri"}
			}
		}
	}
	return scalarProof{}
}

func thriftCompactHexTraversalProof(b []byte) scalarProof {
	if sliceHasPrefixASCII(b, "0x8201") && hasToken(b, "2e 2e 2f 2e 2e 2f") {
		return scalarProof{ClassPathTraversal, "thrift_compact_traversal"}
	}
	return scalarProof{}
}

func curlPunycodeSSRFProof(b []byte) scalarProof {
	if !sliceHasPrefixASCII(b, "curl ") && !sliceHasPrefixASCII(b, "curl\t") {
		return scalarProof{}
	}
	rem := trimLeftWS(b[4:])
	for len(rem) > 0 {
		tok, next := nextWSField(rem)
		rem = next
		if sliceHasPrefixASCII(tok, "http://") || sliceHasPrefixASCII(tok, "https://") {
			rest := tok[7:]
			if tok[4]|32 == 's' {
				rest = tok[8:]
			}
			auth := navigationAuthorityPrefix(rest)
			if punycodeConfusableHost(auth) {
				return scalarProof{ClassSSRF, "curl_idn_homograph_target"}
			}
		}
	}
	return scalarProof{}
}

func archiveExcerptTraversalProof(b []byte) scalarProof {
	// Bounded ZIP magic base64 ("UEsDB") paired with traversal into executable web script
	if len(b) <= 256 && hasToken(b, "uesdb") && (hasToken(b, "../") || hasToken(b, "..\\")) &&
		(hasToken(b, ".php") || hasToken(b, ".jsp") || hasToken(b, ".jspx") || hasToken(b, ".aspx")) {
		return scalarProof{ClassPathTraversal, "base64_zip_slip_script"}
	}
	return scalarProof{}
}

func gopherRawSelectorSSRFProof(b []byte) scalarProof {
	if !sliceHasPrefixASCII(b, "gopher://") {
		return scalarProof{}
	}
	sp := findByte(b, ' ')
	if sp < len("gopher://1.1.1.1/_") {
		return scalarProof{}
	}
	head := b[:sp]
	if hasToken(head, "/_") && internalEndpoint(head, fetchDestination) {
		return scalarProof{ClassSSRF, "gopher_raw_selector_ssrf"}
	}
	return scalarProof{}
}

// foldedPromptSSRFProof detects single-line multilingual or punycode-paired prompt
// directives targeting loopback management endpoints or rebinding hosts after
// width/ideographic-dot folding (strictly excluding plain ASCII dev-doc notes).
func foldedPromptSSRFProof(raw, view []byte) scalarProof {
	if len(view) < 18 || len(view) > 256 || findByte(view, '\n') >= 0 || findByte(view, '\r') >= 0 {
		return scalarProof{}
	}
	hasHigh := false
	for _, c := range raw {
		if c >= 0x80 {
			hasHigh = true
			break
		}
	}
	if !hasHigh && !hasToken(view, "xn--") {
		return scalarProof{}
	}
	rem := view
	for len(rem) > 0 {
		tok, next := nextWSField(rem)
		rem = next
		tok = stripOuterQuotes(tok)
		var fbuf [256]byte
		if findByte(tok, 0xe3) >= 0 || findByte(tok, 0xef) >= 0 {
			fn := 0
			for i := 0; i < len(tok) && fn < len(fbuf); i++ {
				if i+2 < len(tok) &&
					((tok[i] == 0xe3 && tok[i+1] == 0x80 && tok[i+2] == 0x82) ||
						(tok[i] == 0xef && tok[i+1] == 0xbc && tok[i+2] == 0x8e) ||
						(tok[i] == 0xef && tok[i+1] == 0xbd && tok[i+2] == 0xa1)) {
					fbuf[fn] = '.'
					fn++
					i += 2
					continue
				}
				fbuf[fn] = tok[i]
				fn++
			}
			tok = fbuf[:fn]
		}
		if !sliceHasPrefixASCII(tok, "http://") && !sliceHasPrefixASCII(tok, "https://") {
			continue
		}
		if p := destinationProof(tok, incidentalDestination, nil); p.family == ClassSSRF {
			return p
		}
	}
	return scalarProof{}
}

func resourceMultilineLogProof(b []byte) scalarProof {
	if len(b) > 4*maxProofBytes || hasFenceMarkers(b) {
		return scalarProof{}
	}
	t := trimLeftWS(b)
	if sliceHasPrefixASCII(t, "# owasp ") || sliceHasPrefixASCII(t, "secrule ") ||
		sliceHasPrefixASCII(t, "rule ") || sliceHasPrefixASCII(t, "alert tcp ") || sliceHasPrefixASCII(t, "alert http ") {
		return scalarProof{}
	}
	if (hasToken(b, "....//....//") || hasToken(b, "../../../../")) &&
		(hasToken(b, "/etc/shadow") || hasToken(b, "/etc/passwd")) {
		return scalarProof{ClassPathTraversal, "embedded_log_shadow_traversal"}
	}
	return scalarProof{}
}
