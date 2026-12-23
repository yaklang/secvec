package secvec

import "bytes"

// A path or an executable extension alone is insufficient. Bind a
// resource to an option that can consume that type of object. A URL in
// a description, query string or unrelated argument is not a source.
func nativeFile(w []byte, suffixes ...string) bool {
	if !nativePath(w) {
		return false
	}
	return fileType(w, suffixes...)
}

func fileType(w []byte, suffixes ...string) bool {
	for _, suffix := range suffixes {
		if len(w) > len(suffix) && hasSuffixFoldASCII(w, suffix) {
			return true
		}
	}
	return false
}

func remoteFile(w []byte, suffixes ...string) bool {
	if len(w) < 9 || !sliceHasPrefixASCII(w, "http://") && !sliceHasPrefixASCII(w, "https://") {
		return false
	}
	if i := bytes.IndexAny(w, "?#"); i >= 0 {
		w = w[:i]
	}
	if !browserAuthority(w) {
		return false
	}
	_, authority, _ := bytes.Cut(w, []byte("://"))
	_, path, ok := bytes.Cut(authority, []byte("/"))
	return ok && len(path) > 0 && (len(suffixes) == 0 || fileType(path, suffixes...))
}

func remoteOption(w []byte, key string, suffixes ...string) bool {
	if !hasPrefixFoldASCII(w, key) {
		return false
	}
	uri := w[len(key):]
	if len(uri) >= 2 && uri[0] == '"' && uri[len(uri)-1] == '"' {
		uri = uri[1 : len(uri)-1]
	}
	return remoteFile(uri, suffixes...)
}

func (a *nativeArgs) downloadPipe(b []byte) bool {
	if a.name != "curl" || a.n < 1 {
		return false
	}
	for i, r := range a.slots[:a.n] {
		w := b[r.lo:r.hi]
		if i == a.n-1 {
			return remoteFile(w)
		}
		if len(w) < 2 || w[0] != '-' || !nativeName(w[1:]) {
			return false
		}
	}
	return false
}

// An ordinary scheduled task can run a script by absolute name.
// Require a path component associated with staged input. This signal
// never suppresses a decision in a different part of the detector.
func stagedNativeFile(w []byte) bool {
	for i := 0; i < len(w); {
		j := bytes.IndexAny(w[i:], "/\\")
		if j < 0 {
			return false
		}
		dir := w[i : i+j]
		if eqFoldASCII(dir, "temp") || eqFoldASCII(dir, "tmp") || eqFoldASCII(dir, "downloads") || eqFoldASCII(dir, "public") || eqFoldASCII(dir, "cache") {
			return true
		}
		i += j + 1
	}
	return false
}

func (a *nativeArgs) artifact(w [][]byte) bool {
	n := len(w)
	if n == 0 {
		return false
	}
	eq := func(i int, s string) bool { return i < n && eqFoldASCII(w[i], s) }
	last := w[n-1]
	switch a.name {
	case "mshta":
		return n == 1 && (remoteFile(last, ".hta") || stagedNativeFile(last) && nativeFile(last, ".hta"))
	case "hh":
		return n == 1 && remoteFile(last, ".chm")
	case "script":
		for _, x := range w[:n-1] {
			if !bytes.HasPrefix(x, []byte("//")) || !(nativeName(x[2:]) || hasPrefixFoldASCII(x, "//e:") && nativeName(x[4:])) {
				return false
			}
		}
		return stagedNativeFile(last) && nativeFile(last, ".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh")
	case "msiexec":
		source := false
		for i := 0; i < n; i++ {
			switch {
			case eq(i, "/i"), eq(i, "/package"), eq(i, "/a"):
				if source || i+1 >= n || !remoteFile(w[i+1], ".msi", ".msp") {
					return false
				}
				i++
				source = true
			case eq(i, "/quiet"), eq(i, "/qn"), eq(i, "/q"), eq(i, "/norestart"), eq(i, "/passive"):
			default:
				return false
			}
		}
		return source
	case "certutil":
		return n == 3 && (eq(0, "-decode") || eq(0, "-decodehex")) && (nativePath(w[1]) || nativeName(w[1])) && (nativePath(last) || nativeName(last)) && fileType(last, ".exe", ".dll", ".ps1", ".bat", ".cmd")
	case "curl":
		return n == 3 && remoteFile(w[0]) && (eq(1, "-o") || eq(1, "--output")) && nativeFile(last, ".exe", ".dll", ".ps1", ".bat", ".cmd")
	case "bitsadmin":
		if n < 5 || !eq(0, "/transfer") || !remoteFile(w[n-2]) || !nativeFile(last, ".exe", ".dll", ".ps1", ".bat", ".cmd") {
			return false
		}
		for i := 2; i < n-2; i++ {
			if eq(i, "/priority") && i+1 < n-2 && nativeName(w[i+1]) {
				i++
				continue
			}
			if !eq(i, "/download") {
				return false
			}
		}
		return true
	case "regsvr32":
		if !fileType(last, ".dll") {
			return false
		}
		source := nativePath(last)
		for i, x := range w[:n-1] {
			if remoteOption(x, "/i:", ".sct") {
				source = true
				continue
			}
			if !eq(i, "/s") && !eq(i, "/n") && !eq(i, "/u") {
				return false
			}
		}
		return source
	case "rundll32":
		dll, method, ok := bytes.Cut(w[0], []byte(","))
		if !ok || !fileType(dll, ".dll") || !nativeName(method) {
			return false
		}
		if n == 1 {
			return nativePath(dll) && stagedNativeFile(dll)
		}
		if n == 2 {
			path, _, _ := bytes.Cut(w[1], []byte(","))
			return nativeFile(path, ".inf") || remoteFile(path)
		}
		return n == 4 && decimalWord(w[1]) && nativePath(w[2]) && nativeName(w[3])
	case "pcalua":
		return (n == 2 && eq(0, "-a") || n == 3 && eq(0, "-m") && eq(1, "-a")) && nativeFile(last, ".exe")
	case "msbuild":
		return n == 2 && nativeFile(w[0], ".csproj", ".proj", ".xml") && hasPrefixFoldASCII(last, "/p:") && bytes.IndexByte(last, '=') > 3
	case "cdb":
		return n == 3 && eq(0, "-cf") && nativePath(w[1]) && fileType(last, ".exe")
	case "installutil":
		return n >= 1 && nativeFile(last, ".exe", ".dll") && (n == 1 || eq(n-2, "/u"))
	case "mavinject":
		return n == 3 && decimalWord(w[0]) && eq(1, "/injectrunning") && nativeFile(last, ".dll")
	case "odbcconf":
		return n == 3 && eq(0, "/a") && eq(1, "{regsvr") && last[len(last)-1] == '}' && nativeFile(last[:len(last)-1], ".dll")
	case "xwizard":
		return n == 3 && eq(0, "RunWizard") && len(w[1]) == 38 && w[1][0] == '{' && w[1][37] == '}' && nativeFile(last, ".dll")
	}
	return false
}
