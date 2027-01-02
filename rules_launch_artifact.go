package secvec

import "github.com/yaklang/secvec/internal/fieldplan"

// A path or an executable extension alone is insufficient. Bind a
// resource to an option that can consume that type of object. A URL in
// a description, query string or unrelated argument is not a source.
func nativeFile(w []byte, suffixes ...string) bool {
	if !fieldplan.TokenUnit(w).HasAny(fieldplan.UnitNativePath) {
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
	rest, ok := networkReference(w)
	// A typed file operand can live on an unqualified intranet host.
	// Do not extend generic links or transfer destinations to such names.
	if !ok && len(suffixes) > 0 {
		i := 7
		if w[4] == 's' || w[4] == 'S' {
			i++
		}
		host, _, slash := takeOperand(w[i:], '/')
		if slash && len(host) <= 63 && fieldplan.TokenUnit(host).HasAny(fieldplan.UnitNativeName) && findByte(host, '.') < 0 && host[len(host)-1] != '-' {
			rest, ok = w[i+len(host):], true
		}
	}
	if !ok || len(rest) < 2 || rest[0] != '/' {
		return false
	}
	i := 1
	for i < len(rest) && rest[i] != '?' && rest[i] != '#' {
		i++
	}
	return i > 1 && (len(suffixes) == 0 || fileType(rest[1:i], suffixes...))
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

func (a *launchArgs) downloadPipe(b []byte) bool {
	if a.name != "curl" || a.n < 1 {
		return false
	}
	for i, r := range a.slots[:a.n] {
		w := b[r.lo:r.hi]
		if i == a.n-1 {
			return remoteFile(w)
		}
		if len(w) < 2 || w[0] != '-' || !fieldplan.TokenUnit(w[1:]).HasAny(fieldplan.UnitNativeName) {
			return false
		}
	}
	return false
}

func (a *launchArgs) artifact(w [][]byte) bool {
	n := len(w)
	if n == 0 {
		return false
	}
	eq := func(i int, s string) bool { return i < n && eqFoldASCII(w[i], s) }
	last := w[n-1]
	switch a.name {
	case "mshta":
		return n == 1 && (remoteFile(last, ".hta") || fieldplan.TokenPath(last).HasAll(fieldplan.UnitNativeStage|fieldplan.UnitNativePath) && fileType(last, ".hta"))
	case "hh":
		return n == 1 && remoteFile(last, ".chm")
	case "script":
		for _, x := range w[:n-1] {
			if !operandStarts(x, "//") || !(fieldplan.TokenUnit(x[2:]).HasAny(fieldplan.UnitNativeName) || hasPrefixFoldASCII(x, "//e:") && fieldplan.TokenUnit(x[4:]).HasAny(fieldplan.UnitNativeName)) {
				return false
			}
		}
		return fieldplan.TokenPath(last).HasAll(fieldplan.UnitNativeStage|fieldplan.UnitNativePath) && fileType(last, ".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh")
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
		return n == 3 && (eq(0, "-decode") || eq(0, "-decodehex")) && (fieldplan.TokenUnit(w[1]).HasAny(fieldplan.UnitNativePath | fieldplan.UnitNativeName)) && (fieldplan.TokenUnit(last).HasAny(fieldplan.UnitNativePath | fieldplan.UnitNativeName)) && fileType(last, ".exe", ".dll", ".ps1", ".bat", ".cmd")
	case "curl":
		return n == 3 && remoteFile(w[0]) && (eq(1, "-o") || eq(1, "--output")) && nativeFile(last, ".exe", ".dll", ".ps1", ".bat", ".cmd")
	case "bitsadmin":
		if n < 5 || !eq(0, "/transfer") || !remoteFile(w[n-2]) || !nativeFile(last, ".exe", ".dll", ".ps1", ".bat", ".cmd") {
			return false
		}
		for i := 2; i < n-2; i++ {
			if eq(i, "/priority") && i+1 < n-2 && fieldplan.TokenUnit(w[i+1]).HasAny(fieldplan.UnitNativeName) {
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
		source := fieldplan.TokenUnit(last).HasAny(fieldplan.UnitNativePath)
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
		dll, method, ok := takeOperand(w[0], ',')
		if !ok || !fileType(dll, ".dll") || !fieldplan.TokenUnit(method).HasAny(fieldplan.UnitNativeName) {
			return false
		}
		if n == 1 {
			return fieldplan.TokenPath(dll).HasAll(fieldplan.UnitNativePath | fieldplan.UnitNativeStage)
		}
		if n == 2 {
			path, _, _ := takeOperand(w[1], ',')
			return nativeFile(path, ".inf") || remoteFile(path)
		}
		return n == 4 && fieldplan.TokenUnit(w[1]).HasAny(fieldplan.UnitDecimal) && fieldplan.TokenUnit(w[2]).HasAny(fieldplan.UnitNativePath) && fieldplan.TokenUnit(w[3]).HasAny(fieldplan.UnitNativeName)
	case "pcalua":
		return (n == 2 && eq(0, "-a") || n == 3 && eq(0, "-m") && eq(1, "-a")) && nativeFile(last, ".exe")
	case "msbuild":
		return n == 2 && nativeFile(w[0], ".csproj", ".proj", ".xml") && hasPrefixFoldASCII(last, "/p:") && findByte(last, '=') > 3
	case "cdb":
		return n == 3 && eq(0, "-cf") && fieldplan.TokenUnit(w[1]).HasAny(fieldplan.UnitNativePath) && fileType(last, ".exe")
	case "installutil":
		return n >= 1 && nativeFile(last, ".exe", ".dll") && (n == 1 || eq(n-2, "/u"))
	case "mavinject":
		return n == 3 && fieldplan.TokenUnit(w[0]).HasAny(fieldplan.UnitDecimal) && eq(1, "/injectrunning") && nativeFile(last, ".dll")
	case "odbcconf":
		return n == 3 && eq(0, "/a") && eq(1, "{regsvr") && last[len(last)-1] == '}' && nativeFile(last[:len(last)-1], ".dll")
	case "xwizard":
		return n == 3 && eq(0, "RunWizard") && len(w[1]) == 38 && w[1][0] == '{' && w[1][37] == '}' && nativeFile(last, ".dll")
	}
	return false
}
