package secvec

// Preserve token offsets, never a pointer to a previous field. On a
// native launcher, backslashes are path separators, not shell escapes.
// Validate the operation and the arity together at the end of the track.
type launchArgs struct {
	name    string
	slots   [12]struct{ lo, hi uint16 }
	n       int
	wrapped bool
	posix   bool
}

func nativeProgram(w []byte) string {
	if hasSuffixFoldASCII(w, ".exe") {
		w = w[:len(w)-4]
	}
	if len(w) < 2 || len(w) > 16 {
		return ""
	}
	var buf [16]byte
	for i, c := range w {
		buf[i] = asciiLowerLUT[c]
	}
	switch string(buf[:len(w)]) {
	case "whoami":
		return "whoami"
	case "ipconfig":
		return "ipconfig"
	case "systeminfo":
		return "systeminfo"
	case "hostname":
		return "hostname"
	case "tasklist":
		return "tasklist"
	case "quser", "qwinsta", "qprocess":
		return "sessionStatus"
	case "query":
		return "query"
	case "schtasks":
		return "schtasks"
	case "net", "net1":
		return "net"
	case "netstat":
		return "netstat"
	case "sc":
		return "sc"
	case "reg":
		return "reg"
	case "dir":
		return "dir"
	case "type":
		return "type"
	case "wmic":
		return "wmic"
	case "msiexec":
		return "msiexec"
	case "mshta":
		return "mshta"
	case "hh":
		return "hh"
	case "rundll32":
		return "rundll32"
	case "certutil":
		return "certutil"
	case "bitsadmin":
		return "bitsadmin"
	case "msbuild":
		return "msbuild"
	case "pcalua":
		return "pcalua"
	case "cdb":
		return "cdb"
	case "mavinject":
		return "mavinject"
	case "odbcconf":
		return "odbcconf"
	case "xwizard":
		return "xwizard"
	case "installutil":
		return "installutil"
	case "regsvr32":
		return "regsvr32"
	case "curl":
		return "curl"
	case "cscript", "wscript":
		return "script"
	case "powershell", "pwsh":
		return "powershell"
	}
	return ""
}

func (s *launchState) beginNative(w []byte, wrapped bool) bool {
	name := nativeProgram(w)
	if name == "" {
		return false
	}
	s.args.name, s.args.wrapped = name, wrapped
	s.phase, s.role = launchArguments, launchCommand
	return true
}

func (a *launchArgs) add(w []byte, offset int) bool {
	if a.n == len(a.slots) || len(w) == 0 {
		return false
	}
	a.slots[a.n].lo, a.slots[a.n].hi = uint16(offset), uint16(offset+len(w))
	a.n++
	return true
}

func nativePath(w []byte) bool {
	if len(w) < 3 || !isASCIIAlphaByte(w[0]) || w[1] != ':' || w[2] != '\\' && w[2] != '/' {
		return false
	}
	for _, c := range w[3:] {
		if !sqlNameByte(c) && c != '\\' && c != '/' && c != ' ' && c != '-' && c != '.' && c != '$' && c != '(' && c != ')' {
			return false
		}
	}
	return true
}

func nativeName(w []byte) bool {
	if len(w) == 0 || !isASCIIAlphaByte(w[0]) {
		return false
	}
	for _, c := range w {
		if !sqlNameByte(c) && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func simpleKeyPath(w []byte) bool {
	for _, c := range w {
		switch c {
		case ';', '|', '&', '<', '>':
			return false
		}
	}
	return true
}

func registryRoot(w []byte) bool {
	root, rest, ok := takeOperand(w, '\\')
	if !ok || len(rest) == 0 || !simpleKeyPath(rest) {
		return false
	}
	return eqFoldASCII(root, "hklm") || eqFoldASCII(root, "hkcu") || eqFoldASCII(root, "hkcr") || eqFoldASCII(root, "hku") ||
		eqFoldASCII(root, "hkey_local_machine") || eqFoldASCII(root, "hkey_current_user")
}

func (a *launchArgs) match(b []byte) bool {
	var words [12][]byte
	for i, r := range a.slots[:a.n] {
		if int(r.hi) > len(b) {
			return false
		}
		words[i] = b[r.lo:r.hi]
	}
	n := a.n
	eq := func(i int, word string) bool { return i < n && eqFoldASCII(words[i], word) }
	switch a.name {
	case "systeminfo", "hostname":
		return a.wrapped && n == 0
	case "whoami":
		return a.wrapped && n == 0 || n == 1 && (eq(0, "/all") || eq(0, "/priv") || eq(0, "/groups") || eq(0, "/user"))
	case "ipconfig":
		return a.wrapped && n == 0 || n == 1 && eq(0, "/all")
	case "tasklist":
		return a.wrapped && n == 0 || n == 1 && (eq(0, "/svc") || eq(0, "/v"))
	case "sessionStatus":
		return a.wrapped && n == 0
	case "query":
		return a.wrapped && n == 1 && (eq(0, "session") || eq(0, "user") || eq(0, "process"))
	case "schtasks":
		return a.wrapped && eq(0, "/query") && (n == 1 || n == 2 && eq(1, "/v") ||
			n == 3 && eq(1, "/tn") && nativeName(words[2]))
	case "dir", "type":
		return a.wrapped && a.name == "dir" && n == 0 || n == 1 && nativePath(words[0])
	case "net":
		if a.wrapped && (eq(0, "start") || eq(0, "stop") || eq(0, "pause") || eq(0, "continue")) {
			return n == 2 && nativeName(words[1])
		}
		return n == 1 && (eq(0, "user") || eq(0, "localgroup") || a.wrapped && (eq(0, "share") || eq(0, "view"))) ||
			n == 2 && (eq(0, "user") || eq(0, "localgroup") || eq(0, "group")) && nativeName(words[1])
	case "netstat":
		return n == 1 && (eq(0, "-ano") || eq(0, "-an") || eq(0, "-ab") || eq(0, "-antp") || eq(0, "-anpt"))
	case "sc":
		return a.wrapped && (eq(0, "query") || eq(0, "queryex")) && (n == 1 || n == 2 && (nativeName(words[1]) || eq(1, "state=all")) || n == 3 && eq(1, "state=") && eq(2, "all"))
	case "reg":
		if n < 2 || !registryRoot(words[1]) {
			return false
		}
		if a.wrapped && (eq(0, "export") || eq(0, "save")) {
			return (n == 3 || n == 4 && eq(3, "/y")) && (nativeName(words[2]) || nativePath(words[2])) &&
				fileType(words[2], ".reg", ".hiv", ".dat")
		}
		return eq(0, "query") && (n == 2 || n == 4 && eq(2, "/v") && nativeName(words[3])) ||
			eq(0, "add") && (n == 6 || n == 7 && eq(6, "/f")) && eq(2, "/v") && nativeName(words[3]) && eq(4, "/d") && len(words[5]) > 0
	case "wmic":
		if n != 3 || !(eq(0, "os") || eq(0, "process") || eq(0, "service") || eq(0, "computersystem") ||
			eq(0, "useraccount") || eq(0, "group") || eq(0, "logicaldisk") || eq(0, "share") || eq(0, "qfe")) {
			return false
		}
		return eq(1, "get") && (nativeName(words[2]) || remoteOption(words[2], "/format:", ".xsl")) || eq(1, "list") && (eq(2, "brief") || eq(2, "full"))
	case "powershell":
		return powerShellInvocation(words[:n])
	}
	if a.posix {
		return a.posixAction(words[:n])
	}
	return a.artifact(words[:n])
}

func powerShellInvocation(args [][]byte) bool {
	for len(args) > 2 {
		switch {
		case eqFoldASCII(args[0], "-Command") || eqFoldASCII(args[0], "-c"):
			return powerShellAction(args[1:])
		case eqFoldASCII(args[0], "-NoProfile"), eqFoldASCII(args[0], "-NonInteractive"), eqFoldASCII(args[0], "-NoLogo"):
			args = args[1:]
		case eqFoldASCII(args[0], "-ExecutionPolicy") || eqFoldASCII(args[0], "-WindowStyle"):
			if !nativeName(args[1]) {
				return false
			}
			args = args[2:]
		default:
			return false
		}
	}
	if len(args) != 2 {
		return false
	}
	op, w := args[0], args[1]
	switch {
	case eqFoldASCII(op, "Resolve-DnsName"):
		return probeName(w)
	case eqFoldASCII(op, "-command") || eqFoldASCII(op, "-c"):
		if assignedTransfer(w) {
			return true
		}
		name, operand := programWord(w)
		if len(operand) > 0 {
			return powerShellAction([][]byte{name, operand})
		}
		return eqFoldASCII(w, "whoami") || eqFoldASCII(w, "hostname") || eqFoldASCII(w, "Get-Process") ||
			eqFoldASCII(w, "[Environment]::UserName") || eqFoldASCII(w, "[Environment]::MachineName") ||
			eqFoldASCII(w, "Get-Service") || eqFoldASCII(w, "Get-ChildItem") || eqFoldASCII(w, "Get-ComputerInfo") || eqFoldASCII(w, "Get-Location") ||
			eqFoldASCII(w, "Get-NetTCPConnection") || eqFoldASCII(w, "Get-NetUDPEndpoint") || eqFoldASCII(w, "Get-NetIPConfiguration")
	case eqFoldASCII(op, "-file"):
		return hasSuffixFoldASCII(w, ".ps1") && len(w) > 4 && (nativePath(w) || nativeName(w))
	case eqFoldASCII(op, "-EncodedCommand") || eqFoldASCII(op, "-enc") || eqFoldASCII(op, "-e"):
		if len(w) < 8 || len(w)%4 != 0 {
			return false
		}
		for i := 0; i < 2 && w[len(w)-1] == '='; i++ {
			w = w[:len(w)-1]
		}
		for _, c := range w {
			if !isBase64AlphaNum(c) && c != '+' && c != '/' {
				return false
			}
		}
		return true
	}
	return false
}

func powerShellAction(w [][]byte) bool {
	switch len(w) {
	case 2:
		if eqFoldASCII(w[0], "Resolve-DnsName") {
			return probeName(w[1])
		}
		if eqFoldASCII(w[0], "Get-ChildItem") || eqFoldASCII(w[0], "gci") || eqFoldASCII(w[0], "dir") {
			return eqFoldASCII(w[1], "Env:") || eqFoldASCII(w[1], "Env:\\")
		}
		return (eqFoldASCII(w[0], "Get-WmiObject") || eqFoldASCII(w[0], "Get-CimInstance")) && hasPrefixFoldASCII(w[1], "win32_") && len(w[1]) > 6 && nativeName(w[1])
	case 5:
		return eqFoldASCII(w[0], "Start-BitsTransfer") && eqFoldASCII(w[1], "-Source") && remoteFile(w[2]) && eqFoldASCII(w[3], "-Destination") && nativePath(w[4])
	}
	return false
}
