package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Only the word roles are specific to this detector. Quoting, mark
// ownership, alternatives and emitted offsets belong to the grammar.
var markedNativeWords = func() *ragel.MarkedWordsPlan {
	s := ragel.MarkedWordsSpec{
		Space: " \t", Break: ";", Pair: "&|", Quote: "'\"",
		Mark: '^', Alternate: 0x60, NoEscape: '\'', MarkedSpace: ' ', HeadLead: '/',
		Words: fieldplan.CompileWireForms("(?:(?:/usr)?/bin/)?(?i:cmd(?:\\.exe)?)", "(?i:/c|/k)"),
		Head:  1, Selector: 2,
	}
	for i := range s.Allowed {
		s.Allowed[i] = i >= ' ' && i < 127 || i == '\t'
		s.Escapable[i] = isASCIIAlphaByte(byte(i))
	}
	p, err := ragel.CompileMarkedWords(s)
	if err != nil {
		panic(err)
	}
	return p
}()

// SecVec-owned Windows LOLBins / marked-word command evaluation over Minirehs
// generic MarkedWords tokens (zero raw-byte access, zero domain logic in Minirehs).
type svMarkedArgKind uint8

const (
	svArgAnyWord svMarkedArgKind = iota
	svArgUnitMask
	svArgPathMask
	svArgSuffixes
	svArgRemoteFile
	svArgRemoteOrStaged
	svArgRegistryRoot
	svArgRemoteOption
	svArgUnitOrRemoteOpt
	svArgNonEmpty
	svArgBase64
	svArgGUID
	svArgPrefixUnit
	svArgEqualKV
	svArgCommaPair
)

type svMarkedArgCheck struct {
	kind      svMarkedArgKind
	words     []string
	unitMask  uint64
	pathMask  uint64
	suffixes  []string
	prefix    string
	secondary []string
}

type svMarkedCmdSig struct {
	cmdID int
	args  []svMarkedArgCheck
}

type svMarkedPolicy struct {
	statusCls         *ragel.ASCIIClassifier
	statusMask        uint64
	opCls             *ragel.ASCIIClassifier
	opMask            uint64
	nativeCls         *ragel.ASCIIClassifier
	unitCls           *ragel.ASCIIClassifier
	unitOpaque        *ragel.ASCIIClassifier
	unitOpaqueBit     uint64
	unitNativeNameBit uint64
	unitNativePathBit uint64
	unitDecimalBit    uint64
	unitFileBit       uint64
	unitKeyBit        uint64
	pipeRightWords    []string
	downloadWords     []string
	objectWords       []string
	objectTypes       []string
	registryRoots     []string
	scriptCmdID       int
	scriptEngineFlags []string
	scriptEngineExts  [][]string
	scriptExts        []string
	powerShellCmdID   int
	installerCmdID    int
	bitsCmdID         int
	regSrvCmdID       int
	runDllCmdID       int
	installUtilID     int
	odbcCmdID         int
	wizardCmdID       int
	exeExts           []string
	sigs              []svMarkedCmdSig
	// PowerShell / LOLBins word lists (compiled at init, never runtime slice literals)
	psSkipFlags     []string
	psSkipValFlags  []string
	psCommandFlags  []string
	psFileFlags     []string
	psEncodedFlags  []string
	psSingleCmds    []string
	psListVerbs     []string
	psListEnvArgs   []string
	psWmiVerbs      []string
	msiSrcFlags     []string
	msiExts         []string
	msiFlags        []string
	regSrvFlags     []string
	installUtilExts []string
	vnBareWords     []string
	vnZeroNouns     []string
	vnPathOptFlags  []string
	vnPathSingleN   []string
	vnPathValueV    []string
	regSctSuffixes  []string
}

var secVecMarkedPolicy = compileSecVecMarkedPolicy()

func compileSecVecMarkedPolicy() *svMarkedPolicy {
	nativeCls := fieldplan.NativeClassifier()
	unitLex, unitOpaque := fieldplan.UnitClassifiers()
	statusMask := uint64(0)
	for _, role := range []string{"dir", "ipconfig", "systeminfo", "tasklist", "whoami", "hostname"} {
		if id := fieldplan.NativeRoleID(role); id >= 0 {
			statusMask |= uint64(1) << uint(id)
		}
	}
	cmdID := fieldplan.NativeRoleID
	word := func(ws ...string) svMarkedArgCheck { return svMarkedArgCheck{kind: svArgAnyWord, words: ws} }
	unit := func(u fieldplan.Unit, sufs ...string) svMarkedArgCheck {
		return svMarkedArgCheck{kind: svArgUnitMask, unitMask: uint64(u), suffixes: sufs}
	}
	remFile := func(sufs ...string) svMarkedArgCheck { return svMarkedArgCheck{kind: svArgRemoteFile, suffixes: sufs} }
	remOrStaged := func(u fieldplan.Unit, sufs ...string) svMarkedArgCheck {
		return svMarkedArgCheck{kind: svArgRemoteOrStaged, pathMask: uint64(u), suffixes: sufs}
	}
	regRoot := svMarkedArgCheck{kind: svArgRegistryRoot}
	nonEmpty := svMarkedArgCheck{kind: svArgNonEmpty}

	nativeName := fieldplan.UnitNativeName
	nativePath := fieldplan.UnitNativePath
	nativeStage := fieldplan.UnitNativeStage
	exeExts := []string{".exe", ".dll", ".ps1", ".bat", ".cmd"}

	sigs := []svMarkedCmdSig{
		{cmdID: cmdID("systeminfo")},
		{cmdID: cmdID("hostname")},
		{cmdID: cmdID("whoami")},
		{cmdID: cmdID("whoami"), args: []svMarkedArgCheck{word("/all", "/priv", "/groups", "/user")}},
		{cmdID: cmdID("ipconfig")},
		{cmdID: cmdID("ipconfig"), args: []svMarkedArgCheck{word("/all")}},
		{cmdID: cmdID("tasklist")},
		{cmdID: cmdID("tasklist"), args: []svMarkedArgCheck{word("/svc", "/v")}},
		{cmdID: cmdID("sessionStatus")},
		{cmdID: cmdID("query"), args: []svMarkedArgCheck{word("session", "user", "process")}},
		{cmdID: cmdID("schtasks"), args: []svMarkedArgCheck{word("/query")}},
		{cmdID: cmdID("schtasks"), args: []svMarkedArgCheck{word("/query"), word("/v")}},
		{cmdID: cmdID("schtasks"), args: []svMarkedArgCheck{word("/query"), word("/tn"), unit(nativeName)}},
		{cmdID: cmdID("dir")},
		{cmdID: cmdID("dir"), args: []svMarkedArgCheck{unit(nativePath)}},
		{cmdID: cmdID("type"), args: []svMarkedArgCheck{unit(nativePath)}},
		{cmdID: cmdID("net"), args: []svMarkedArgCheck{word("user", "localgroup", "share", "view")}},
		{cmdID: cmdID("net"), args: []svMarkedArgCheck{word("user", "localgroup", "group", "start", "stop", "pause", "continue"), unit(nativeName)}},
		{cmdID: cmdID("netstat"), args: []svMarkedArgCheck{word("-ano", "-an", "-ab", "-antp", "-anpt")}},
		{cmdID: cmdID("sc"), args: []svMarkedArgCheck{word("query", "queryex")}},
		{cmdID: cmdID("sc"), args: []svMarkedArgCheck{word("query", "queryex"), unit(nativeName)}},
		{cmdID: cmdID("sc"), args: []svMarkedArgCheck{word("query", "queryex"), word("state=all")}},
		{cmdID: cmdID("sc"), args: []svMarkedArgCheck{word("query", "queryex"), word("state="), word("all")}},
		{cmdID: cmdID("reg"), args: []svMarkedArgCheck{word("query"), regRoot}},
		{cmdID: cmdID("reg"), args: []svMarkedArgCheck{word("query"), regRoot, word("/v"), unit(nativeName)}},
		{cmdID: cmdID("reg"), args: []svMarkedArgCheck{word("export", "save"), regRoot, unit(nativeName|nativePath, ".reg", ".hiv", ".dat")}},
		{cmdID: cmdID("reg"), args: []svMarkedArgCheck{word("export", "save"), regRoot, unit(nativeName|nativePath, ".reg", ".hiv", ".dat"), word("/y")}},
		{cmdID: cmdID("reg"), args: []svMarkedArgCheck{word("add"), regRoot, word("/v"), unit(nativeName), word("/d"), nonEmpty}},
		{cmdID: cmdID("reg"), args: []svMarkedArgCheck{word("add"), regRoot, word("/v"), unit(nativeName), word("/d"), nonEmpty, word("/f")}},
		{cmdID: cmdID("wmic"), args: []svMarkedArgCheck{
			word("os", "process", "service", "computersystem", "useraccount", "group", "logicaldisk", "share", "qfe"),
			word("get"),
			{kind: svArgUnitOrRemoteOpt, unitMask: uint64(nativeName), prefix: "/format:", suffixes: []string{".xsl"}},
		}},
		{cmdID: cmdID("wmic"), args: []svMarkedArgCheck{
			word("os", "process", "service", "computersystem", "useraccount", "group", "logicaldisk", "share", "qfe"),
			word("list"),
			word("brief", "full"),
		}},
		{cmdID: cmdID("mshta"), args: []svMarkedArgCheck{remOrStaged(nativeStage|nativePath, ".hta")}},
		{cmdID: cmdID("hh"), args: []svMarkedArgCheck{remFile(".chm")}},
		{cmdID: cmdID("certutil"), args: []svMarkedArgCheck{word("-decode", "-decodehex"), unit(nativePath | nativeName), unit(nativePath|nativeName, exeExts...)}},
		{cmdID: cmdID("curl"), args: []svMarkedArgCheck{remFile(), word("-o", "--output"), unit(nativePath, exeExts...)}},
		{cmdID: cmdID("pcalua"), args: []svMarkedArgCheck{word("-a"), unit(nativePath, ".exe")}},
		{cmdID: cmdID("pcalua"), args: []svMarkedArgCheck{word("-m"), word("-a"), unit(nativePath, ".exe")}},
		{cmdID: cmdID("msbuild"), args: []svMarkedArgCheck{
			unit(nativePath, ".csproj", ".proj", ".xml"),
			{kind: svArgEqualKV, prefix: "/p:"},
		}},
		{cmdID: cmdID("cdb"), args: []svMarkedArgCheck{word("-cf"), unit(nativePath), unit(nativePath, ".exe")}},
		{cmdID: cmdID("mavinject"), args: []svMarkedArgCheck{unit(fieldplan.UnitDecimal), word("/injectrunning"), unit(nativePath, ".dll")}},
	}

	return &svMarkedPolicy{
		statusCls:         nativeCls,
		statusMask:        statusMask,
		opCls:             unitLex,
		opMask:            uint64(fieldplan.UnitOperation),
		nativeCls:         nativeCls,
		unitCls:           unitLex,
		unitOpaque:        unitOpaque,
		unitOpaqueBit:     uint64(nativeStage),
		unitNativeNameBit: uint64(nativeName),
		unitNativePathBit: uint64(nativePath),
		unitDecimalBit:    uint64(fieldplan.UnitDecimal),
		unitFileBit:       uint64(fieldplan.UnitFile),
		unitKeyBit:        uint64(fieldplan.UnitKey),
		pipeRightWords:    []string{"more", "more.com", "sort", "clip"},
		downloadWords:     []string{"curl", "wget", "Invoke-WebRequest"},
		objectWords:       []string{"New-Object"},
		objectTypes:       []string{"net.webclient", "system.net.webclient"},
		registryRoots:     []string{"hklm", "hkcu", "hkcr", "hku", "hkey_local_machine", "hkey_current_user"},
		scriptCmdID:       cmdID("script"),
		scriptEngineFlags: []string{"//e:jscript", "//e:vbscript"},
		scriptEngineExts:  [][]string{{".js", ".jse"}, {".vbs", ".vbe"}},
		scriptExts:        []string{".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh"},
		powerShellCmdID:   cmdID("powershell"),
		installerCmdID:    cmdID("msiexec"),
		bitsCmdID:         cmdID("bitsadmin"),
		regSrvCmdID:       cmdID("regsvr32"),
		runDllCmdID:       cmdID("rundll32"),
		installUtilID:     cmdID("installutil"),
		odbcCmdID:         cmdID("odbcconf"),
		wizardCmdID:       cmdID("xwizard"),
		exeExts:           exeExts,
		sigs:              sigs,
		psSkipFlags:       []string{"-NoProfile", "-NonInteractive", "-NoLogo"},
		psSkipValFlags:    []string{"-ExecutionPolicy", "-WindowStyle"},
		psCommandFlags:    []string{"-Command", "-c"},
		psFileFlags:       []string{"-file"},
		psEncodedFlags:    []string{"-EncodedCommand", "-enc", "-e"},
		psSingleCmds:      []string{"whoami", "hostname", "Get-Process", "[Environment]::UserName", "[Environment]::MachineName", "Get-Service", "Get-ChildItem", "Get-ComputerInfo", "Get-Location", "Get-NetTCPConnection", "Get-NetUDPEndpoint", "Get-NetIPConfiguration"},
		psListVerbs:       []string{"Get-ChildItem", "gci", "dir"},
		psListEnvArgs:     []string{"Env:", "Env:\\"},
		psWmiVerbs:        []string{"Get-WmiObject", "Get-CimInstance"},
		msiSrcFlags:       []string{"/i", "/package", "/a"},
		msiExts:           []string{".msi", ".msp"},
		msiFlags:          []string{"/quiet", "/qn", "/q", "/norestart", "/passive"},
		regSrvFlags:       []string{"/s", "/n", "/u"},
		installUtilExts:   []string{".exe", ".dll"},
		vnBareWords:       []string{"iex"},
		vnZeroNouns:       []string{"Process", "Service", "ComputerInfo", "Location", "ChildItem"},
		vnPathOptFlags:    []string{"-Path", "-LiteralPath"},
		vnPathSingleN:     []string{"Content", "ChildItem"},
		vnPathValueV:      []string{"Set", "Add"},
		regSctSuffixes:    []string{".sct"},
	}
}

func escapedNativeProgramTrack(c *ragel.ActionCtx) bool {
	res, ok := markedNativeWords.ParseTrack(c, uriTextPlan, formTextPlan, 512)
	if !ok {
		return false
	}
	return secVecMarkedPolicy.evalResult(&res)
}

func escapedNativeProgram(b []byte) bool {
	res, ok := markedNativeWords.ParseBytes(b, 512)
	if !ok {
		return false
	}
	return secVecMarkedPolicy.evalResult(&res)
}

func (p *svMarkedPolicy) evalResult(res *ragel.MarkedTrackResult) bool {
	v := &res.Words
	if v.WrappedSize > 0 {
		w := v.Wrapped[:v.WrappedSize]
		if p.isStatus(w) || p.isOp(w) {
			return true
		}
	}
	if res.HasPipe && p.isStatus(res.PipeLeft[:res.PipeLeftN]) && svInFoldList(res.PipeRight[:res.PipeRightN], p.pipeRightWords) {
		return true
	}
	if v.Status != 0 || v.Count == 0 || v.Rows[v.Count-1].Mark == 0 {
		return false
	}
	changed := false
	for i := range v.Rows[:v.Count] {
		row := &v.Rows[i]
		marks := int(row.Words[0].Marks)
		if row.Nested && row.Count > 2 {
			marks += int(row.Words[2].Marks)
		}
		if !p.evalRow(row, v.Text[:v.Size], marks) {
			return false
		}
		changed = changed || marks > 0
	}
	return changed
}

func (p *svMarkedPolicy) evalRow(row *ragel.MarkedRow, buf []byte, marks int) bool {
	escape := row.Mark
	var w [12][]byte
	for i := 0; i < row.Count; i++ {
		sp := row.Words[i]
		w[i] = buf[sp.Start:sp.End]
	}
	prog, args := w[0], w[1:row.Count]
	if row.Nested && len(args) >= 2 {
		prog, args = args[1], args[2:]
	}
	if cmdID := p.nativeCmdID(prog); cmdID >= 0 {
		if cmdID == p.scriptCmdID && escape == '^' && marks >= 2 && len(args) == 2 && p.hasUnit(args[1], p.unitNativeNameBit) {
			for i := 0; i < len(p.scriptEngineFlags) && i < len(p.scriptEngineExts); i++ {
				if eqFoldASCII(args[0], p.scriptEngineFlags[i]) && svHasAnySuffix(args[1], p.scriptEngineExts[i]) {
					return true
				}
			}
			return false
		}
		if p.matchNativeCmd(cmdID, args) {
			return true
		}
	}
	if marks == 0 {
		return false
	}
	if svInFoldList(prog, p.downloadWords) {
		return len(args) == 1 && p.remoteFile(args[0], nil)
	}
	if svInFoldList(prog, p.objectWords) {
		if escape != 0x60 || marks < 2 || len(args) != 1 {
			return false
		}
		for _, typ := range p.objectTypes {
			if svMarkedSymbol(args[0], typ) {
				return true
			}
		}
		return false
	}
	return p.matchVerbNoun(prog, args, marks)
}

func (p *svMarkedPolicy) matchNativeCmd(cmdID int, args [][]byte) bool {
	for i := range p.sigs {
		sig := &p.sigs[i]
		if sig.cmdID != cmdID || len(sig.args) != len(args) {
			continue
		}
		ok := true
		for j := range sig.args {
			if !p.matchArgCheck(&sig.args[j], args[j]) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	if cmdID == p.powerShellCmdID {
		return p.matchPowerShell(args)
	}
	return p.matchSpecialCmd(cmdID, args)
}

func (p *svMarkedPolicy) matchArgCheck(chk *svMarkedArgCheck, arg []byte) bool {
	switch chk.kind {
	case svArgAnyWord:
		return svInFoldList(arg, chk.words)
	case svArgUnitMask:
		return p.hasUnit(arg, chk.unitMask) && (len(chk.suffixes) == 0 || svHasAnySuffix(arg, chk.suffixes))
	case svArgPathMask:
		return p.hasPathAll(arg, chk.pathMask) && (len(chk.suffixes) == 0 || svHasAnySuffix(arg, chk.suffixes))
	case svArgSuffixes:
		return svHasAnySuffix(arg, chk.suffixes)
	case svArgRemoteFile:
		return p.remoteFile(arg, chk.suffixes)
	case svArgRemoteOrStaged:
		return p.remoteFile(arg, chk.suffixes) || p.hasPathAll(arg, chk.pathMask) && svHasAnySuffix(arg, chk.suffixes)
	case svArgRegistryRoot:
		return p.isRegistryRoot(arg)
	case svArgRemoteOption:
		return p.remoteOption(arg, chk.prefix, chk.suffixes)
	case svArgUnitOrRemoteOpt:
		return p.hasUnit(arg, chk.unitMask) || p.remoteOption(arg, chk.prefix, chk.suffixes)
	case svArgNonEmpty:
		return len(arg) > 0
	case svArgPrefixUnit:
		return len(arg) > len(chk.prefix) && sliceHasPrefixASCII(arg, chk.prefix) && p.hasUnit(arg, chk.unitMask)
	case svArgEqualKV:
		return sliceHasPrefixASCII(arg, chk.prefix) && findByte(arg, '=') > len(chk.prefix)
	case svArgCommaPair:
		lhs, rhs, ok := takeOperand(arg, ',')
		return ok && svHasAnySuffix(lhs, chk.suffixes) && p.hasUnit(rhs, p.unitNativeNameBit)
	case svArgBase64:
		if len(arg) < 8 || len(arg)%4 != 0 {
			return false
		}
		w := arg
		for i := 0; i < 2 && w[len(w)-1] == '='; i++ {
			w = w[:len(w)-1]
		}
		for _, c := range w {
			if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '+' && c != '/' {
				return false
			}
		}
		return true
	case svArgGUID:
		return len(arg) == 38 && arg[0] == '{' && arg[37] == '}'
	}
	return false
}

func (p *svMarkedPolicy) matchPowerShell(args [][]byte) bool {
	for len(args) > 2 {
		switch {
		case svInFoldList(args[0], p.psCommandFlags):
			return p.matchPowerShellAction(args[1:])
		case svInFoldList(args[0], p.psSkipFlags):
			args = args[1:]
		case svInFoldList(args[0], p.psSkipValFlags):
			if !p.hasUnit(args[1], p.unitNativeNameBit) {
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
		return svProbeAddr(w)
	case svInFoldList(op, p.psCommandFlags):
		name, operand := svProgramWord(w)
		if len(operand) > 0 {
			var pair [2][]byte
			pair[0], pair[1] = name, operand
			return p.matchPowerShellAction(pair[:])
		}
		return svInFoldList(w, p.psSingleCmds)
	case svInFoldList(op, p.psFileFlags):
		return svHasSuffixFold(w, ".ps1") && p.hasUnit(w, p.unitNativePathBit|p.unitNativeNameBit)
	case svInFoldList(op, p.psEncodedFlags):
		return p.matchArgCheck(&svMarkedArgCheck{kind: svArgBase64}, w)
	}
	return false
}

func (p *svMarkedPolicy) matchPowerShellAction(w [][]byte) bool {
	switch len(w) {
	case 2:
		if eqFoldASCII(w[0], "Resolve-DnsName") {
			return svProbeAddr(w[1])
		}
		if svInFoldList(w[0], p.psListVerbs) {
			return svInFoldList(w[1], p.psListEnvArgs)
		}
		return svInFoldList(w[0], p.psWmiVerbs) &&
			sliceHasPrefixASCII(w[1], "win32_") && len(w[1]) > 6 &&
			p.hasUnit(w[1], p.unitNativeNameBit)
	case 5:
		return eqFoldASCII(w[0], "Start-BitsTransfer") &&
			eqFoldASCII(w[1], "-Source") && p.remoteFile(w[2], nil) &&
			eqFoldASCII(w[3], "-Destination") && p.hasUnit(w[4], p.unitNativePathBit)
	}
	return false
}

func (p *svMarkedPolicy) matchSpecialCmd(cmdID int, w [][]byte) bool {
	n := len(w)
	if n == 0 {
		return false
	}
	last := w[n-1]
	switch cmdID {
	case p.scriptCmdID:
		for _, x := range w[:n-1] {
			if len(x) < 3 || x[0] != '/' || x[1] != '/' {
				return false
			}
			if !(p.hasUnit(x[2:], p.unitNativeNameBit) ||
				len(x) > 4 && sliceHasPrefixASCII(x, "//e:") && p.hasUnit(x[4:], p.unitNativeNameBit)) {
				return false
			}
		}
		return p.hasPathAll(last, p.unitNativePathBit|p.unitOpaqueBit) && svHasAnySuffix(last, p.scriptExts)
	case p.installerCmdID:
		source := false
		for i := 0; i < n; i++ {
			if svInFoldList(w[i], p.msiSrcFlags) {
				if source || i+1 >= n || !p.remoteFile(w[i+1], p.msiExts) {
					return false
				}
				i++
				source = true
			} else if !svInFoldList(w[i], p.msiFlags) {
				return false
			}
		}
		return source
	case p.bitsCmdID:
		if n < 5 || !eqFoldASCII(w[0], "/transfer") || !p.remoteFile(w[n-2], nil) ||
			!p.hasUnit(last, p.unitNativePathBit) || !svHasAnySuffix(last, p.exeExts) {
			return false
		}
		for i := 2; i < n-2; i++ {
			if eqFoldASCII(w[i], "/priority") && i+1 < n-2 && p.hasUnit(w[i+1], p.unitNativeNameBit) {
				i++
				continue
			}
			if !eqFoldASCII(w[i], "/download") {
				return false
			}
		}
		return true
	case p.regSrvCmdID:
		if !svHasSuffixFold(last, ".dll") {
			return false
		}
		source := p.hasUnit(last, p.unitNativePathBit)
		for _, x := range w[:n-1] {
			if p.remoteOption(x, "/i:", p.regSctSuffixes) {
				source = true
				continue
			}
			if !svInFoldList(x, p.regSrvFlags) {
				return false
			}
		}
		return source
	case p.runDllCmdID:
		dll, method, ok := takeOperand(w[0], ',')
		if !ok || !svHasSuffixFold(dll, ".dll") || !p.hasUnit(method, p.unitNativeNameBit) {
			return false
		}
		if n == 1 {
			return p.hasPathAll(dll, p.unitNativePathBit|p.unitOpaqueBit)
		}
		if n == 2 {
			path, _, _ := takeOperand(w[1], ',')
			return (p.hasUnit(path, p.unitNativePathBit) && svHasSuffixFold(path, ".inf")) || p.remoteFile(path, nil)
		}
		return n == 4 && p.hasUnit(w[1], p.unitDecimalBit) && p.hasUnit(w[2], p.unitNativePathBit) && p.hasUnit(w[3], p.unitNativeNameBit)
	case p.installUtilID:
		return p.hasUnit(last, p.unitNativePathBit) && svHasAnySuffix(last, p.installUtilExts) &&
			(n == 1 || eqFoldASCII(w[n-2], "/u"))
	case p.odbcCmdID:
		return n == 3 && eqFoldASCII(w[0], "/a") && eqFoldASCII(w[1], "{regsvr") &&
			len(last) > 1 && last[len(last)-1] == '}' &&
			p.hasUnit(last[:len(last)-1], p.unitNativePathBit) && svHasSuffixFold(last[:len(last)-1], ".dll")
	case p.wizardCmdID:
		return n == 3 && eqFoldASCII(w[0], "RunWizard") && len(w[1]) == 38 && w[1][0] == '{' && w[1][37] == '}' &&
			p.hasUnit(last, p.unitNativePathBit) && svHasSuffixFold(last, ".dll")
	}
	return false
}

func (p *svMarkedPolicy) matchVerbNoun(word []byte, args [][]byte, marks int) bool {
	verb, noun, compound := takeOperand(word, '-')
	if !compound {
		return marks >= 2 && len(args) == 0 && svInFoldList(word, p.vnBareWords)
	}
	isZeroVerb := eqFoldASCII(verb, "Get")
	if len(args) == 0 {
		return marks >= 2 && (isZeroVerb && svInFoldList(noun, p.vnZeroNouns) ||
			eqFoldASCII(verb, "Invoke") && eqFoldASCII(noun, "Expression"))
	}
	if eqFoldASCII(verb, "Start") && eqFoldASCII(noun, "Process") {
		return len(args) == 1 && p.hasUnit(args[0], p.unitNativeNameBit|p.unitNativePathBit)
	}
	if svInFoldList(args[0], p.vnPathOptFlags) {
		args = args[1:]
	}
	if len(args) == 0 {
		return false
	}
	arg0OK := p.hasUnit(args[0], p.unitNativePathBit|p.unitFileBit|p.unitNativeNameBit) ||
		(len(args[0]) > 2 && args[0][0] == '.' && args[0][1] == '/' && p.hasUnit(args[0][2:], p.unitNativeNameBit))
	if !arg0OK {
		return false
	}
	if eqFoldASCII(verb, "Get") && svInFoldList(noun, p.vnPathSingleN) {
		return len(args) == 1
	}
	if eqFoldASCII(verb, "Remove") && eqFoldASCII(noun, "Item") {
		return len(args) == 1 || len(args) == 2 && eqFoldASCII(args[1], "-Force")
	}
	if svInFoldList(verb, p.vnPathValueV) && eqFoldASCII(noun, "Content") {
		return len(args) == 3 && eqFoldASCII(args[1], "-Value") && p.hasUnit(args[2], p.unitNativeNameBit)
	}
	return false
}

func (p *svMarkedPolicy) isStatus(b []byte) bool {
	return p.statusCls != nil && len(b) >= 2 && len(b) <= 20 && p.statusCls.Classify(b)&p.statusMask != 0
}

func (p *svMarkedPolicy) isOp(b []byte) bool {
	return p.opCls != nil && len(b) > 0 && len(b) <= 128 && p.opCls.Classify(b)&p.opMask != 0
}

func (p *svMarkedPolicy) nativeCmdID(b []byte) int {
	if p.nativeCls == nil || len(b) < 2 || len(b) > 20 {
		return -1
	}
	m := p.nativeCls.Classify(b)
	if m == 0 {
		return -1
	}
	return bits.TrailingZeros64(m)
}

func (p *svMarkedPolicy) hasUnit(w []byte, mask uint64) bool {
	if p.unitCls == nil || len(w) == 0 {
		return false
	}
	u := p.unitCls.Classify(w)
	if len(w) > 128 {
		u &^= p.opMask
	}
	return u&mask != 0
}

func (p *svMarkedPolicy) hasPathAll(w []byte, mask uint64) bool {
	if p.unitCls == nil || len(w) == 0 {
		return false
	}
	var u uint64
	if p.unitOpaque != nil {
		base, op := p.unitCls.ClassifyWithOpaque(w, p.unitOpaque, 0)
		u = base
		if op != 0 {
			u |= p.unitOpaqueBit
		}
	} else {
		u = p.unitCls.Classify(w)
	}
	return u&mask == mask
}

func (p *svMarkedPolicy) isRegistryRoot(w []byte) bool {
	root, rest, ok := takeOperand(w, '\\')
	return ok && len(rest) > 0 && p.hasPathAll(rest, p.unitKeyBit) && svInFoldList(root, p.registryRoots)
}

func (p *svMarkedPolicy) remoteFile(w []byte, suffixes []string) bool {
	if len(w) < 9 || (!sliceHasPrefixASCII(w, "http://") && !sliceHasPrefixASCII(w, "https://")) {
		return false
	}
	rest, ok := svNetworkRef(w)
	if !ok && len(suffixes) > 0 {
		i := 7
		if w[4] == 's' || w[4] == 'S' {
			i++
		}
		host, _, slash := takeOperand(w[i:], '/')
		if slash && len(host) <= 63 && p.hasUnit(host, p.unitNativeNameBit) && findByte(host, '.') < 0 && host[len(host)-1] != '-' {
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
	return i > 1 && (len(suffixes) == 0 || svHasAnySuffix(rest[1:i], suffixes))
}

func (p *svMarkedPolicy) remoteOption(w []byte, prefix string, suffixes []string) bool {
	if !sliceHasPrefixASCII(w, prefix) {
		return false
	}
	uri := w[len(prefix):]
	if len(uri) >= 2 && uri[0] == '"' && uri[len(uri)-1] == '"' {
		uri = uri[1 : len(uri)-1]
	}
	return p.remoteFile(uri, suffixes)
}

func svNetworkRef(b []byte) ([]byte, bool) {
	switch {
	case sliceHasPrefixASCII(b, "https://"):
		b = b[8:]
	case sliceHasPrefixASCII(b, "http://"):
		b = b[7:]
	case len(b) >= 2 && b[0] == '/' && b[1] == '/':
		b = b[2:]
	default:
		return nil, false
	}
	i := 0
	for i < len(b) && b[i] != ':' && b[i] != '/' && b[i] != '?' && b[i] != '#' {
		i++
	}
	shape := ragel.InspectAddress(b[:i])
	if shape&ragel.AddressQualified == 0 || shape&(ragel.AddressLetters|ragel.AddressIPv4) == 0 {
		return nil, false
	}
	if i < len(b) && b[i] == ':' {
		i++
		start := i
		for i < len(b) && jsonDigit(b[i]) {
			i++
		}
		if i == start || i-start > 5 || i < len(b) && b[i] != '/' && b[i] != '?' && b[i] != '#' {
			return nil, false
		}
	}
	return b[i:], true
}

func svProbeAddr(b []byte) bool {
	shape := ragel.InspectAddress(b)
	return shape&ragel.AddressQualified != 0 && shape&ragel.AddressLetters != 0
}

func svLowerByte(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 32
	}
	return c
}

func svMarkedSymbol(b []byte, name string) bool {
	for i := 0; i < len(name); i++ {
		if len(b) != 0 && b[0] == 0x60 && isASCIIAlphaByte(name[i]) {
			b = b[1:]
		}
		if len(b) == 0 || svLowerByte(b[0]) != svLowerByte(name[i]) {
			return false
		}
		b = b[1:]
	}
	return len(b) == 0
}

func svProgramWord(b []byte) ([]byte, []byte) {
	b = trimScalar(b)
	i := 0
	for i < len(b) && !trimWSLUT[b[i]] {
		i++
	}
	return b[:i], trimScalar(b[i:])
}

func svInFoldList(b []byte, list []string) bool {
	for i := 0; i < len(list); i++ {
		if eqFoldASCII(b, list[i]) {
			return true
		}
	}
	return false
}

func svHasSuffixFold(w []byte, suf string) bool {
	return len(w) > len(suf) && hasSuffixFoldASCII(w, suf)
}

func svHasAnySuffix(w []byte, suffixes []string) bool {
	for i := 0; i < len(suffixes); i++ {
		if svHasSuffixFold(w, suffixes[i]) {
			return true
		}
	}
	return false
}
