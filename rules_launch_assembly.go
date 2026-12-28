package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

var secVecTokenAssemblyPlan = compileSecVecTokenAssemblyPlan()

func compileSecVecTokenAssemblyPlan() *ragel.TokenAssemblyPlan {
	nativeCls := fieldplan.NativeClassifier()
	unitLex, unitOpaque := fieldplan.UnitClassifiers()
	winCls, winMask := fieldplan.ProgramClassifierForRole("windows")

	statusMask := uint64(0)
	for _, role := range []string{"dir", "ipconfig", "systeminfo", "tasklist", "whoami", "hostname"} {
		if id := fieldplan.NativeRoleID(role); id >= 0 {
			statusMask |= uint64(1) << uint(id)
		}
	}
	cmdID := fieldplan.NativeRoleID

	word := func(ws ...string) ragel.MarkedArgCheck { return ragel.MarkedArgCheck{Kind: ragel.MarkedArgAnyWord, Words: ws} }
	unit := func(u fieldplan.Unit, sufs ...string) ragel.MarkedArgCheck {
		return ragel.MarkedArgCheck{Kind: ragel.MarkedArgUnitMask, UnitMask: uint64(u), Suffixes: sufs}
	}
	pathAll := func(u fieldplan.Unit, sufs ...string) ragel.MarkedArgCheck {
		return ragel.MarkedArgCheck{Kind: ragel.MarkedArgPathMask, PathMask: uint64(u), Suffixes: sufs}
	}
	remFile := func(sufs ...string) ragel.MarkedArgCheck {
		return ragel.MarkedArgCheck{Kind: ragel.MarkedArgRemoteFile, Suffixes: sufs}
	}
	remOrStaged := func(u fieldplan.Unit, sufs ...string) ragel.MarkedArgCheck {
		return ragel.MarkedArgCheck{Kind: ragel.MarkedArgRemoteOrStaged, PathMask: uint64(u), Suffixes: sufs}
	}
	regRoot := ragel.MarkedArgCheck{Kind: ragel.MarkedArgRegistryRoot}
	nonEmpty := ragel.MarkedArgCheck{Kind: ragel.MarkedArgNonEmpty}

	nativeName := fieldplan.UnitNativeName
	nativePath := fieldplan.UnitNativePath
	nativeStage := fieldplan.UnitNativeStage
	exeExts := []string{".exe", ".dll", ".ps1", ".bat", ".cmd"}

	sigs := []ragel.MarkedCmdSignature{
		{CommandID: cmdID("systeminfo")},
		{CommandID: cmdID("hostname")},
		{CommandID: cmdID("whoami")},
		{CommandID: cmdID("whoami"), Args: []ragel.MarkedArgCheck{word("/all", "/priv", "/groups", "/user")}},
		{CommandID: cmdID("ipconfig")},
		{CommandID: cmdID("ipconfig"), Args: []ragel.MarkedArgCheck{word("/all")}},
		{CommandID: cmdID("tasklist")},
		{CommandID: cmdID("tasklist"), Args: []ragel.MarkedArgCheck{word("/svc", "/v")}},
		{CommandID: cmdID("sessionStatus")},
		{CommandID: cmdID("query"), Args: []ragel.MarkedArgCheck{word("session", "user", "process")}},
		{CommandID: cmdID("schtasks"), Args: []ragel.MarkedArgCheck{word("/query")}},
		{CommandID: cmdID("schtasks"), Args: []ragel.MarkedArgCheck{word("/query"), word("/v")}},
		{CommandID: cmdID("schtasks"), Args: []ragel.MarkedArgCheck{word("/query"), word("/tn"), unit(nativeName)}},
		{CommandID: cmdID("dir")},
		{CommandID: cmdID("dir"), Args: []ragel.MarkedArgCheck{unit(nativePath)}},
		{CommandID: cmdID("type"), Args: []ragel.MarkedArgCheck{unit(nativePath)}},
		{CommandID: cmdID("net"), Args: []ragel.MarkedArgCheck{word("user", "localgroup", "share", "view")}},
		{CommandID: cmdID("net"), Args: []ragel.MarkedArgCheck{word("user", "localgroup", "group", "start", "stop", "pause", "continue"), unit(nativeName)}},
		{CommandID: cmdID("netstat"), Args: []ragel.MarkedArgCheck{word("-ano", "-an", "-ab", "-antp", "-anpt")}},
		{CommandID: cmdID("sc"), Args: []ragel.MarkedArgCheck{word("query", "queryex")}},
		{CommandID: cmdID("sc"), Args: []ragel.MarkedArgCheck{word("query", "queryex"), unit(nativeName)}},
		{CommandID: cmdID("sc"), Args: []ragel.MarkedArgCheck{word("query", "queryex"), word("state=all")}},
		{CommandID: cmdID("sc"), Args: []ragel.MarkedArgCheck{word("query", "queryex"), word("state="), word("all")}},
		{CommandID: cmdID("reg"), Args: []ragel.MarkedArgCheck{word("query"), regRoot}},
		{CommandID: cmdID("reg"), Args: []ragel.MarkedArgCheck{word("query"), regRoot, word("/v"), unit(nativeName)}},
		{CommandID: cmdID("reg"), Args: []ragel.MarkedArgCheck{word("export", "save"), regRoot, unit(nativeName|nativePath, ".reg", ".hiv", ".dat")}},
		{CommandID: cmdID("reg"), Args: []ragel.MarkedArgCheck{word("export", "save"), regRoot, unit(nativeName|nativePath, ".reg", ".hiv", ".dat"), word("/y")}},
		{CommandID: cmdID("reg"), Args: []ragel.MarkedArgCheck{word("add"), regRoot, word("/v"), unit(nativeName), word("/d"), nonEmpty}},
		{CommandID: cmdID("reg"), Args: []ragel.MarkedArgCheck{word("add"), regRoot, word("/v"), unit(nativeName), word("/d"), nonEmpty, word("/f")}},
		{CommandID: cmdID("wmic"), Args: []ragel.MarkedArgCheck{
			word("os", "process", "service", "computersystem", "useraccount", "group", "logicaldisk", "share", "qfe"),
			word("get"),
			{Kind: ragel.MarkedArgUnitOrRemoteOpt, UnitMask: uint64(nativeName), Prefix: "/format:", Suffixes: []string{".xsl"}},
		}},
		{CommandID: cmdID("wmic"), Args: []ragel.MarkedArgCheck{
			word("os", "process", "service", "computersystem", "useraccount", "group", "logicaldisk", "share", "qfe"),
			word("list"),
			word("brief", "full"),
		}},
		{CommandID: cmdID("mshta"), Args: []ragel.MarkedArgCheck{remOrStaged(nativeStage|nativePath, ".hta")}},
		{CommandID: cmdID("hh"), Args: []ragel.MarkedArgCheck{remFile(".chm")}},
		{CommandID: cmdID("certutil"), Args: []ragel.MarkedArgCheck{word("-decode", "-decodehex"), unit(nativePath | nativeName), unit(nativePath|nativeName, exeExts...)}},
		{CommandID: cmdID("curl"), Args: []ragel.MarkedArgCheck{remFile(), word("-o", "--output"), unit(nativePath, exeExts...)}},
		{CommandID: cmdID("pcalua"), Args: []ragel.MarkedArgCheck{word("-a"), unit(nativePath, ".exe")}},
		{CommandID: cmdID("pcalua"), Args: []ragel.MarkedArgCheck{word("-m"), word("-a"), unit(nativePath, ".exe")}},
		{CommandID: cmdID("msbuild"), Args: []ragel.MarkedArgCheck{
			unit(nativePath, ".csproj", ".proj", ".xml"),
			{Kind: ragel.MarkedArgEqualKV, Prefix: "/p:"},
		}},
		{CommandID: cmdID("cdb"), Args: []ragel.MarkedArgCheck{word("-cf"), unit(nativePath), unit(nativePath, ".exe")}},
		{CommandID: cmdID("mavinject"), Args: []ragel.MarkedArgCheck{unit(fieldplan.UnitDecimal), word("/injectrunning"), unit(nativePath, ".dll")}},
	}
	_ = pathAll

	return ragel.CompileTokenAssemblyPlan(ragel.TokenAssemblySpec{
		MaxBytes: 512,
		URIPlan:  uriTextPlan,
		FormPlan: formTextPlan,
		Slice: ragel.TokenSliceSpec{
			EnvNames:  []string{"PATH", "SHELL", "HOME", "USER", "LOGNAME", "HOSTNAME", "PWD", "OLDPWD", "BASH", "BASH_VERSION", "PS1", "PS2", "TERM", "LANG", "TMPDIR"},
			SepName:   "IFS",
			MinSlices: 2,
			MaxSlices: 24,
		},
		Marked: ragel.MarkedEvalSpec{
			WordsPlan:         markedNativeWords,
			StatusClassifier:  nativeCls,
			StatusMask:        statusMask,
			OpClassifier:      unitLex,
			OpMask:            uint64(fieldplan.UnitOperation),
			NativeClassifier:  nativeCls,
			UnitClassifier:    unitLex,
			UnitOpaque:        unitOpaque,
			UnitOpaqueBit:     uint64(nativeStage),
			UnitNativeNameBit: uint64(nativeName),
			UnitNativePathBit: uint64(nativePath),
			UnitDecimalBit:    uint64(fieldplan.UnitDecimal),
			UnitFileBit:       uint64(fieldplan.UnitFile),
			UnitKeyBit:        uint64(fieldplan.UnitKey),
			PipeRightWords:    []string{"more", "more.com", "sort", "clip"},
			DownloadWords:     []string{"curl", "wget", "Invoke-WebRequest"},
			ObjectWords:       []string{"New-Object"},
			ObjectTypes:       []string{"net.webclient", "system.net.webclient"},
			RegistryRoots:     []string{"hklm", "hkcu", "hkcr", "hku", "hkey_local_machine", "hkey_current_user"},
			ScriptCommandID:   cmdID("script"),
			ScriptEngineFlags: []string{"//e:jscript", "//e:vbscript"},
			ScriptEngineExts:  [][]string{{".js", ".jse"}, {".vbs", ".vbe"}},
			PowerShellCmdID:   cmdID("powershell"),
			PowerShellSpec: ragel.MarkedPowerShellSpec{
				SkipFlags:       []string{"-NoProfile", "-NonInteractive", "-NoLogo"},
				SkipValFlags:    []string{"-ExecutionPolicy", "-WindowStyle"},
				CommandFlags:    []string{"-Command", "-c"},
				FileFlags:       []string{"-file"},
				FileSuffix:      ".ps1",
				EncodedFlags:    []string{"-EncodedCommand", "-enc", "-e"},
				DNSVerb:         "Resolve-DnsName",
				SingleCmdWords:  []string{"whoami", "hostname", "Get-Process", "[Environment]::UserName", "[Environment]::MachineName", "Get-Service", "Get-ChildItem", "Get-ComputerInfo", "Get-Location", "Get-NetTCPConnection", "Get-NetUDPEndpoint", "Get-NetIPConfiguration"},
				ListVerbs:       []string{"Get-ChildItem", "gci", "dir"},
				ListEnvArgs:     []string{"Env:", "Env:\\"},
				WmiVerbs:        []string{"Get-WmiObject", "Get-CimInstance"},
				WmiPrefix:       "win32_",
				TransferVerb:    "Start-BitsTransfer",
				TransferSrcFlag: "-Source",
				TransferDstFlag: "-Destination",
			},
			SpecialArgCmds: ragel.MarkedSpecialCmds{
				ScriptCmdID:     cmdID("script"),
				ScriptExts:      []string{".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh"},
				InstallerCmdID:  cmdID("msiexec"),
				InstallerSrcs:   []string{"/i", "/package", "/a"},
				InstallerExts:   []string{".msi", ".msp"},
				InstallerFlags:  []string{"/quiet", "/qn", "/q", "/norestart", "/passive"},
				BitsCmdID:       cmdID("bitsadmin"),
				BitsVerb:        "/transfer",
				BitsPrioFlag:    "/priority",
				BitsDLFlag:      "/download",
				BitsExts:        exeExts,
				RegSrvCmdID:     cmdID("regsvr32"),
				RegSrvExt:       ".dll",
				RegSrvOptPrefix: "/i:",
				RegSrvOptExt:    ".sct",
				RegSrvFlags:     []string{"/s", "/n", "/u"},
				RunDllCmdID:     cmdID("rundll32"),
				RunDllExt:       ".dll",
				RunDllInfExt:    ".inf",
				InstallUtilID:   cmdID("installutil"),
				InstallUtilExts: []string{".exe", ".dll"},
				InstallUtilFlag: "/u",
				OdbcCmdID:       cmdID("odbcconf"),
				OdbcFlagA:       "/a",
				OdbcFlagAction:  "{regsvr",
				OdbcExt:         ".dll",
				WizardCmdID:     cmdID("xwizard"),
				WizardVerb:      "RunWizard",
				WizardExt:       ".dll",
			},
			Signatures: sigs,
			VerbNoun: ragel.MarkedVerbNounSpec{
				BareWords:       []string{"iex"},
				ZeroArgVerb:     "Get",
				ZeroArgNouns:    []string{"Process", "Service", "ComputerInfo", "Location", "ChildItem"},
				AltZeroVerb:     "Invoke",
				AltZeroNoun:     "Expression",
				StartVerb:       "Start",
				StartNoun:       "Process",
				StartArgUnit:    uint64(nativeName | nativePath),
				PathOptFlags:    []string{"-Path", "-LiteralPath"},
				PathArgUnit:     uint64(nativePath | fieldplan.UnitFile | nativeName),
				PathSingleVerb:  "Get",
				PathSingleNouns: []string{"Content", "ChildItem"},
				PathForceVerb:   "Remove",
				PathForceNoun:   "Item",
				PathForceFlag:   "-Force",
				PathValueVerbs:  []string{"Set", "Add"},
				PathValueNoun:   "Content",
				PathValueFlag:   "-Value",
				PathValueUnit:   uint64(nativeName),
			},
		},
		Binding: ragel.TokenBindingSpec{
			BindEnvNames:       []string{"TEMP", "TMP", "PATH", "PATHEXT", "COMSPEC", "WINDIR", "SYSTEMROOT", "USERPROFILE", "APPDATA"},
			WinShellClassifier: winCls,
			WinShellMask:       winMask,
			VarClassifier:      unitLex,
			VarMask:            uint64(fieldplan.UnitVariable),
			StatusClassifier:   nativeCls,
			StatusMask:         statusMask,
			DelayedFlag:        "/v:on",
			ExecFlag:           "/c",
			LoopKeyword:        "for",
			LoopCaptureFlag:    "/f",
			LoopInKeyword:      "in",
			LoopDoKeyword:      "do",
			LoopEchoKeyword:    "echo",
			AssignKeyword:      "set",
			CallKeyword:        "call",
			PingCmds:           []string{"ping", "ping.exe"},
			LookupCmds:         []string{"nslookup", "nslookup.exe"},
		},
	})
}

func assemblyCandidate(c *ragel.ActionCtx) bool {
	if n := c.TrackLen(); c.Track() == ragel.TrackBase64 || n < 5 || n > 512 {
		return false
	}
	m := &c.Stats().RawByteMask
	if c.Track() == ragel.TrackDecoded {
		m = &c.Stats().NormByteMask
	}
	return m[1]&(1<<(0x60&63)|1<<('^'&63)) != 0 ||
		m[0]&(1<<'%'|1<<'!') != 0 && m[0]&(1<<'&'|1<<'(') != 0 ||
		m[0]&(1<<'$'|1<<':') == 1<<'$'|1<<':' && m[1]&(1<<('{'&63)|1<<('}'&63)) == 1<<('{'&63)|1<<('}'&63)
}

func (d *docContextTrackState) commandAssembly(c *ragel.ActionCtx) {
	if !assemblyCandidate(c) {
		return
	}
	switch secVecTokenAssemblyPlan.EvalTrack(c) {
	case ragel.TokenAssemblySlice:
		c.SetFlag(d.spec.flags.sliceProgram)
	case ragel.TokenAssemblyMarked:
		c.SetFlag(d.spec.flags.nativeWord)
	case ragel.TokenAssemblyBinding:
		c.SetFlag(d.spec.flags.nativeBinding)
	}
}

func assembledProgram(b []byte) string {
	switch secVecTokenAssemblyPlan.EvalBytes(b, true) {
	case ragel.TokenAssemblySlice:
		return "environment_word_assembly"
	case ragel.TokenAssemblyMarked:
		return "escaped_native_word"
	case ragel.TokenAssemblyBinding:
		return "native_program_binding"
	}
	return ""
}

func sliceProgram(b []byte) bool {
	return secVecTokenAssemblyPlan.EvalSliceBytes(b)
}

func assemblyTrack(sc *ragel.Scratch, f *payloadFlagIDs) (ragel.TrackKind, string) {
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !sc.Stats.HasDecoded {
			break
		}
		if sc.TrackHasFlag(tr, f.nativeWord) {
			return tr, "escaped_native_word"
		}
		if sc.TrackHasFlag(tr, f.nativeBinding) {
			return tr, "native_program_binding"
		}
		if sc.TrackHasFlag(tr, f.sliceProgram) {
			return tr, "environment_word_assembly"
		}
	}
	return 0, ""
}

func assemblyTrackFacts(acts ragel.ActionFacts, st *ragel.StreamStats, f *payloadFlagIDs) (ragel.TrackKind, string) {
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !st.HasDecoded {
			break
		}
		if acts.Flag(tr, f.nativeWord) {
			return tr, "escaped_native_word"
		}
		if acts.Flag(tr, f.nativeBinding) {
			return tr, "native_program_binding"
		}
		if acts.Flag(tr, f.sliceProgram) {
			return tr, "environment_word_assembly"
		}
	}
	return 0, ""
}
