package fieldplan

import "github.com/yaklang/minirehs/ragel"

const (
	phraseGap        = "[ \t]+"
	nativePlainPath  = "[A-Za-z]:[/\\\\][A-Za-z0-9_/.$()\\\\-]*"
	nativeSpacedPath = "[A-Za-z]:[/\\\\][ A-Za-z0-9_/.$()\\\\-]*"
)

func quotedOrBare(pattern string) string   { return "(?:" + pattern + "|" + quotedWhole(pattern) + ")" }
func foldedArgument(pattern string) string { return quotedOrBare("(?i:" + pattern + ")") }

// A top-level invocation and a verb selected by the Windows option
// production use the same lexicon but have different arity constraints.
// These tables are generated once. No strings reach the role reducer.
func nativeArguments(role string, wrapped bool) (patterns []string, empty, covered bool) {
	name := quotedOrBare(NativeNamePattern)
	path := "(?:" + nativePlainPath + "|" + quotedWhole(nativeSpacedPath) + ")"
	f := foldedArgument
	switch role {
	case "systeminfo", "hostname", "sessionStatus":
		empty = wrapped
	case "whoami":
		patterns = []string{f("/(?:all|priv|groups|user)")}
		empty = wrapped
	case "ipconfig":
		patterns = []string{f("/all")}
		empty = wrapped
	case "tasklist":
		patterns = []string{f("/(?:svc|v)")}
		empty = wrapped
	case "query":
		if wrapped {
			patterns = []string{f("session|user|process")}
		}
	case "schtasks":
		if wrapped {
			patterns = []string{f("/query") + "(?:" + phraseGap + "(?:" + f("/v") + "|" + f("/tn") + phraseGap + name + "))?"}
		}
	case "dir", "type":
		patterns = []string{path}
		empty = wrapped && role == "dir"
	case "net":
		single := "user|localgroup"
		multi := "user|localgroup|group"
		if wrapped {
			single += "|share|view"
			multi += "|start|stop|pause|continue"
		}
		patterns = []string{f(single), f(multi) + phraseGap + name}
	case "netstat":
		patterns = []string{f("-(?:ano|an|ab|antp|anpt)")}
	case "sc":
		if wrapped {
			query := f("query|queryex")
			patterns = []string{query, query + phraseGap + "(?:" + name + "|" + f("state=all") + "|" + f("state=") + phraseGap + f("all") + ")"}
		}
	default:
		return nil, false, false
	}
	return patterns, empty, true
}

func nativeWords() *ragel.PhraseWords {
	return &ragel.PhraseWords{Quotes: "'\"", EmbeddedAfter: "=:", Reject: "#\x60|;&", Max: 12}
}

func nativeRow(key string, rules ...ragel.PhraseRule) ragel.PhraseState {
	return ragel.PhraseState{Name: key, SkipSeparators: true, Words: nativeWords(), Rules: rules}
}

func remoteTargetPattern(path string) []ragel.PhraseRule {
	return resourceRules(networkScheme, path, PhraseComplete)
}

func withExtendedNativeStates(states []ragel.PhraseState, verbIndex int) []ragel.PhraseState {
	nativePath := nativeSpacedPath
	regRoot := "(?i:hklm|hkcu|hkcr|hku|hkey_local_machine|hkey_current_user)\\\\[^;|&<>]+"
	nativeStage := nativeSpacedPath
	// UnitNativeStage requires a staging directory segment before the filename.
	stageReq := "(?i:[a-z]:[/\\\\](?:[ A-Za-z0-9_/.$()\\\\-]*[/\\\\])?(?:temp|tmp|downloads|public|cache)[/\\\\][ A-Za-z0-9_/.$()\\\\-]*)"
	execExt := "(?i:[.](?:exe|dll|ps1|bat|cmd))"
	scriptExt := "(?i:[.](?:js|jse|vbs|vbe|wsf|wsh))"
	remoteAny := resourceRules(networkScheme, "/[^?#].*", PhraseComplete)[0]
	remoteAnyNext := func(next string, out uint64) ragel.PhraseRule {
		r := remoteAny
		r.Next, r.Output = next, out
		return r
	}
	var msiSource uint64 = PhraseOperand << 1
	var regSource uint64 = PhraseOperand << 2

	addHead := func(role, names string, customHead string, key string, allowBare, allowWrapped bool) {
		if allowBare {
			pat := customHead
			if pat == "" {
				pat = nativePattern(names, true)
			}
			states[0].Rules = append(states[0].Rules, ragel.PhraseRule{
				Pattern: pat, Next: key, Entered: PhraseOperand, Output: PhraseResolved,
			})
		}
		if allowWrapped {
			head := nativePattern(names, false)
			states[verbIndex].Rules = append(states[verbIndex].Rules, ragel.PhraseRule{
				Pattern: head, Next: key, Entered: PhraseOperand, Output: PhraseResolved,
			})
		}
	}

	// reg: export/save only when wrapped; query/add both bare and wrapped.
	regCommon := []ragel.PhraseRule{
		{Pattern: "(?i:query)", Next: "reg-query-root"},
		{Pattern: "(?i:add)", Next: "reg-add-root"},
	}
	regWrapped := append([]ragel.PhraseRule{
		{Pattern: "(?i:export|save)", Next: "reg-export-root"},
	}, regCommon...)
	states = append(states,
		nativeRow("native-reg", regCommon...),
		nativeRow("verb-reg", regWrapped...),
		nativeRow("reg-query-root", ragel.PhraseRule{Pattern: regRoot, Next: "reg-query-v", Output: PhraseComplete}),
		nativeRow("reg-query-v", ragel.PhraseRule{Pattern: "(?i:/v)", Next: "reg-query-name"}),
		nativeRow("reg-query-name", ragel.PhraseRule{Pattern: NativeNamePattern, Output: PhraseComplete}),
		nativeRow("reg-add-root", ragel.PhraseRule{Pattern: regRoot, Next: "reg-add-v"}),
		nativeRow("reg-add-v", ragel.PhraseRule{Pattern: "(?i:/v)", Next: "reg-add-name"}),
		nativeRow("reg-add-name", ragel.PhraseRule{Pattern: NativeNamePattern, Next: "reg-add-d"}),
		nativeRow("reg-add-d", ragel.PhraseRule{Pattern: "(?i:/d)", Next: "reg-add-val"}),
		nativeRow("reg-add-val", ragel.PhraseRule{Pattern: ".+", Next: "reg-add-f", Output: PhraseComplete}),
		nativeRow("reg-add-f", ragel.PhraseRule{Pattern: "(?i:/f)", Output: PhraseComplete}),
		nativeRow("reg-export-root", ragel.PhraseRule{Pattern: regRoot, Next: "reg-export-dst"}),
		nativeRow("reg-export-dst", ragel.PhraseRule{Pattern: "(?:" + nativePath + "|" + NativeNamePattern + ")(?i:[.](?:reg|hiv|dat))", Next: "reg-export-y", Output: PhraseComplete}),
		nativeRow("reg-export-y", ragel.PhraseRule{Pattern: "(?i:/y)", Output: PhraseComplete}),
	)
	addHead("reg", "reg", "", "native-reg", true, false)
	addHead("reg", "reg", "", "verb-reg", false, true)

	// wmic
	wmicProp := nativeRow("wmic-prop", ragel.PhraseRule{Pattern: NativeNamePattern, Output: PhraseComplete})
	wmicProp.Windows = append(resourceWindows("(?i:/format:)"+networkScheme), resourceWindows("(?i:/format:)\""+networkScheme)...)
	wmicProp.Rules = append(wmicProp.Rules,
		ragel.PhraseRule{Pattern: "(?i:/format:)" + networkScheme + "[^:/?#]+(?::[0-9]{1,5})?/[^?#]+(?i:[.]xsl)(?:[?#].*)?", Windows: 1, Output: PhraseComplete},
		ragel.PhraseRule{Pattern: "(?i:/format:)" + networkScheme + "[^:/?#]+/[^?#]+(?i:[.]xsl)(?:[?#].*)?", Windows: 2, Output: PhraseComplete},
		ragel.PhraseRule{Pattern: "(?i:/format:)\"" + networkScheme + "[^:/?#\"]+(?::[0-9]{1,5})?/[^?#\"]+(?i:[.]xsl)(?:[?#][^\"]*)?\"", Windows: 4, Output: PhraseComplete},
		ragel.PhraseRule{Pattern: "(?i:/format:)\"" + networkScheme + "[^:/?#\"]+/[^?#\"]+(?i:[.]xsl)(?:[?#][^\"]*)?\"", Windows: 8, Output: PhraseComplete},
	)
	states = append(states,
		nativeRow("native-wmic", ragel.PhraseRule{Pattern: "(?i:os|process|service|computersystem|useraccount|group|logicaldisk|share|qfe)", Next: "wmic-verb"}),
		nativeRow("wmic-verb", ragel.PhraseRule{Pattern: "(?i:get)", Next: "wmic-prop"}, ragel.PhraseRule{Pattern: "(?i:list)", Next: "wmic-fmt"}),
		wmicProp,
		nativeRow("wmic-fmt", ragel.PhraseRule{Pattern: "(?i:brief|full)", Output: PhraseComplete}),
	)
	addHead("wmic", "wmic", "", "native-wmic", true, true)

	// powershell / pwsh
	dnsRule := ragel.PhraseRule{Pattern: "(?:" + labelPart + "[.]" + knownMarker + "[.]" + labelPart + "[.]|" + knownMarker + "[0-9]+[.]" + labelPart + "[.])[A-Za-z0-9.-]+", Min: 9, Windows: 1, Output: PhraseComplete}
	psDNS := nativeRow("ps-dns", dnsRule)
	psDNS.Windows = []ragel.PhraseWindow{{Qualified: true}}
	psBitsSrc := nativeRow("ps-bits-src", func() ragel.PhraseRule { r := remoteAnyNext("ps-bits-2", 0); return r }())
	psBitsSrc.Windows = []ragel.PhraseWindow{{After: networkScheme, Before: ":/?#", Qualified: true}}
	psCmdSingle := "(?i:whoami|hostname|Get-Process|\\[Environment\\]::UserName|\\[Environment\\]::MachineName|Get-Service|Get-ChildItem|Get-ComputerInfo|Get-Location|Get-NetTCPConnection|Get-NetUDPEndpoint|Get-NetIPConfiguration)"
	psCmd := nativeRow("ps-cmd",
		ragel.PhraseRule{Pattern: psCmdSingle, Output: PhraseComplete},
		ragel.PhraseRule{Pattern: "(?i:Resolve-DnsName)", Next: "ps-dns"},
		ragel.PhraseRule{Pattern: "(?i:Get-ChildItem|gci|dir)", Next: "ps-env"},
		ragel.PhraseRule{Pattern: "(?i:Get-WmiObject|Get-CimInstance)", Next: "ps-wmi"},
		ragel.PhraseRule{Pattern: "(?i:Start-BitsTransfer)", Next: "ps-bits-1"},
		ragel.PhraseRule{Pattern: "(?i:Get-ChildItem|gci|dir)[ \t]+(?i:env:|env:\\\\)", Quoting: ragel.WordQuoted, Output: PhraseComplete},
		ragel.PhraseRule{Pattern: "(?i:Get-WmiObject|Get-CimInstance)[ \t]+(?i:win32_)" + NativeNamePattern, Quoting: ragel.WordQuoted, Output: PhraseComplete},
	)
	psCmd.Windows = []ragel.PhraseWindow{{After: "(?i:Resolve-DnsName)[ \t]+", Qualified: true}}
	psCmd.Rules = append(psCmd.Rules, ragel.PhraseRule{
		Pattern: "(?i:Resolve-DnsName)[ \t]+(?:" + labelPart + "[.]" + knownMarker + "[.]" + labelPart + "[.]|" + knownMarker + "[0-9]+[.]" + labelPart + "[.])[A-Za-z0-9.-]+",
		Quoting: ragel.WordQuoted, Windows: 1, Output: PhraseComplete,
	})
	states = append(states,
		nativeRow("native-powershell",
			ragel.PhraseRule{Pattern: "(?i:-NoProfile|-NonInteractive|-NoLogo)", Next: "native-powershell"},
			ragel.PhraseRule{Pattern: "(?i:-ExecutionPolicy|-WindowStyle)", Next: "ps-policy-val"},
			ragel.PhraseRule{Pattern: "(?i:-Command|-c)", Next: "ps-cmd"},
			ragel.PhraseRule{Pattern: "(?i:-File)", Next: "ps-file"},
			ragel.PhraseRule{Pattern: "(?i:-EncodedCommand|-enc|-e)", Next: "ps-enc"},
			ragel.PhraseRule{Pattern: "(?i:Resolve-DnsName)", Next: "ps-dns"},
		),
		nativeRow("ps-policy-val", ragel.PhraseRule{Pattern: NativeNamePattern, Next: "native-powershell"}),
		psCmd,
		psDNS,
		nativeRow("ps-env", ragel.PhraseRule{Pattern: "(?i:env:|env:\\\\)", Output: PhraseComplete}),
		nativeRow("ps-wmi", ragel.PhraseRule{Pattern: "(?i:win32_)" + NativeNamePattern, Output: PhraseComplete}),
		nativeRow("ps-bits-1", ragel.PhraseRule{Pattern: "(?i:-Source)", Next: "ps-bits-src"}),
		psBitsSrc,
		nativeRow("ps-bits-2", ragel.PhraseRule{Pattern: "(?i:-Destination)", Next: "ps-bits-dst"}),
		nativeRow("ps-bits-dst", ragel.PhraseRule{Pattern: nativePath, Output: PhraseComplete}),
		nativeRow("ps-file", ragel.PhraseRule{Pattern: "(?:" + nativePath + "|" + NativeNamePattern + ")(?i:[.]ps1)", Output: PhraseComplete}),
		nativeRow("ps-enc", ragel.PhraseRule{Pattern: "(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{4}|[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{2}==)", Min: 8, Output: PhraseComplete}),
	)
	addHead("powershell", "powershell|pwsh", "", "native-powershell", true, true)

	// mshta
	mshtaRow := nativeRow("native-mshta", append(remoteTargetPattern("/[^?#]+(?i:[.]hta)(?:[?#].*)?"),
		ragel.PhraseRule{Pattern: stageReq + "(?i:[.]hta)", Output: PhraseComplete})...)
	mshtaRow.Windows = resourceWindows(networkScheme)
	states = append(states, mshtaRow)
	addHead("mshta", "mshta", "", "native-mshta", true, true)

	// hh
	hhRow := nativeRow("native-hh", remoteTargetPattern("/[^?#]+(?i:[.]chm)(?:[?#].*)?")...)
	hhRow.Windows = resourceWindows(networkScheme)
	states = append(states, hhRow)
	addHead("hh", "hh", "", "native-hh", true, true)

	// cscript / wscript
	states = append(states, nativeRow("native-script",
		ragel.PhraseRule{Pattern: "//(?i:e:)?" + NativeNamePattern, Next: "native-script"},
		ragel.PhraseRule{Pattern: stageReq + scriptExt, Output: PhraseComplete},
	))
	addHead("script", "cscript|wscript", "", "native-script", true, true)

	// msiexec
	msiURL := nativeRow("msi-src", remoteTargetPattern("/[^?#]+(?i:[.]msi|[.]msp)(?:[?#].*)?")...)
	for i := range msiURL.Rules {
		msiURL.Rules[i].Next = "native-msiexec"
	}
	msiURL.Windows = resourceWindows(networkScheme)
	states = append(states,
		nativeRow("native-msiexec",
			ragel.PhraseRule{Pattern: "(?i:/quiet|/qn|/q|/norestart|/passive)", Require: msiSource, Next: "native-msiexec", Output: PhraseComplete},
			ragel.PhraseRule{Pattern: "(?i:/quiet|/qn|/q|/norestart|/passive)", Exclude: msiSource, Next: "native-msiexec"},
			ragel.PhraseRule{Pattern: "(?i:/i|/package|/a)", Exclude: msiSource, Entered: msiSource, Next: "msi-src"},
		),
		msiURL,
	)
	addHead("msiexec", "msiexec", "", "native-msiexec", true, true)

	// certutil
	states = append(states,
		nativeRow("native-certutil", ragel.PhraseRule{Pattern: "(?i:-decode|-decodehex)", Next: "cert-src"}),
		nativeRow("cert-src", ragel.PhraseRule{Pattern: "(?:" + nativePath + "|" + NativeNamePattern + ")", Next: "cert-dst"}),
		nativeRow("cert-dst", ragel.PhraseRule{Pattern: "(?:" + nativePath + "|" + NativeNamePattern + ")" + execExt, Output: PhraseComplete}),
	)
	addHead("certutil", "certutil", "", "native-certutil", true, true)

	// curl (native: wrapped or non-plain-lowercase head)
	curlSrc := nativeRow("native-curl", remoteAnyNext("curl-opt", 0))
	curlSrc.Windows = []ragel.PhraseWindow{{After: networkScheme, Before: ":/?#", Qualified: true}}
	states = append(states, curlSrc,
		nativeRow("curl-opt", ragel.PhraseRule{Pattern: "(?i:-o|--output)", Next: "curl-dst"}),
		nativeRow("curl-dst", ragel.PhraseRule{Pattern: nativePath + execExt, Output: PhraseComplete}),
	)
	nativeCurlHead := "(?i:[a-z]:[/\\\\](?:[a-z0-9_.$()-]*[/\\\\])*curl[.]exe|curl[.]exe)|(?:C(?i:url)|c(?:U(?i:rl)|u(?:R(?i:l)|rL)))"
	addHead("curl", "curl", nativeCurlHead, "native-curl", true, true)

	// bitsadmin
	bitsOpt := nativeRow("bits-opt",
		ragel.PhraseRule{Pattern: "(?i:/download)", Next: "bits-opt"},
		ragel.PhraseRule{Pattern: "(?i:/priority)", Next: "bits-prio"},
		remoteAnyNext("bits-dst", 0),
	)
	bitsOpt.Windows = []ragel.PhraseWindow{{After: networkScheme, Before: ":/?#", Qualified: true}}
	states = append(states,
		nativeRow("native-bitsadmin", ragel.PhraseRule{Pattern: "(?i:/transfer)", Next: "bits-job"}),
		nativeRow("bits-job", ragel.PhraseRule{Pattern: ".+", Next: "bits-first"}),
		nativeRow("bits-first",
			ragel.PhraseRule{Pattern: "(?i:/download)", Next: "bits-opt"},
			ragel.PhraseRule{Pattern: "(?i:/priority)", Next: "bits-prio"},
		),
		bitsOpt,
		nativeRow("bits-prio", ragel.PhraseRule{Pattern: NativeNamePattern, Next: "bits-opt"}),
		nativeRow("bits-dst", ragel.PhraseRule{Pattern: nativePath + execExt, Output: PhraseComplete}),
	)
	addHead("bitsadmin", "bitsadmin", "", "native-bitsadmin", true, true)

	// regsvr32
	regsvr := nativeRow("native-regsvr32",
		ragel.PhraseRule{Pattern: "(?i:/[snu])", Next: "native-regsvr32"},
		ragel.PhraseRule{Pattern: nativePath + "(?i:[.]dll)", Output: PhraseComplete},
		ragel.PhraseRule{Pattern: NativeNamePattern + "(?i:[.]dll)", Require: regSource, Output: PhraseComplete},
	)
	regsvr.Windows = append(resourceWindows("(?i:/i:)"+networkScheme), resourceWindows("(?i:/i:)\""+networkScheme)...)
	regsvr.Rules = append(regsvr.Rules,
		ragel.PhraseRule{Pattern: "(?i:/i:)" + networkScheme + "[^:/?#]+(?::[0-9]{1,5})?/[^?#]+(?i:[.]sct)(?:[?#].*)?", Windows: 1, Entered: regSource, Next: "native-regsvr32"},
		ragel.PhraseRule{Pattern: "(?i:/i:)" + networkScheme + "[^:/?#]+/[^?#]+(?i:[.]sct)(?:[?#].*)?", Windows: 2, Entered: regSource, Next: "native-regsvr32"},
		ragel.PhraseRule{Pattern: "(?i:/i:)\"" + networkScheme + "[^:/?#\"]+(?::[0-9]{1,5})?/[^?#\"]+(?i:[.]sct)(?:[?#][^\"]*)?\"", Windows: 4, Entered: regSource, Next: "native-regsvr32"},
		ragel.PhraseRule{Pattern: "(?i:/i:)\"" + networkScheme + "[^:/?#\"]+/[^?#\"]+(?i:[.]sct)(?:[?#][^\"]*)?\"", Windows: 8, Entered: regSource, Next: "native-regsvr32"},
	)
	states = append(states, regsvr)
	addHead("regsvr32", "regsvr32", "", "native-regsvr32", true, true)

	// rundll32
	rundll1 := nativeRow("rundll-1",
		ragel.PhraseRule{Pattern: nativePath + "(?i:[.]inf)(?:,.*)?", Output: PhraseComplete},
		ragel.PhraseRule{Pattern: networkScheme + "[^:/?#]+(?::[0-9]{1,5})?/[^?#,]+(?:[?#][^,]*)?(?:,.*)?", Windows: 1, Output: PhraseComplete},
		ragel.PhraseRule{Pattern: DecimalPattern, Next: "rundll-2"},
	)
	rundll1.Windows = []ragel.PhraseWindow{{After: networkScheme, Before: ":/?#", Qualified: true}}
	states = append(states,
		nativeRow("native-rundll32",
			ragel.PhraseRule{Pattern: stageReq + "(?i:[.]dll)," + NativeNamePattern, Next: "rundll-1", Output: PhraseComplete},
			ragel.PhraseRule{Pattern: "[^,]+(?i:[.]dll)," + NativeNamePattern, Next: "rundll-1"},
		),
		rundll1,
		nativeRow("rundll-2", ragel.PhraseRule{Pattern: nativePath, Next: "rundll-3"}),
		nativeRow("rundll-3", ragel.PhraseRule{Pattern: NativeNamePattern, Output: PhraseComplete}),
	)
	addHead("rundll32", "rundll32", "", "native-rundll32", true, true)

	// pcalua, msbuild, cdb, installutil, mavinject, odbcconf, xwizard
	_ = nativeStage
	states = append(states,
		nativeRow("native-pcalua", ragel.PhraseRule{Pattern: "(?i:-m)", Next: "pcalua-a"}, ragel.PhraseRule{Pattern: "(?i:-a)", Next: "pcalua-exe"}),
		nativeRow("pcalua-a", ragel.PhraseRule{Pattern: "(?i:-a)", Next: "pcalua-exe"}),
		nativeRow("pcalua-exe", ragel.PhraseRule{Pattern: nativePath + "(?i:[.]exe)", Output: PhraseComplete}),

		nativeRow("native-msbuild", ragel.PhraseRule{Pattern: nativePath + "(?i:[.](?:csproj|proj|xml))", Next: "msbuild-p"}),
		nativeRow("msbuild-p", ragel.PhraseRule{Pattern: "(?i:/p:)[^=]+=.+", Output: PhraseComplete}),

		nativeRow("native-cdb", ragel.PhraseRule{Pattern: "(?i:-cf)", Next: "cdb-script"}),
		nativeRow("cdb-script", ragel.PhraseRule{Pattern: nativePath, Next: "cdb-exe"}),
		nativeRow("cdb-exe", ragel.PhraseRule{Pattern: ".+(?i:[.]exe)", Output: PhraseComplete}),

		nativeRow("native-installutil",
			ragel.PhraseRule{Pattern: "(?i:/u)", Next: "install-last"},
			ragel.PhraseRule{Pattern: nativePath + "(?i:[.](?:exe|dll))", Next: "install-more", Output: PhraseComplete},
			ragel.PhraseRule{Pattern: ".+", Next: "install-more"},
		),
		nativeRow("install-more",
			ragel.PhraseRule{Pattern: "(?i:/u)", Next: "install-last"},
			ragel.PhraseRule{Pattern: ".+", Next: "install-more"},
		),
		nativeRow("install-last",
			ragel.PhraseRule{Pattern: nativePath + "(?i:[.](?:exe|dll))", Next: "install-more", Output: PhraseComplete},
			ragel.PhraseRule{Pattern: "(?i:/u)", Next: "install-last"},
			ragel.PhraseRule{Pattern: ".+", Next: "install-more"},
		),

		nativeRow("native-mavinject", ragel.PhraseRule{Pattern: DecimalPattern, Next: "mav-act"}),
		nativeRow("mav-act", ragel.PhraseRule{Pattern: "(?i:/injectrunning)", Next: "mav-dll"}),
		nativeRow("mav-dll", ragel.PhraseRule{Pattern: nativePath + "(?i:[.]dll)", Output: PhraseComplete}),

		nativeRow("native-odbcconf", ragel.PhraseRule{Pattern: "(?i:/a)", Next: "odbc-regsvr"}),
		nativeRow("odbc-regsvr", ragel.PhraseRule{Pattern: "(?i:[{]regsvr)", Next: "odbc-dll"}),
		nativeRow("odbc-dll", ragel.PhraseRule{Pattern: nativePath + "(?i:[.]dll)[}]", Output: PhraseComplete}),

		nativeRow("native-xwizard", ragel.PhraseRule{Pattern: "(?i:RunWizard)", Next: "xwiz-clsid"}),
		nativeRow("xwiz-clsid", ragel.PhraseRule{Pattern: "[{].*[}]", Min: 38, Max: 38, Next: "xwiz-dll"}),
		nativeRow("xwiz-dll", ragel.PhraseRule{Pattern: nativePath + "(?i:[.]dll)", Output: PhraseComplete}),
	)
	for _, r := range []struct{ role, names string }{
		{"pcalua", "pcalua"},
		{"msbuild", "msbuild"},
		{"cdb", "cdb"},
		{"installutil", "installutil"},
		{"mavinject", "mavinject"},
		{"odbcconf", "odbcconf"},
		{"xwizard", "xwizard"},
	} {
		addHead(r.role, r.names, "", "native-"+r.role, true, true)
	}
	return states
}

func withNativeStates(states []ragel.PhraseState) []ragel.PhraseState {
	pos := len(states)
	states = append(states, ragel.PhraseState{Name: "windows-switch", SkipSeparators: true, Rules: []ragel.PhraseRule{
		{Pattern: "(?i:/[dsq])", Next: "windows-switch"},
		{Pattern: "(?i:/[ckr])", Next: "windows-verb"},
	}}, ragel.PhraseState{Name: "windows-verb", SkipSeparators: true, Words: nativeWords(), Rules: []ragel.PhraseRule{
		{Pattern: SimplePadded, Max: 128, Output: PhraseComplete},
	}}, ragel.PhraseState{Name: "invalid-tail", Rules: []ragel.PhraseRule{{Pattern: ".+", Next: "invalid-tail"}}})
	lead := "(?:" + ProgramPattern("windows") + "|(?i:[a-z]:[/\\\\](?:[a-z0-9_.$()-]*[/\\\\])*cmd[.]exe))"
	states[0].Rules = append(states[0].Rules, ragel.PhraseRule{Pattern: lead, Entered: PhraseOperand, Next: "windows-switch"})
	for _, d := range nativeGroups {
		for _, wrapped := range []bool{false, true} {
			patterns, empty, known := nativeArguments(d.Role, wrapped)
			if !known {
				continue
			}
			from := 0
			key := "native-" + d.Role
			head := nativePattern(d.Names, !wrapped)
			if wrapped {
				from = pos + 1
				key = "verb-" + d.Role
				head = nativePattern(d.Names, false)
			}
			if len(patterns) == 0 {
				key = "invalid-tail"
			} else {
				row := ragel.PhraseState{Name: key, SkipSeparators: true}
				for _, s := range patterns {
					row.Rules = append(row.Rules, ragel.PhraseRule{Pattern: s, Output: PhraseComplete})
				}
				states = append(states, row)
			}
			rule := ragel.PhraseRule{Pattern: head, Next: key, Entered: PhraseOperand, Output: PhraseResolved}
			if empty {
				rule.Output |= PhraseComplete
			}
			states[from].Rules = append(states[from].Rules, rule)
		}
	}
	return withExtendedNativeStates(states, pos+1)
}
