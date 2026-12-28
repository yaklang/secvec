package fieldplan

import (
	"github.com/yaklang/minirehs/ragel"
	"math/bits"
	"strings"
)

// Keep aliases in the same row as their native option dialect.
// A direct path requires an executable suffix. The basename accepts
// both forms and is the only spelling allowed after an invocation verb.
type NativeGroup struct{ Role, Names string }

var nativeGroups = [...]NativeGroup{
	{"whoami", "whoami"},
	{"ipconfig", "ipconfig"},
	{"systeminfo", "systeminfo"},
	{"hostname", "hostname"},
	{"tasklist", "tasklist"},
	{"sessionStatus", "quser|qwinsta|qprocess"},
	{"query", "query"},
	{"schtasks", "schtasks"},
	{"net", "net|net1"},
	{"netstat", "netstat"},
	{"sc", "sc"},
	{"reg", "reg"},
	{"dir", "dir"},
	{"type", "type"},
	{"wmic", "wmic"},
	{"msiexec", "msiexec"},
	{"mshta", "mshta"},
	{"hh", "hh"},
	{"rundll32", "rundll32"},
	{"certutil", "certutil"},
	{"bitsadmin", "bitsadmin"},
	{"msbuild", "msbuild"},
	{"pcalua", "pcalua"},
	{"cdb", "cdb"},
	{"mavinject", "mavinject"},
	{"odbcconf", "odbcconf"},
	{"xwizard", "xwizard"},
	{"installutil", "installutil"},
	{"regsvr32", "regsvr32"},
	{"curl", "curl"},
	{"script", "cscript|wscript"},
	{"powershell", "powershell|pwsh"},
}

const NativeNamePattern = "[A-Za-z][A-Za-z0-9_.-]*"

func nativePattern(names string, path bool) string {
	group := "(?:" + names + ")"
	suffix := "[.]exe"
	v := group + "(?:" + suffix + ")?"
	if path {
		v += "|[A-Za-z]:[/\\\\](?:[A-Za-z0-9_.$()-]*[/\\\\])*" + group + suffix
	}
	return "(?i:" + v + ")"
}

var nativeLexical = func() *ragel.ASCIIClassifier {
	var rows []string
	for _, s := range nativeGroups {
		rows = append(rows, nativePattern(s.Names, false))
	}
	return CompileWireForms(rows...)
}()

func NativeProgram(w []byte) string {
	if len(w) < 2 || len(w) > 20 {
		return ""
	}
	forms := nativeLexical.Classify(w)
	if forms == 0 {
		return ""
	}
	return nativeGroups[bits.TrailingZeros64(forms)].Role
}

func NativeNames() string {
	var v []string
	for _, d := range nativeGroups {
		v = append(v, d.Names)
	}
	return strings.Join(v, "|")
}

func NativeGroups() [len(nativeGroups)]NativeGroup { return nativeGroups }

// NativeClassifier returns the compiled native program name classifier.
func NativeClassifier() *ragel.ASCIIClassifier { return nativeLexical }

// NativeRoleID returns the bit index in NativeClassifier for role, or -1.
func NativeRoleID(role string) int {
	for i, g := range nativeGroups {
		if g.Role == role {
			return i
		}
	}
	return -1
}
