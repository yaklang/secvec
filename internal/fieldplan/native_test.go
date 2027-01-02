package fieldplan

import (
	"strings"
	"testing"
)

func TestDeclaredNativeAliases(t *testing.T) {
	// Compatibility fixture kept independent of declaration order and
	// spelling expansion in the production compiler.
	want := map[string]string{
		"whoami":      "whoami",
		"ipconfig":    "ipconfig",
		"systeminfo":  "systeminfo",
		"hostname":    "hostname",
		"tasklist":    "tasklist",
		"quser":       "sessionStatus",
		"qwinsta":     "sessionStatus",
		"qprocess":    "sessionStatus",
		"query":       "query",
		"schtasks":    "schtasks",
		"net":         "net",
		"net1":        "net",
		"netstat":     "netstat",
		"sc":          "sc",
		"reg":         "reg",
		"dir":         "dir",
		"type":        "type",
		"wmic":        "wmic",
		"msiexec":     "msiexec",
		"mshta":       "mshta",
		"hh":          "hh",
		"rundll32":    "rundll32",
		"certutil":    "certutil",
		"bitsadmin":   "bitsadmin",
		"msbuild":     "msbuild",
		"pcalua":      "pcalua",
		"cdb":         "cdb",
		"mavinject":   "mavinject",
		"odbcconf":    "odbcconf",
		"xwizard":     "xwizard",
		"installutil": "installutil",
		"regsvr32":    "regsvr32",
		"curl":        "curl",
		"cscript":     "script",
		"wscript":     "script",
		"powershell":  "powershell",
		"pwsh":        "powershell",
	}
	for word, role := range want {
		for _, v := range []string{word, word + ".EXE", strings.ToUpper(word), strings.ToUpper(word) + ".exe"} {
			if got := NativeProgram([]byte(v)); got != role {
				t.Errorf("class %q got %q", v, got)
			}
		}
		for _, v := range []string{" " + word, word + ".exe.exe", word + "/", word + "\x00"} {
			if NativeProgram([]byte(v)) != "" {
				t.Errorf("unanchored %q", v)
			}
		}
	}
}
