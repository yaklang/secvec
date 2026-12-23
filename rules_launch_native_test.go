package secvec

import (
	"strings"
	"testing"
)

func TestNativeLaunchBoundaries(t *testing.T) {
	for _, row := range []struct {
		s    string
		want bool
	}{
		{"cmd.exe /c dir", true},
		{"CMD /D /c whoami /ALL", true},
		{`mshta.exe "D:\Program Files\Tools\app.hta"`, false},
		{"whoami", false}, {"whoami /?", false}, {"net user manual /?", false},
		{"cmd.exe /c dir notes", false}, {"cmd /c directory", false},
		{"cmd /c QUERY user", true}, {"query user", false}, {"cmd /c query manual", false},
		{"cmd /c qwinsta", true}, {"qwinsta", false}, {"cmd /c quser manual", false},
		{"cmd /c schtasks /query /tn Example", true}, {"cmd /c schtasks /query /tn", false},
		{"cmd /c net start Example", true}, {"net start Example", false}, {"cmd /c net stop", false},
		{`cmd /c reg export HKCU\Example report.reg`, true},
		{`cmd /c reg save notes\Example report.hiv`, false},
		{`cmd /c reg export HKCU\Example report.reg.txt`, false},
		{`dir "D:\Test Folder"`, true},
		{`cmd /c dir "D:\Test Folder`, false},
		{`dir D:relative`, false},
		{`E:\tools\cmd.exe /c dir`, true},
		{`D:\reports\systeminfo.exe`, false},
		{`typewriter D:\notes\test.txt`, false},
		{`cscript //nologo D:\Tasks\service.vbs`, false},
		{`cscript //nologo D:\Templating\service.vbs`, false},
		{`cscript //nologo D:\Tmp\sample.vbs`, true},
		{`cscript //nologo D:\Tmp\sample.vbs.txt`, false},
		{`wscript //E:jscript D:\Downloads\sample.js`, true},
		{`powershell -File report.txt`, false},
		{`PowerShell -NoProfile -Command Get-Location`, true},
		{`pwsh -Command Get-Location draft`, false},
		{`pwsh -Command "Get-NetIPConfiguration"`, true},
		{`pwsh -Command "Get-NetIPConfiguration notes"`, false},
		{`pwsh -Command "Get-NetSummary"`, false},
		{`tasklist` + strings.Repeat(" /v", 14), false},
	} {
		if got := completeLaunchBytes([]byte(row.s)); got != row.want {
			t.Errorf("%q got %t", row.s, got)
		}
	}
}

func TestNativeFileOwnership(t *testing.T) {
	for _, w := range []string{"https://example.invalid/sample.msi", "http://example.invalid/sample.MSI?q=1"} {
		if !remoteFile([]byte(w), ".msi") {
			t.Errorf("missed file %q", w)
		}
	}
	for _, w := range []string{"https://example.invalid/", "http://example.invalid/doc/?file=sample.msi", "manual.msi", "https://example.msi", "example.invalid/manual.msi", "https://example.invalid/manual.msi.txt"} {
		if remoteFile([]byte(w), ".msi") {
			t.Errorf("not a source %q", w)
		}
	}
}
