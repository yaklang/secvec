package secvec

import (
	"strings"
	"testing"
)

func TestNativeBindingRoles(t *testing.T) {
	model, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{
		"set Label=hostname & call %label%",
		"SET Label=host&& call %LABEL%name",
		"set Probe=ping -n 2 192.0.2.1 & call %probe%",
		"set Probe=ping.exe && call %PROBE% -n3 gateway.example",
		"cmd /v:on /c \"set Job=nslookup status.example & !job!\"",
		"cmd /v:on /c \"set X=hostname & !x!\"",
		"for %n in (hostname) do %n",
		"for /f %n in ('hostname') do @echo %n",
		"%TEMP% & hostname",
		"%TMP%&dir",
	} {
		if !nativeBinding([]byte(text)) {
			t.Errorf("missing binding %q", text)
			continue
		}
		r, err := model.DetectPayload([]byte(text))
		vec := EmbedPayload2xString(text)
		if err != nil || !r.Alert || r.Family != ClassCMDi || vec[Dim2xSubCMDiWinPS] < 0.8 {
			t.Errorf("%q proof %+v family %s feature %.2f err %v", text, r.Evidence, r.Family, vec[Dim2xSubCMDiWinPS], err)
		}
	}
	for _, text := range []string{
		"set Label=hostname & call %other%",
		"set Label=hostname & echo %label%",
		"set Label=hostname & call %label% extra",
		"set Probe=ping -n 2 192.0.2.1",
		"set Probe=ping -n 2 192.0.2.1 & echo %probe%",
		"set Probe=ping -n 2 192.0.2.1 & call %other%",
		"set Probe=ping -n 2 & call %probe% 192.0.2.1",
		"set Probe=ping && call %probe% -n 2 999.0.2.1",
		"set Probe=ping && call %probe% -n many status.example",
		"set Probe=description && call %probe% status.example",
		"set Probe=ping 192.0.2.1 && call %probe% extra",
		"set Label=hostname & call %label", "set Label=hostname & %label%2",
		"set Label=heading & %label%", "set Label=hostname & !label!",
		"set Label=hostname^& %label%", "set Label=host^^name & %label%",
		"cmd /v:off /c \"set X=hostname & !x!\"",
		"cmd /v:on /c \"set X=hostname & echo !x!\"",
		"for %x in (hostname) do %y", "for %x in (hostname) do echo %x",
		"for /f %x in (hostname) do @echo %x", "for %x in (label) do %x",
		"%topic% & hostname", "%PATH% &", "%TEMP%^&hostname", "echo %TEMP% & item",
		"set " + strings.Repeat("x", 26) + "=hostname & %x%",
	} {
		if nativeBinding([]byte(text)) {
			t.Errorf("borrowed a command from data %q", text)
		}
	}
}

func TestNativeArgumentBoundaries(t *testing.T) {
	for _, v := range []string{"net^ user", "n^et user", "net^ user^ preview"} {
		if !escapedNativeProgram([]byte(v)) {
			t.Errorf("lost operation %q", v)
		}
	}
	for _, v := range []string{"net^ note", "net^ ", "net^&user", "net^|user", "net^^ user", "net^ user^ invalid^ extra", "'net^ user'", "net^  user"} {
		if escapedNativeProgram([]byte(v)) {
			t.Errorf("incorrect word boundary %q", v)
		}
	}
}
