package secvec

import "testing"

func TestNativeExpressionOwnership(t *testing.T) {
	const call = `& ("Invoke-Expression")`
	for _, s := range []string{call + ` ("hostname")`, call + "\t( 'pwd' )", `iex ('ipconfig')`} {
		if !nativeExpression([]byte(s)) {
			t.Errorf("missing complete status invocation %q", s)
		}
	}
	for _, s := range []string{
		`"Invoke-Expression" ("hostname")`, `& ("Append") ("hostname")`, `& ("Invoke-Expression")`,
		call + ` ("hostname"`, call + ` ("hostname") "text"`, call + ` ("$name")`, call + ` ("text")`,
		`iex (New-Object Net.WebClient)`, `iex (New-Object Example.Type).DownloadString("note")`,
		`iex (New-Object Net.WebClient).DownloadString("index.txt")`, `notes iex ('pwd')`,
		"& ('i\x60ex') ('hostname')", "& (\"i\x60\") ('pwd')",
	} {
		if nativeExpression([]byte(s)) {
			t.Errorf("unexpected command proof on %q", s)
		}
	}
	if !webClientType([]byte("system.net.WebClient")) || webClientType([]byte("com.example.WebClient")) {
		t.Error("lost type boundary")
	}
	for _, s := range []string{"New-Object Net.WebClient", "N^e^w-Object Net.WebClient", "N\x60e\x60w-Object Net.WebClient extra", "N\x60e\x60w-Object Net.WebClientInfo"} {
		if escapedNativeProgram([]byte(s)) {
			t.Errorf("unbound type or incompatible escapes %q", s)
		}
	}
}
