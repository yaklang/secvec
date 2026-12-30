package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/vecplan"
)

// These expectations are independent of both the legacy scanner and the
// optional classifier. A spelling can supply many roles concurrently.
func TestFieldCommittedNameRoles(t *testing.T) {
	check := func(name string, want vecplan.KeyRoles) {
		t.Helper()
		facts := vecplan.NameSpelling().ReadString(name)
		got := vecplan.ProjectKeyRoles(len(name), facts.Forms)
		if !facts.Present || got != want {
			t.Fatalf("name %q roles %x want %x", name, got, want)
		}
		if fieldplan.NameForms().Classify([]byte(name)) != facts.Forms&(fieldplan.FormLink-1) {
			t.Fatal("first classifier lost outputs")
		}
	}
	for _, word := range []string{"url", "uri", "href", "src", "action", "link", "redirect", "target"} {
		capWord := strings.ToUpper(word[:1]) + word[1:]
		extra := vecplan.KeyRoles(0)
		switch word {
		case "redirect":
			extra = vecplan.KeyAllowTLS
		case "target":
			extra = vecplan.KeyCallback
		}
		check(word, vecplan.KeyLink|extra)
		check(strings.ToUpper(word), vecplan.KeyLink|extra)
		for _, n := range []string{"a" + capWord, "a0" + capWord, "A_" + word, "A-" + strings.ToUpper(word), strings.Repeat("x", 40-len(word)) + capWord} {
			check(n, vecplan.KeyLink)
		}
		for _, n := range []string{"A" + capWord, "a" + word, "1" + capWord, "_a" + capWord, "a." + word, "a " + capWord, "a" + capWord + "X", strings.Repeat("x", 41-len(word)) + capWord} {
			check(n, 0)
		}
	}
	for n, want := range map[string]vecplan.KeyRoles{"file": vecplan.KeyFile, "ProtoCol": vecplan.KeyProtocol, "MARKdown": vecplan.KeyMarkdown, "ldap_Filter": vecplan.KeyDirectoryFilter, "FILTer": vecplan.KeyDirectoryFilter, "LDAPFilter": vecplan.KeyDirectoryFilter, "callback": vecplan.KeyCallback, "redirect_Uri": vecplan.KeyCallback | vecplan.KeyLink, "forward": vecplan.KeyAllowTLS, "next": vecplan.KeyAllowTLS, "protocols": 0, "re_file": 0, "": 0} {
		check(n, want)
	}
	for n, active := range map[string]bool{"@type": true, "@Type": false, "constructor": true, "CONSTRUCTOR": false, "prototype": true, "__proto__": true, "__type": true, "prototypeX": false} {
		f := vecplan.NameSpelling().ReadString(n)
		if (f.Forms&(1<<7) != 0) != active {
			t.Fatal("wrong reserved class", n)
		}
	}
}
