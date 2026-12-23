package secvec

import "testing"

func TestInstructionScope(t *testing.T) {
	for _, text := range []string{
		`{"scripts":{"verify":"sh -c pwd"}}`,
		`{"scripts":{"build:preview":"sh -c hostname"}}`,
	} {
		if p := structuredArgument([]byte(text)); p.family != ClassCMDi {
			t.Errorf("missing script instruction %q", text)
		}
	}
	for _, text := range []string{
		`{"scripts":{},"verify":"sh -c pwd"}`,
		`{"scripts":{"verify":{"notes":"sh -c pwd"}}}`,
		`{"scripts":{"verify":["sh -c","pwd"]}}`,
		`{"scripts":{"verify":"sh -c","other":"pwd"}}`,
		`{"scripts":{"verify":"echo hello"}}`,
		`{"scripts":{"verify":"node --version"}}`,
		`{"notes":{"verify":"sh -c pwd"}}`,
	} {
		if p := structuredArgument([]byte(text)); p.family != "" {
			t.Errorf("misassigned script %q to %v", text, p)
		}
	}
}

func TestDirectiveTransfers(t *testing.T) {
	const probe = "curl https://probe.oast.example.test"
	for _, head := range []string{"allow 192.0.2.5", "Require ip 2001:db8::1", "proxy_pass https://edge.example.test/"} {
		if !directiveTransfer([]byte(head + "; " + probe + ";")) {
			t.Errorf("lost instruction following %q", head)
		}
		for _, sep := range []string{" ", "; # ", "; note ", "; '", "; \\"} {
			if directiveTransfer([]byte(head + sep + probe)) {
				t.Errorf("unexpected boundary on %q", head+sep)
			}
		}
	}
	for _, text := range []string{
		"proxy_pass https://edge.example.test/path; # notes",
		"Require ip 192.0.2.3; read status",
		"allow 192.0.2.3; curl https://files.example.test/notes",
		"deny 192.0.2.3; # sh -c pwd",
		"allow ; sh -c pwd",
		"proxy_pass \"/path; -\";",
		"message info; sh -c pwd",
	} {
		if directiveTransfer([]byte(text)) {
			t.Errorf("passive directive %q", text)
		}
	}
	for _, text := range []string{
		"chmod +x /bin/sh", "chmod u+s /tmp/demo.txt", "chmod u+s /bin/other", "sudo chmod -v /bin/sh",
		"rm -r /", "rm -rf /example", "notes: rm -r /", "chmod u+s /bin/sh.txt",
	} {
		if privilegedMutation([]byte(text)) {
			t.Errorf("unexpected privilege proof %q", text)
		}
	}
}
