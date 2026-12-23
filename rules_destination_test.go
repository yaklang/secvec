package secvec

import "testing"

func TestDestinationEndpointScope(t *testing.T) {
	for _, row := range []struct {
		value string
		want  bool
	}{
		{"http://127.0.0.1:2375/", true},
		{"https://172.16.10.22:8500/", true},
		{"https://172.31.1.1/manager", true},
		{"https://172.32.1.1/manager", false},
		{"https://172.15.1.1/manager", false},
		{"https://[::1]:9090/api", true},
		{"https://[2001:db8::1]:9090/api", false},
		{"http://[fc00::1]/admin/status", true},
		{"https://10.0.0.5/admin-guide", false},
		{"https://127.0.0.1.example.invalid:6379/", false},
		{"https://app.invalid/docs/localhost:2375", false},
		{"https://app.invalid:2375/admin", false},
		{"https://10.0.0.1:77777/admin", false},
		{"https://localhost:3000/guide", false},
		{"See https://localhost:2375/admin", false},
		{"https://localhost:2375/admin note", false},
		{"ldap://directory.invalid:389/base", false},
		{"unix:///var/run/example.sock/v1", true},
		{"unix:///var/run/example.sock.txt/v1", false},
		{"unix:///home/example/report.sock", false},
	} {
		if got := internalEndpoint([]byte(row.value), incidentalDestination); got != row.want {
			t.Errorf("%q got %t", row.value, got)
		}
	}
}
