package secvec

import (
	"testing"

	"github.com/yaklang/secvec/vecplan"
)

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
		{"dict://127.0.0.1:6379/CONFIG:SET:dir:/tmp", true},
		{"http://0177.0.0.1:2375/version", true},
		{"http://2130706433:2375/version", true},
		{"http://100.64.0.1/latest/meta-data/", true},
		{"http://127.0.0.1.:2375/version", true},
		{"http://public.invalid@127.0.0.1:2375/version", true},
		{"https://sample-bucket.s3.amazonaws.com/", true},
		{"https://sample-bucket.s3.amazonaws.com/reports/2026.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256", false},
	} {
		if got := internalEndpoint([]byte(row.value), incidentalDestination); got != row.want {
			t.Errorf("%q got %t", row.value, got)
		}
	}
}

func TestServiceAuthorityEvidence(t *testing.T) {
	for _, tc := range []struct {
		host string
		want bool
	}{
		{"node.7f000001.c0000208.lab.invalid", true},
		{"node.c0000208.c0000209.lab.invalid", false},
		{"node.7f000001.7f000001.lab.invalid", false},
		{"node.7f000001.lab.invalid", false},
		{"node-7f000001-c0000208.lab.invalid", false},
		{"node-127-0-0-1.rebind.lab.invalid", true},
		{"node-127-0-0-1.docs.lab.invalid", false},
		{"node-127-0-0.rebind.lab.invalid", false},
		{"node-256-0-0-1.rebind.lab.invalid", false},
		{"node-127-0-0-1.prerebind.lab.invalid", false},
		{"node.service.svc.cluster.local:9080", true},
		{"node.service.svc.cluster.local.invalid:9080", false},
		{"node.service.svc.cluster.local:70000", false},
		{"node.service.svc.cluster.local", false},
		{"7f000001.c0000208.lab.invalid", true},
		{"c0000208.c0000209.lab.invalid", false},
	} {
		auth := []byte(tc.host)
		host := vecplan.DestinationHost().Inspect(auth)
		if got := projectedService(auth, []byte("/"), &host); got != tc.want {
			t.Errorf("host %q got %t", tc.host, got)
		}
	}
}

func TestConcealedEndpointBoundaries(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"ｈｔｔｐ：／／１２７．０．０．１／admin", true},
		{"ｈｔｔｐ：／／１９２．０．２．１／admin", false},
		{"\\u0068ttp://127.0.0.1/admin", true},
		{"\\u0068ttp://public.invalid/admin", false},
		{"\\x68ttp://[::1]/manager", true},
		{"an example: \\x68ttp://[::1]/manager", false},
		{"\\x68ttp://[::1]/manager notes", false},
		{"\\x6ttp://127.0.0.1/admin", false},
	} {
		if got := concealedEndpoint([]byte(tc.in)); (got.family == ClassSSRF) != tc.want {
			t.Errorf("%q got %+v", tc.in, got)
		}
	}
}
