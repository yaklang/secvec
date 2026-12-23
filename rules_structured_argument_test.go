package secvec

import (
	"strings"
	"testing"
)

func TestStructuredArgumentScope(t *testing.T) {
	for _, s := range []string{
		`{"profile":{"role":"viewer","role":"root"}}`,
		`{"user":"reader","us\u0065r":"administrator"}`,
		`{"left":{"admin":false},"left":{"admin":true}}`,
		`{"action":"read","action":"write"}`,
	} {
		if p := structuredArgument([]byte(s)); p.family != ClassAuthTamper {
			t.Errorf("missing role change in %s: %v", s, p)
		}
	}
	for _, s := range []string{
		`{"cmd":"pwd"}`, `{"steps":[{"run":"sh -c pwd"}]}`,
		`{"item":"x","cost":43,"item":"label;pwd"}`,
	} {
		if p := structuredArgument([]byte(s)); p.family != ClassCMDi {
			t.Errorf("missing applied command in %s: %v", s, p)
		}
	}
	for _, s := range []string{
		`{"role":"user","role":"viewer"}`, `{"a":{"role":"user"},"b":{"role":"root"}}`,
		`[{"role":"guest"},{"role":"admin"}]`, `[{"order":{"admin":true}},{"order":{"admin":false}}]`,
		`{"user":"viewer","username":"root"}`, `{"role":"root","role":"root"}`,
		`{"record":"x","note":"label;pwd"}`, `{"note":"pwd"}`, `{"cmd":"sh","arg":"-c pwd"}`,
		`{"cmd":"pwd"`, `{"command":"pwd"} extra`, `{"x":["role","admin"]}`, `{"cmd":"pwd" ]`,
		strings.Repeat("[", 28) + `{"cmd":"pwd"}` + strings.Repeat("]", 28),
	} {
		if p := structuredArgument([]byte(s)); p.family != "" {
			t.Errorf("borrowed evidence %s: %v", s, p)
		}
	}
}

func TestStructuredWorkloadEdges(t *testing.T) {
	const container = `"containers":[{"securityContext":{"privileged":true}}]`
	const local = `"volumes":[{"hostPath":{"path":"/sys"}}]`
	join := func(a, b string) string { return `{"spec":{` + a + "," + b + `}}` }
	for _, s := range []string{join(container, local), join(local, container)} {
		if p := structuredArgument([]byte(s)); p.family != ClassAuthTamper || p.chain != "privileged_mount" {
			t.Errorf("missing workload role %s: %v", s, p)
		}
	}
	for _, s := range []string{
		join(strings.Replace(container, "true", "false", 1), local),
		join(container, strings.Replace(local, "/sys", "/var/empty", 1)),
		`[{"spec":{` + container + `}},{"spec":{` + local + `}}]`,
		join(`"containers":[{"securityContext":{"allowPrivilegeEscalation":true}},{"securityContext":{"capabilities":{"add":["SYS_ADMIN"]}}}]`, local),
	} {
		if p := structuredArgument([]byte(s)); p.family != "" {
			t.Errorf("crossed workload scope %s: %v", s, p)
		}
	}
}

func TestRecordValueOwnership(t *testing.T) {
	for _, s := range []string{"task:\n  run: sh -c pwd\n", "settings {\n command = \"sh -c pwd\"\n}", "step\n  sh 'sh -c pwd'\n"} {
		if !commandRecord([]byte(s)) {
			t.Errorf("missing line %s", s)
		}
	}
	for _, s := range []string{
		"step:\n description: sh -c pwd\n", "step:\n # run: sh -c pwd\n",
		"task:\n run: sh -c\n other: pwd\n", "step:\n run: 'sh -c pwd\n",
		"event=task value=\x60pwd\x60 level=info",
	} {
		if commandRecord([]byte(s)) {
			t.Errorf("assigned wrong line %s", s)
		}
	}
}
