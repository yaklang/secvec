package secvec

import (
	"net/url"
	"testing"
)

func TestPassiveFormatRequiresFullRecord(t *testing.T) {
	for _, tc := range []struct {
		text, label string
		ok          bool
	}{
		{"query { catalog { title count } }", ClassCMDi, true},
		{"query Display { team { region label } }", ClassCMDi, true},
		{"query { catalog(limit:2) { title } }", ClassCMDi, false},
		{"query { catalog { } }", ClassCMDi, false},
		{"query { catalog { region }", ClassCMDi, false},
		{"query { catalog } { another }", ClassCMDi, false},
		{"query { catalog { __typename } }", ClassCMDi, false},
		{"query { catalog { region } }; pwd", ClassCMDi, false},
		{"mutation { update { name } }", ClassCMDi, false},
		{"日志规则：^[A-Z0-9_]+$", ClassCMDi, true},
		{"Pattern: ^[a-f0-9]{2,8}$", ClassCMDi, true},
		{"Template: {} - {} - {}", ClassCMDi, true},
		{"app format: {} / {}", ClassCMDi, true},
		{"日志规则：^[A-Z0-9_]+$ | other", ClassCMDi, false},
		{"Pattern: ^[a-z;]+$", ClassCMDi, false},
		{"Template: {} - {text}", ClassCMDi, false},
		{"format: {} - {} tail", ClassCMDi, false},
		{"<30>2025-05-19 12:08:20 app jobs: task finished queue=eu", ClassCMDi, true},
		{"<30>2025-05-19 12:08:20 app jobs: task finished queue=eu;pwd", ClassCMDi, false},
		{url.PathEscape("Q & R"), ClassSuspiciousObfusc, true},
		{url.PathEscape("id & R"), ClassSuspiciousObfusc, false},
		{url.PathEscape("$(window)"), ClassCodeWebShell, true},
		{url.PathEscape("$(window).name"), ClassCodeWebShell, false},
		{url.PathEscape("$(hostname)"), ClassCodeWebShell, false},
		{"HTTP/1.1", ClassCodeWebShell, false},
	} {
		contractBehavior(t, []byte(tc.text), func(s *contractInterval) {
			ok := s.explained(tc.label)
			if ok != tc.ok || s.explained(ClassSQLi) {
				t.Errorf("format %q %t want %t", tc.text, ok, tc.ok)
			}
			s.pre.peak = 0.01
			s.vector[DimPrimTemplateExpr] = s.pre.peak
			if s.explained(tc.label) {
				t.Error("retained exemption with independent primitive")
			}
		})
	}
}
