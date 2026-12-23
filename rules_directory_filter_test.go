package secvec

import (
	"strings"
	"testing"
)

func TestClosedDirectorySearch(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{
		"(|(cn=East)(cn=West))",
		"(&(uid=annie)(memberOf=cn=Reader,ou=Group,dc=example,dc=org))",
		"LDAP filter example: (&(objectClass=person)(cn=Robin))",
		"(!(cn=Old Team))",
	} {
		if !closedDirectorySearch([]byte(v)) || directoryTransition([]byte(v)) {
			t.Errorf("not closed %q", v)
		}
		r, err := m.DetectPayload([]byte(v))
		if err != nil || r.Alert {
			t.Errorf("%q got %q %v", v, r.Family, err)
		}
	}
	for _, v := range []string{
		"(cn=*)", "(cn= )", "(cn=Alice)(cn=Bob)", "((&))", "(&(cn=North))",
		"(|(objectClass=person)(uid=test))", "(!(memberOf=cn=Editors,dc=example))",
		"(&(uid=test)(userPassword=example))", "(cn=Alice) next", "(cn=Tom\\2a)",
		"LDAP search: (cn=Team)", "LDAP filter: (cn=Team) extra",
		strings.Repeat("(!", 7) + "(cn=test)" + strings.Repeat(")", 7),
		"(&" + strings.Repeat("(cn=test)", 21) + ")",
	} {
		if closedDirectorySearch([]byte(v)) {
			t.Errorf("unexpected exception %q", v)
		}
	}
}

func TestDirectoryTransitionScope(t *testing.T) {
	for _, v := range []string{"sample) ( department = * )", "note) ( | ( mail = * ) )"} {
		if !directoryTransition([]byte(v)) {
			t.Errorf("missing operator %q", v)
		}
	}
	for _, v := range []string{"(*)", "*", "(cn=*)", "report (cn=*)", "team) (count=*)", "value) (cn=x)", "(cn=East)(cn=*)", "(|(cn=East)(cn=*))"} {
		if directoryTransition([]byte(v)) {
			t.Errorf("ambiguous transition %q", v)
		}
	}
}
