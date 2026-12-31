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
		if !argumentDirectoryRecord(t, []byte(v)) || directoryTransition([]byte(v)) {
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
		if argumentDirectoryRecord(t, []byte(v)) {
			t.Errorf("unexpected exception %q", v)
		}
	}
}

func TestDirectoryTransitionScope(t *testing.T) {
	for _, v := range []string{
		"sample) ( department = * )",
		"note) ( | ( mail = * ) )",
		"cn=*)(uid=*",
		"cn=admin)*",
		`\2a\29(uid\3d\2a`,
		`\28cn=admin\29`,
		`\28objectClass=*\29`,
		`cn=*\\00*&(objectClass=*)`,
		`\5c00*`,
		`\5c2a(|(uid=\5c2a`,
		`\5c28cn\5c3d*\5c29`,
		`admin)(&)`,
		`search=(|(cn=*))`,
		`username=*&password=*`,
	} {
		if !directoryTransition([]byte(v)) {
			t.Errorf("missing operator %q", v)
		}
	}
	for _, v := range []string{
		"(*)", "*", "(cn=*)", "report (cn=*)", "team) (count=*)", "value) (cn=x)",
		"(cn=East)(cn=*)", "(|(cn=East)(cn=*))",
		`cn=Doe\, John,ou=People,dc=corp,dc=local`,
		`char *p = "\00";`,
		"username=alice&password=*",
		"page=*&limit=*",
	} {
		if directoryTransition([]byte(v)) {
			t.Errorf("ambiguous transition %q", v)
		}
	}
}
