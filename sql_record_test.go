package secvec

import (
	"strings"
	"testing"
)

func TestClosedSQLRecords(t *testing.T) {
	const log = "Hibernate: select w.code as code2 from widgets w where w.kind=?;"
	const object = `{"query": "SELECT sku FROM items WHERE label='Ocean.blue';"}`
	const appendOne = "INSERT INTO service_events (source, detail) VALUES ('catalog', 'new entry');"
	for _, v := range []string{log, object, appendOne,
		"[SQL] SELECT a.sku, a.title FROM inventory a WHERE a.code=? LIMIT 9",
		"SELECT * FROM inventory WHERE active=1 AND stock>5;",
		"SELECT * FROM inventory WHERE area='north' LIMIT 20;",
		"SELECT JSON_VALUE(attrs, '$.size') FROM inventory WHERE location=10;",
		"EXPLAIN ANALYZE SELECT * FROM inventory WHERE size='small';",
	} {
		if guarded, ordinary := argumentQueryRecord(t, []byte(v)); !guarded || ordinary {
			t.Errorf("missing or unguarded proof %q", v)
		}
		if guarded, _ := argumentQueryRecord(t, []byte(v+" SELECT another")); guarded {
			t.Errorf("trailing SQL %q", v)
		}
	}
	for _, v := range []string{log, object} {
		contractBehavior(t, []byte(v), func(s *contractInterval) {
			if !s.explained(ClassSQLi) || s.explained(ClassCMDi) {
				t.Errorf("wrong envelope %q", v)
			}
		})
	}
	for _, v := range []string{
		`{"query":"SELECT sku FROM items WHERE size=7", "more":1}`,
		`{"query":"SELECT sku FROM items WHERE size=7; SELECT sku FROM items WHERE size=9"}`,
		`{"sql":"SELECT sku FROM items WHERE 5=5"}`,
		`{"query":"SELECT sku FROM items WHERE size=7 /* note */"}`,
		strings.Replace(log, "?", "23", 1), strings.Replace(log, "w.kind", "1", 1),
		strings.Replace(log, "?", "? OR w.size=?", 1), strings.Replace(log, "?;", "? other", 1),
		strings.Replace(appendOne, "events", "roles", 1), strings.Replace(appendOne, "source", "password", 1),
		strings.Replace(appendOne, "'catalog'", "now()", 1), strings.Replace(appendOne, "'catalog',", "", 1),
		strings.Replace(appendOne, "entry'", "entry','more'", 1), strings.Replace(appendOne, "entry", "entry''s", 1),
		strings.Replace(appendOne, "detail", "detail /* note */", 1),
		"INSERT INTO audit (event) VALUES ('event'), ('extra')",
		"SELECT * FROM stock WHERE id=12;", "SELECT * FROM stock WHERE id=12 LIMIT 2.3;",
		"SELECT JSON_VALUE(attrs, '$.*') FROM stock WHERE id=4;",
		"SELECT JSON_VALUE(attrs, 'field') FROM stock WHERE id=4;",
		"SELECT qty FROM stock WHERE id='bad..path';",
		"SELECT qty FROM stock WHERE id=1.2.3;",
	} {
		if guarded, _ := argumentQueryRecord(t, []byte(v)); guarded {
			t.Errorf("unexpected proof %q", v)
		}
	}
	contractBehavior(t, []byte(appendOne), func(s *contractInterval) {
		if s.explained(ClassSQLi) {
			t.Error("bare write treated as query record")
		}
	})
}
