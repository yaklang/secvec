package secvec

import "testing"

func TestQueryOperatorOwnsOperand(t *testing.T) {
	for _, tc := range []struct {
		doc          string
		risk, closed bool
	}{
		{`{"region":{"$exists":true}}`, false, true},
		{`{"labels":{"$nin":["legacy","other"]}}`, false, true},
		{`{"events":{"$elemMatch":{"$gte":20}}}`, false, true},
		{`{"posted":{"$lt":"2027-03-12","$gt":"2027-01-01"}}`, false, true},
		{`{"user":{"$in":["sam","kim"]}}`, false, false},
		{`{"role":{"$in":["reader","admin"]}}`, true, false},
		{`{"account_id":{"$exists":false}}`, true, false},
		{`{"login":{"$type":"string"}}`, true, false},
		{`{"role":"admin","region":{"$in":["reader","admin"]}}`, false, false},
		{`{"user":{},"labels":{"$exists":false}}`, false, false},
		{`{"events":[{"login":"user"},{"type":{"$exists":true}}]}`, false, false},
		{`{"labels":{"$nin":[]}}`, false, false},
		{`{"labels":{"$nin":["public",null]}}`, false, false},
		{`{"labels":{"$nin":["admin"]}}`, false, false},
		{`{"userStatus":{"$exists":true}}`, false, false},
		{`{"nested.key":{"$exists":true}}`, false, false},
		{`{"field":{"$exists":"true"}}`, false, false},
		{`{"field":{"$exists":true,"$exists":true}}`, false, false},
		{`{"field":{"$exists":true},"field":{"$exists":true}}`, false, false},
		{`{"field":{"$exists":true},"other":null}`, false, false},
		{`{"field":{"$exists":true}}[]`, false, false},
		{`{"field":{"$exists":true}`, false, false},
		{`{"time":{"$gt":"2026-01-01","$gte":"2027-01-01"}}`, false, false},
		{`{"time":{"$gt":"now","$lt":"tomorrow"}}`, false, false},
		{`{"$exists":true}`, false, false},
	} {
		got, closed := analyzeArgument([]byte(tc.doc))
		if (got.family == ClassNoSQLiLDAPi) != tc.risk || closed != tc.closed {
			t.Errorf("%q got %+v closed %v", tc.doc, got, closed)
		}
	}
}
