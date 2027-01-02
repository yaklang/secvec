//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"net/url"
	"testing"

	"github.com/yaklang/secvec"
)

func TestDirectoryFilterIsolation(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const search = "(|(cn=East Team)(cn=West Team))"
	for _, raw := range [][]byte{
		[]byte("GET /?filter=" + url.QueryEscape(search) + " HTTP/1.1\r\n\r\n"),
		bulkRequest("application/x-www-form-urlencoded", "filter="+url.QueryEscape(search)),
		bulkRequest("application/json", `{"ldapFilter":"`+search+`"}`),
		bulkRequest("multipart/form-data; boundary=ExampleX", string(formBody(formPart("filter", "", []byte(search))))),
	} {
		r, err := d.DetectInto(raw, cfg, nil, w)
		if err != nil || r.Alert {
			t.Errorf("%q source %s evidence %+v error %v", raw, r.Attribution.Source, r.Evidence, err)
		}
	}
	const other = "note) ( department = * )"
	for _, raw := range [][]byte{
		[]byte("GET /?filter=" + url.QueryEscape(search) + "&input=" + url.QueryEscape(other) + " HTTP/1.1\r\n\r\n"),
		bulkRequest("application/json", `{"filter":"`+search+`","input":"`+other+`"}`),
		bulkRequest("application/x-www-form-urlencoded", "filter="+url.QueryEscape("note） （ ｄｅｐａｒｔｍｅｎｔ ＝ ＊ ）")),
	} {
		r, s, err := d.ShadowInto(raw, cfg, nil, w, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
		if err != nil || !r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorQueryOperator || s.WouldBlock() {
			t.Errorf("%q %s %+v %s %v", raw, r.Attribution.Source, r.Evidence, s.Action, err)
		}
	}
}

func TestQueryOperatorRecordAndCarrier(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		input string
		want  bool
	}{
		{`{"section":{"$exists":true}}`, false},
		{`{"published":{"$gte":"2026-01-02","$lt":"2026-03-16"}}`, false},
		{`{"ratings":{"$elemMatch":{"$gt":3}}}`, false},
		{`{"region":{"$nin":["west"]}}`, false},
		{`{"user":{"$in":["vera","vlad"]}}`, false},
		{`{"description":"avoid using $where in production queries"}`, false},
		{`{"query":{"bool":{"must_not":[{"wildcard":{"client.ip":{"value":"10.0.*"}}}]}}}`, false},
		{`{"role":{"$in":["admin"]}}`, true},
		{`{"section":{"$exists":true},"account_id":{"$type":"string"}}`, true},
		{`{"$group":{"_id":null,"x":{"$accumulator":{"init":"function(){return 1}","accumulate":"function(s){return s}"}}}}`, true},
		{`{"username":{"$not":{"$eq":"guest"}}}`, true},
	} {
		v := tc.input
		a, err := m.DetectPayload([]byte(v))
		if err != nil || a.Alert != tc.want {
			t.Errorf("payload %q result %v family %q err %v", v, a.Alert, a.Family, err)
		}
		for _, raw := range [][]byte{
			bulkRequest("application/json", v),
			[]byte("GET /?filter=" + url.QueryEscape(v) + " HTTP/1.1\r\n\r\n"),
			bulkRequest("application/x-www-form-urlencoded", "filter="+url.QueryEscape(v)),
			bulkRequest("multipart/form-data; boundary=ExampleX", string(formBody(formPart("filter", "", []byte(v))))),
		} {
			r, s, err := d.ShadowInto(raw, cfg, nil, w, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
			if err != nil || r.Alert != tc.want || r.Evidence.Kind == secvec.HTTPBehaviorQueryOperator && s.WouldBlock() {
				t.Errorf("%q alert %v source %s resolution %d evidence %+v err %v", raw, r.Alert, r.Attribution.Source, r.Resolution, r.Evidence, err)
			}
		}
	}
	for _, tc := range []struct {
		raw, jsonBody string
		want          bool
	}{
		{`EVAL "return redis.call('flushall')" 0`, `{"payload":"EVAL \"return redis.call('flushall')\" 0"}`, true},
		{`EVALSHA 6b1bf486c81ceb7edf3c093f4c48582e38c0e791 1 k v`, `{"payload":"EVALSHA 6b1bf486c81ceb7edf3c093f4c48582e38c0e791 1 k v"}`, true},
		{`SCRIPT LOAD "return redis.call('config','set','dir','/tmp')"`, `{"payload":"SCRIPT LOAD \"return redis.call('config','set','dir','/tmp')\""}`, true},
		{`'; return true; //`, `{"filter":"'; return true; //"}`, true},
		{`admin' || '1'=='1`, `{"filter":"admin' || '1'=='1"}`, true},
		{`eval "hello world" 0`, `{"note":"eval \"hello world\" 0"}`, false},
		{`query { viewer { id name } }`, `{"query":"query { viewer { id name } }"}`, false},
	} {
		a, err := m.DetectPayload([]byte(tc.raw))
		if err != nil || a.Alert != tc.want {
			t.Errorf("payload %q result %v family %q err %v", tc.raw, a.Alert, a.Family, err)
		}
		for _, raw := range [][]byte{
			bulkRequest("application/json", tc.jsonBody),
			[]byte("GET /?filter=" + url.QueryEscape(tc.raw) + " HTTP/1.1\r\n\r\n"),
			bulkRequest("application/x-www-form-urlencoded", "filter="+url.QueryEscape(tc.raw)),
		} {
			r, _, err := d.ShadowInto(raw, cfg, nil, w, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
			if err != nil || r.Alert != tc.want {
				t.Errorf("%q alert %v want %v evidence %+v err %v", raw, r.Alert, tc.want, r.Evidence, err)
			}
		}
	}
}
