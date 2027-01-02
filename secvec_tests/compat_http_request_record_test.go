//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"encoding/json"
	"net/url"
	"reflect"
	"testing"

	"github.com/yaklang/secvec"
)

func TestRequestRecordTransport(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var trace secvec.HTTPRegionWorkspace
	defer trace.Close()
	const logged = "GET /reports?from=2018&filter=18%20ＡＮＤ%2033%3E29 HTTP/1.1\r\nHost: shop.example\r\n\r\n"
	form := "record=" + url.QueryEscape(logged)
	quoted, _ := json.Marshal(map[string]string{"record": logged})
	for i, raw := range [][]byte{
		[]byte("GET /?" + form + " HTTP/1.1\r\nHost: logs.example\r\n\r\n"),
		bulkRequest("application/x-www-form-urlencoded", form),
		bulkRequest("application/json", string(quoted)),
		bulkRequest("multipart/form-data; boundary=ExampleX", string(formBody(formPart("record", "", []byte(logged))))),
	} {
		r, err := d.DetectInto(raw, cfg, nil, w)
		if err != nil || !r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorSQL {
			t.Errorf("case %d alert %t evidence %+v err %v", i, r.Alert, r.Evidence, err)
		}
		other, _, err := d.DetectTraceInto(raw, cfg, nil, &trace, nil)
		if err != nil || !reflect.DeepEqual(r, other) {
			t.Errorf("case %d trace changed decision, err %v", i, err)
		}
	}
}

func TestNestedRecordPredicateCarriers(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const head = "POST /notes HTTP/1.1\r\nHost: app.example\r\nContent-Type: application/json\r\n\r\n"
	for _, field := range []string{`22 \u0041ND 41\u003e32`, "sku' OR 25=26 AND 4<=9--", "22 ＡＮＤ 41＞32"} {
		record := head + ` {"columns":[{"name":"夏"},{"value":"` + field + `"}]}`
		for j, raw := range scalarRequests(record)[:4] {
			r, err := d.DetectInto(raw, cfg, nil, w)
			if err != nil || !r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorSQL {
				t.Errorf("mode %d value %q alert=%t evidence=%+v err=%v", j, field, r.Alert, r.Evidence, err)
			}
		}
	}
}
