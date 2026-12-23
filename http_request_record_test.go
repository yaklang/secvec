//go:build minirehs_regions

package secvec

import (
	"encoding/json"
	"net/url"
	"reflect"
	"testing"
)

func TestRequestRecordTransport(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var trace HTTPRegionWorkspace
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
		if err != nil || !r.Alert || r.Evidence.Kind != HTTPBehaviorSQL {
			t.Errorf("case %d alert %t evidence %+v err %v", i, r.Alert, r.Evidence, err)
		}
		other, _, err := d.DetectTraceInto(raw, cfg, nil, &trace, nil)
		if err != nil || !reflect.DeepEqual(r, other) {
			t.Errorf("case %d trace changed decision, err %v", i, err)
		}
	}
}
