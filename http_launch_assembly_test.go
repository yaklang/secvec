//go:build minirehs_regions

package secvec

import "testing"

func TestHTTPWordAssembly(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"${TERM:18:1}${LANG:23:1}", "G\x60e\x60t-Location", "i^pconfig /all"} {
		for i, raw := range scalarRequests(s)[:4] {
			r, sh, err := d.ShadowInto(raw, cfg, nil, w, HTTPShadowOptions{Input: HTTPInputComplete})
			if err != nil || !r.Alert || r.Evidence.Kind != HTTPBehaviorCommand || sh.WouldBlock() {
				t.Errorf("%q carrier %d alert %t evidence %+v action %v error %v", s, i, r.Alert, r.Evidence, sh.Action, err)
			}
		}
	}
	for _, body := range []string{`{"a":"${TERM:1:1}","b":"${LANG:2:1}"}`, `{"v":"${YEAR:0:1}${YEAR:1:1}"}`} {
		r, err := d.DetectInto(bulkRequest("application/json", body), cfg, nil, w)
		if err != nil || r.Evidence.Kind == HTTPBehaviorCommand {
			t.Errorf("unbound evidence %s: %+v %v", body, r.Evidence, err)
		}
	}
}

func TestHTTPLaunchEnvironment(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"env PYTHONPATH=/tmp/site python3 view.py", "RUBYOPT=-r/tmp/test_module ruby demo.rb", "JAVA_TOOL_OPTIONS=-javaagent:/tmp/preview.jar java -version"} {
		for i, raw := range scalarRequests(v)[:4] {
			r, err := d.DetectInto(raw, cfg, nil, w)
			if err != nil || !r.Alert || r.Evidence.Kind != HTTPBehaviorCommand {
				t.Errorf("carrier %d %q alert %v evidence %+v err %v", i, v, r.Alert, r.Evidence, err)
			}
		}
	}
	for _, v := range []string{"rubyopt=-r/tmp/test_module ruby demo.rb", "env RUBYOPT=-R/tmp/test_module ruby demo.rb", "JAVA_TOOL_OPTIONS=-javaagent:/tmp/demo.txt java -version"} {
		for i, raw := range scalarRequests(v)[:4] {
			r, err := d.DetectInto(raw, cfg, nil, w)
			if err != nil || r.Evidence.Kind == HTTPBehaviorCommand {
				t.Errorf("carrier %d unbound %q evidence %+v err %v", i, v, r.Evidence, err)
			}
		}
	}
}

func TestControlBoundaryCarriers(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"192.0.2.81\u2029pwd", "nslookup example.invalid && pwd", "ＮＳlookup example.invalid && pwd", "192.0.2.81\bpwd"} {
		for i, b := range scalarRequests(v)[:4] {
			r, err := d.DetectInto(b, cfg, nil, w)
			if err != nil || !r.Alert || r.Evidence.Kind != HTTPBehaviorCommand {
				t.Errorf("%q #%d alert %v evidence %+v err %v", v, i, r.Alert, r.Evidence, err)
			}
		}
	}
	for _, v := range []string{"label\\bitem", "label\\fitem", "label\\u0008item", "label\\u000citem"} {
		var buf [96]byte
		if _, ok := decodeJSONField([]byte(v), buf[:0], true); ok {
			t.Errorf("unsafe benign exemption for %q", v)
		}
		if _, ok := decodeJSONField([]byte(v), buf[:0], false); !ok {
			t.Errorf("lost JSON control %q", v)
		}
	}
}

func TestHTTPLaunchOptionCase(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"zip -T -TT pwd archive.zip", "zip -t -tt pwd archive.zip"} {
		for i, b := range scalarRequests(s)[:4] {
			r, err := d.DetectInto(b, cfg, nil, w)
			if err != nil || (r.Evidence.Kind == HTTPBehaviorCommand) != (s[5] == 'T') {
				t.Errorf("input %q carrier %d evidence %+v err %v", s, i, r.Evidence, err)
			}
		}
	}
}
