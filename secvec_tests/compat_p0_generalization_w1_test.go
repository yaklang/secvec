//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/vecplan"
)

func TestW1SQLiGeneralizationsAndNegativeControls(t *testing.T) {
	model, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatalf("DefaultPayloadModel: %v", err)
	}
	det, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatalf("DefaultHTTPDetector: %v", err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatalf("DefaultHTTPScreenConfig: %v", err)
	}

	positives := []string{
		"(SELECT CASE WHEN (1=1) THEN 1 ELSE (SELECT 1/0) END)",
		"(SELECT COUNT(*) FROM accounts WHERE active=1)",
		`\' AND (SELECT 1 FROM dual)='1'--`,
		`acct'/*audit_tag*/`,
		"+ACc- OR 1+AD0-1--",
		"S\u0301ELECT id FROM members",
		"1\u200cUNION\u200cSELECT\u200c1",
	}
	for _, p := range positives {
		res, err := model.DetectPayloadResult([]byte(p), secvec.PayloadResultOptions{})
		if err != nil || !res.Alert || res.Family != secvec.ClassSQLi {
			t.Errorf("expected SQLi alert on %q, got alert=%v fam=%q err=%v", p, res.Alert, res.Family, err)
		}
	}

	negatives := []string{
		"(SELECT )",
		"( normal parenthesized note about case when )",
		`alpha\' or 7153=3274--`,
		`acct'/*unclosed comment`,
	}
	for _, n := range negatives {
		if vecplan.SQLExpressions().EvalNestedSelectBytes([]byte(n)) {
			t.Errorf("unexpected scalarSubquery match on %q", n)
		}
		if ok, _ := vecplan.SQLExpressions().EvalInterruptedClauseBytes([]byte(n)); ok {
			t.Errorf("unexpected interruptedClause match on %q", n)
		}
	}

	jsonBodies := []string{
		`{"record":"POST /login HTTP/1.1\r\nHost: service.internal\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=alice&#x27;+OR+1=1--"}`,
		`{"record":"POST /login\r\nHost: service.internal\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=alice&#x26;#x27;+OR+1=1--"}`,
	}
	var ws secvec.HTTPRegionWorkspace
	ws.SetFramingOptions(secvec.HTTPFramingOptions{WireMessage: true})
	t.Cleanup(func() { ws.Close() })

	for _, body := range jsonBodies {
		req := fmt.Sprintf("POST /inspect HTTP/1.1\r\nHost: service.internal\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		_, _, dec, err := det.ShadowResultInto([]byte(req), cfg, nil, &ws, secvec.HTTPInputComplete)
		if err != nil || !dec.Alert {
			t.Errorf("expected HTTP SQLi alert on %q, got alert=%v fam=%q err=%v", body, dec.Alert, dec.Family, err)
		}
	}

	formBody := "filter=GET+%2Fv1%2Fitems%3Fid%3D1%25C0%25A7%2520OR%25201%253D1--%0AHost%3A+service.internal%0A%0A"
	formReq := fmt.Sprintf("POST /inspect HTTP/1.1\r\nHost: service.internal\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(formBody), formBody)
	if _, _, dec, err := det.ShadowResultInto([]byte(formReq), cfg, nil, &ws, secvec.HTTPInputComplete); err != nil || !dec.Alert {
		t.Errorf("expected HTTP SQLi alert on overlong UTF-8 embedded record, got alert=%v err=%v", dec.Alert, err)
	}
}
