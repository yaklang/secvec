//go:build minirehs_regions

package secvec_tests

import (
	"fmt"

	"testing"

	"github.com/yaklang/secvec"
)

func TestHTTPUploadHandlerPathIsNotAnUploadedFilename(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{"/upload/thumbnail/submit.php", "/account/upload/form.php", "/uploads/avatar/index.php"} {
		body := "--sep\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\nTravels\r\n--sep--\r\n"
		req := []byte(fmt.Sprintf("POST %s HTTP/1.1\r\nHost: studio.test\r\nContent-Type: multipart/form-data; boundary=sep\r\nContent-Length: %d\r\n\r\n%s", endpoint, len(body), body))
		if r, err := d.DetectInto(req, cfg, nil, w); err != nil || r.Alert {
			t.Errorf("ordinary submission to %s: alert=%v behavior=%d err=%v", endpoint, r.Alert, r.Evidence.Kind, err)
		}
	}
}
