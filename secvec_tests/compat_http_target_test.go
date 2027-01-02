//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestScreenPrivateTarget(t *testing.T) {
	f, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		request string
		want    bool
	}{
		{"GET /notes.bak?keep=1", true},
		{"HEAD http://example.test/source/index.php.OLD", true},
		{"GET /config/db.inC", true},
		{"GET /a/notes%252ebAk", true},
		{"GET /docs/app%2ejsp%7e", true},
		{"GET /a/42/.Git/coNFig", true},
		{"GET /a/.git/%68ead", true},
		{"GET /app/WEB-INF/web.xml", true},
		{"GET /src/compiled.jsp.java", true},
		{"GET /private/ID_RSA", true},
		{"GET /private/a\\.Env", true},
		{"GET /private/abc\\id_rsa", true},
		{"GET /private/ab\\id_rsa", false},
		{"GET /." + strings.Repeat("x", 24) + "\\id_rsa", true},
		{"GET /." + strings.Repeat("x", 25) + "\\id_rsa", false},
		{"GET /" + strings.Repeat("x", 280) + ".swp", true},
		{"GET /config", false},
		{"GET /id_rsa.pub", false},
		{"GET /a/.git/config.html", false},
		{"GET /a/not.git/HEAD", false},
		{"GET /a/backup.old/", false},
		{"GET /a/file%2ebak/more", false},
		{"GET /a/.env.example", false},
		{"GET /src/Main.java", false},
		{"GET /tags/old", false},
		{"GET /search?file=app.php.bak", false},
		{"GET /preview/https://example.test/config.old", false},
		{"GET http://example.bak?file=x.inc", false},
		{"PUT /backups/file.bak", false},
		{"POST /export.bak", false},
		{"GET /file.oldest", false},
		{"GET /x~", false},
		{"GET /file.bak%2freadme.md", false},
	} {
		raw := []byte(tc.request + " HTTP/1.1\r\nCookie: file=page.inc\r\nX-Doc: page.jsp~\r\n\r\n")
		got, err := d.DetectInto(raw, cfg, nil, w)
		if err != nil || (got.Signals&secvec.HTTPExposureProbe != 0) != tc.want || tc.want && (!got.Alert || got.Review) || got.Regions.Refocused != 0 {
			t.Errorf("%q: exposure=%t alert=%t review=%t err=%v", tc.request, got.Signals&secvec.HTTPExposureProbe != 0, got.Alert, got.Review, err)
		}
		old, err := f.FilterInto(raw, cfg, nil, w)
		if err != nil || old.Signals&secvec.HTTPExposureProbe != 0 {
			t.Fatal("legacy verdict affected", err)
		}
	}
}

func TestScreenPrivateTargetGaps(t *testing.T) {
	f, cfg, w := screenWorker(t)
	cfg.MaxDecodeBytes = 8
	for _, tc := range []struct {
		target string
		probe  bool
	}{
		{"/x%2ebak-not-private", false},
		{"/real.bak?x=0123456789%20data", true},
	} {
		got, err := f.ScreenInto([]byte("GET "+tc.target+" HTTP/1.1\r\n\r\n"), cfg, nil, w)
		if err != nil || got.Regions.CoverageIssues()&secvec.HTTPFieldDecodeLimit == 0 || (got.Signals&secvec.HTTPExposureProbe != 0) != tc.probe || tc.probe && !got.Alert || !got.Alert && !got.Review {
			t.Errorf("target=%q exposure=%t issues=%x err=%v", tc.target, got.Signals&secvec.HTTPExposureProbe != 0, got.Regions.CoverageIssues(), err)
		}
	}
}

func TestSystemPathFieldAndTrackIsolation(t *testing.T) {
	f, cfg, w := screenWorker(t)
	for _, tc := range []struct {
		request string
		want    bool
		decoded bool
	}{
		{"GET / HTTP/1.1\r\nCookie: a=0x2fetc0x2fissue", true, false},
		{"GET /?mode=0x2fet%630x2fissue HTTP/1.1", true, true},
		{"GET /?mode=0x2fetc0x2f&file=issue HTTP/1.1", false, false},
		{"GET / HTTP/1.1\r\nCookie: a=0x2fetc; b=0x2fissue", false, false},
		{"GET /?mode=0x2fetc0x2fissues HTTP/1.1", false, false},
	} {
		raw := []byte(tc.request + "\r\n\r\n")
		r, err := f.ScreenInto(raw, cfg, nil, w)
		if err != nil || (r.Evidence.Kind == secvec.HTTPBehaviorSystemPath) != tc.want || tc.want && (!r.Alert || r.Review || (r.Evidence.Track == ragel.TrackDecoded) != tc.decoded) {
			t.Errorf("%q evidence=%+v alert=%t err=%v", tc.request, r.Evidence, r.Alert, err)
		}
	}
}
