//go:build minirehs_regions

package secvec

import (
	"archive/zip"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestWebShellAndFileUploadAllModes(t *testing.T) {
	_, cfg, w := screenWorker(t)
	w.SetFramingOptions(HTTPFramingOptions{WireMessage: true})
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	pm, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}

	positives := []struct {
		name, value, wantFamily string
	}{
		{"asp_short_eval", `<% eval request("cmd") %>`, ClassCodeWebShell},
		{"ashx_request_handler", `<%@ WebHandler Language="C#" Class="EvilHandler" %>public class EvilHandler : IHttpHandler { public void ProcessRequest(HttpContext c){ c.Response.Write(System.IO.File.ReadAllText(c.Request["f"])); } }`, ClassCodeWebShell},
		{"php_varfunc_concat", `<?php $f='sys'.'tem'; $f($_GET['c']); ?>`, ClassCodeWebShell},
		{"php_varfunc_chr", `<?php $f=chr(115).chr(121).chr(115).chr(116).chr(101).chr(109); $f($_POST['c']); ?>`, ClassCodeWebShell},
		{"node_vm_webshell", `const vm = require('vm'); vm.runInNewContext(req.query.code, {process});`, ClassCodeWebShell},
		{"groovy_shell_eval", `new GroovyShell().evaluate(request.getParameter("cmd"))`, ClassCodeWebShell},
		{"lua_loadstring", `loadstring(ngx.req.get_uri_args().c)()`, ClassCodeWebShell},
		{"ruby_kernel_send", `Kernel.send(:system, params[:cmd])`, ClassCodeWebShell},
		{"bidi_filename_spoof", "photo\u202egpj.php", ClassFileUpload},
		{"tag_block_filename", "avatar\U000e0001.php.jpg", ClassFileUpload},
		{"nul_byte_filename", "shell.php%00.jpg", ClassFileUpload},
		{"nul_byte_filename_neutral_stem", "doc.php%00.jpg", ClassFileUpload},
		{"double_ext_phtml", "avatar.phtml.jpg", ClassFileUpload},
		{"multi_ext_chain_tar_gz", "archive.phtml.tar.gz", ClassFileUpload},
		{"multi_ext_htaccess_txt", "config.htaccess.txt", ClassFileUpload},
		{"ntfs_ads_filename", "shell.php::$DATA", ClassFileUpload},
		{"ntfs_ads_filename_neutral_stem", "doc.php::$DATA", ClassFileUpload},
		{"trailing_dot_filename", "report.php.", ClassFileUpload},
		{"htaccess_addtype_php", "AddType application/x-httpd-php .jpg", ClassFileUpload},
		{"htaccess_options_includes", "Options +Includes", ClassFileUpload},
		{"htaccess_errordoc_script", "ErrorDocument 404 /uploads/app.php", ClassFileUpload},
		{"htaccess_setenvif_redirect", `SetEnvIf User-Agent ".*" REDIRECT_STATUS=1`, ClassFileUpload},
		{"user_ini_prepend", "auto_prepend_file=avatar.jpg", ClassFileUpload},
		{"user_ini_url_include", "allow_url_include=On", ClassFileUpload},
		{"iis_web_config", `<configuration><system.webServer><handlers><add name="x" path="*.jpg" verb="*" modules="IsapiModule" scriptProcessor="C:\php\php-cgi.exe" /></handlers></system.webServer></configuration>`, ClassFileUpload},
		{"iis_web_config_validate_false", `<configuration><system.web><pages validateRequest="false" /></system.web></configuration>`, ClassFileUpload},
		{"webdav_move_destination_script", "MOVE /uploads/avatar.png HTTP/1.1\r\nHost: files.test\r\nDestination: http://files.test/uploads/app.aspx\r\n\r\n", ClassFileUpload},
		{"php_backtick_no_var", "<?php echo `id`; ?>", ClassCodeWebShell},
		{"ruby_interp_backtick", `"#{` + "`id`" + `}"`, ClassCodeWebShell},
		{"perl_backtick_assign", "my $out = `id`; print $out;", ClassCodeWebShell},
		{"node_destructured_exec", `const { exec } = require('child_process'); exec(cmd);`, ClassCodeWebShell},
		{"razor_request_block", `@{ var c = Request["c"]; }`, ClassCodeWebShell},
		{"python_compile_exec", `eval(compile(src, "<string>", "exec"))`, ClassCodeWebShell},
		{"embedded_multipart_record", "POST /upload HTTP/1.1\r\nHost: app.example\r\nContent-Type: multipart/form-data; boundary=b1\r\n\r\n--b1\r\nContent-Disposition: form-data; name=\"f\"; filename=\"shell.php.jpg\"\r\nContent-Type: image/jpeg\r\n\r\nGIF89a\r\n--b1--\r\n", ClassFileUpload},
		{"embedded_multipart_record_neutral_stem", "POST /upload HTTP/1.1\r\nHost: app.example\r\nContent-Type: multipart/form-data; boundary=b1\r\n\r\n--b1\r\nContent-Disposition: form-data; name=\"f\"; filename=\"doc.php.jpg\"\r\nContent-Type: image/jpeg\r\n\r\nGIF89a\r\n--b1--\r\n", ClassFileUpload},
	}

	for _, tc := range positives {
		r, err := pm.DetectPayload([]byte(tc.value))
		if err != nil || !r.Alert {
			t.Errorf("%s [payload]: got alert=%v family=%q err=%v, want alert (%q)", tc.name, r.Alert, r.Family, err, tc.wantFamily)
		}
		for _, mode := range []string{"query", "form", "json"} {
			in := tc.value
			if mode == "query" || mode == "form" {
				in = "file=" + url.QueryEscape(tc.value)
			}
			raw, err := FrameModeBytes(mode, in)
			if err != nil {
				t.Fatal(err)
			}
			_, sh, out, err := d.ShadowResultInto(raw, cfg, nil, w, HTTPInputComplete)
			if err != nil || !out.Alert || sh.WouldBlock() {
				t.Errorf("%s [%s]: got alert=%v family=%q block=%v err=%v", tc.name, mode, out.Alert, out.Family, sh.WouldBlock(), err)
			}
		}
	}

	benignControls := []struct {
		name, mode, wire string
	}{
		{"benign_ashx_hello_handler", "payload", `<%@ WebHandler Language="C#" Class="HelloHandler" %> using System.Web; public class HelloHandler : IHttpHandler { public void ProcessRequest(HttpContext c){ c.Response.Write("hello"); } }`},
		{"benign_asp_response_write", "payload", `<% Response.Write("Hello, world") %>`},
		{"benign_fenced_php_doc", "payload", "Example:\n```php\n<?php echo htmlspecialchars($_GET['name']); ?>\n```\n"},
		{"benign_htaccess_redirect", "payload", "RewriteEngine On\nRewriteRule ^old/(.*)$ /new/$1 [R=301,L]"},
		{"benign_user_ini_limits", "payload", "[PHP]\ndisplay_errors=Off\nmemory_limit=128M"},
		{"benign_web_config_static", "payload", `<configuration><system.webServer><defaultDocument><files><add value="index.html" /></files></defaultDocument></system.webServer></configuration>`},
		{"benign_closed_html_attachment", "http", func() string {
			page := "<!doctype html><html><head><title>News</title></head><body><h1>Quarterly Update</h1><p>All systems nominal.</p></body></html>"
			body := "--b\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"news_01.HTML\"\r\nContent-Type: text/html\r\n\r\n" + page + "\r\n--b--\r\n"
			return fmt.Sprintf("POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		}()},
		{"benign_multipart_htaccess_indexes", "http", func() string {
			body := "--b\r\nContent-Disposition: form-data; name=\"cfg\"; filename=\".htaccess\"\r\nContent-Type: text/plain\r\n\r\nOptions -Indexes\r\n--b--\r\n"
			return fmt.Sprintf("POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		}()},
		{"benign_htaccess_options_require_multiline", "json", `{"q":"Options -Indexes +FollowSymLinks\nAllowOverride None\nRequire all granted"}`},
		{"benign_classic_asp_template_tuple", "json", `{"filename":"header.asp","content_type":"text/plain","content":"<% Response.Write \"Hello, guest\" %>"}`},
		{"benign_atg_json_jsp_route", "http", "GET /Store/cart/currentOrderDetails.json.jsp?_requestid=268081 HTTP/1.1\r\nHost: shop.test\r\n\r\n"},
	}

	for _, tc := range benignControls {
		if tc.mode == "payload" {
			r, err := pm.DetectPayload([]byte(tc.wire))
			if err != nil || r.Alert {
				t.Errorf("%s [payload] unexpected alert: %+v (%v)", tc.name, r, err)
			}
			continue
		}
		raw := []byte(tc.wire)
		if tc.mode != "http" {
			var ferr error
			raw, ferr = FrameModeBytes(tc.mode, tc.wire)
			if ferr != nil {
				t.Fatal(ferr)
			}
		}
		_, sh, out, err := d.ShadowResultInto(raw, cfg, nil, w, HTTPInputComplete)
		if err != nil || out.Alert || sh.WouldBlock() {
			t.Errorf("%s [%s] unexpected alert/block: out=%+v sh=%+v err=%v", tc.name, tc.mode, out, sh, err)
		}
	}

	httpMultipartPositives := []struct {
		name, req string
	}{
		{"folded_disposition_filename", func() string {
			body := "--b\r\nContent-Disposition: form-data; name=\"f\";\r\n filename=\"app.php\"\r\nContent-Type: application/octet-stream\r\n\r\nok\r\n--b--\r\n"
			return fmt.Sprintf("POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		}()},
		{"duplicate_filename_differential", func() string {
			body := "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"photo.jpg\"; filename=\"app.php\"\r\nContent-Type: image/jpeg\r\n\r\nGIF89a\r\n--b--\r\n"
			return fmt.Sprintf("POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		}()},
		{"double_quoted_filename_anomaly", func() string {
			body := "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"\"app.php\"\"\r\nContent-Type: application/octet-stream\r\n\r\nok\r\n--b--\r\n"
			return fmt.Sprintf("POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		}()},
		{"rfc2231_continuation_filename", func() string {
			body := "--b\r\nContent-Disposition: form-data; name=\"f\"; filename*0*=UTF-8''app.; filename*1*=php\r\nContent-Type: application/octet-stream\r\n\r\nok\r\n--b--\r\n"
			return fmt.Sprintf("POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		}()},
		{"uploaded_script_uri_access", "GET /uploads/2026/12/app.php HTTP/1.1\r\nHost: example.test\r\n\r\n"},
	}
	for _, tc := range httpMultipartPositives {
		_, sh, out, err := d.ShadowResultInto([]byte(tc.req), cfg, nil, w, HTTPInputComplete)
		if err != nil || !out.Alert || sh.WouldBlock() {
			t.Errorf("%s: got alert=%v family=%q block=%v err=%v", tc.name, out.Alert, out.Family, sh.WouldBlock(), err)
		}
	}

	// Binary 512-byte POSIX ustar symlink entry (typeflag '2' at offset 156, "ustar" at offset 257)
	var ustar [512]byte
	copy(ustar[0:], "link_entry")
	ustar[156] = '2'
	copy(ustar[157:], "/var/www/html/config")
	copy(ustar[257:], "ustar\x00")
	if r, err := pm.DetectPayload(ustar[:]); err != nil || !r.Alert || r.Family != ClassFileUpload {
		t.Errorf("ustar symlink binary payload: got alert=%v family=%q err=%v", r.Alert, r.Family, err)
	}

	// Binary ZIP Central Directory offset mismatch vs valid binary ZIP archive over multipart upload
	var badZip [108]byte
	copy(badZip[0:], "PK\x03\x04")
	badZip[26] = 5 // fnLen = 5 ("a.txt")
	copy(badZip[30:], "a.txt")
	copy(badZip[35:], "PK\x01\x02")
	badZip[35+28] = 5 // fnLen = 5
	badZip[35+42] = 8 // invalid localHdrOffset = 8 (not pointing to LFH at 0)
	copy(badZip[35+46:], "a.txt")
	copy(badZip[86:], "PK\x05\x06")
	badZip[86+10] = 1
	badZip[86+16] = 35
	wrapZipReq := func(zb []byte) []byte {
		body := "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"bundle.zip\"\r\nContent-Type: application/zip\r\n\r\n" +
			string(zb) + "\r\n--b--\r\n"
		return []byte(fmt.Sprintf("POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
	}
	if _, sh, out, err := d.ShadowResultInto(wrapZipReq(badZip[:]), cfg, nil, w, HTTPInputComplete); err != nil || !out.Alert || out.Family != ClassFileUpload || sh.WouldBlock() {
		t.Errorf("binary ZIP CDH offset mismatch upload: got alert=%v family=%q block=%v err=%v", out.Alert, out.Family, sh.WouldBlock(), err)
	}
	var goodZip [108]byte
	copy(goodZip[:], badZip[:])
	goodZip[35+42] = 0 // valid localHdrOffset = 0
	if _, sh, out, err := d.ShadowResultInto(wrapZipReq(goodZip[:]), cfg, nil, w, HTTPInputComplete); err != nil || out.Alert || sh.WouldBlock() {
		t.Errorf("valid binary ZIP upload control: unexpected alert=%v family=%q block=%v err=%v", out.Alert, out.Family, sh.WouldBlock(), err)
	}
}

func TestUploadPathMaskMatchesExactAlphabet(t *testing.T) {
	for i := 0; i < 256; i++ {
		b := []byte{'i', 'm', 'g', byte(i), '.', 'p', 'n', 'g'}
		m := computeBytePresenceMask(b)
		if uploadPathAlphabet(&m) != isURLPathTokenBytes(b) {
			t.Errorf("path alphabet differs for byte %d", i)
		}
	}
}

func TestRuntimeTokensPreserveLeftBoundary(t *testing.T) {
	for _, v := range []string{"reeval.me(x)", "preloadstring(x)(y)", "MYOS.EXECUTE(x)"} {
		b := []byte(v)
		if p := serverScriptProof(b); p.family != "" {
			t.Errorf("borrowed a suffix from an identifier %q: %v", v, p)
		}
	}
	if rtBypass >= 64 {
		t.Fatal("compiled runtime literals exceed the first output word")
	}
}

func TestTrackLiteralRequiresEveryFoldedByte(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{"Content-TYPE", true}, {"type-CONTEN", true}, {"contenttype", false},
		{"content-type text", true}, {"cOntent-tYPe", true},
	} {
		m := computeBytePresenceMask([]byte(tc.value))
		if got := uploadContentType.possible(&m); got != tc.want {
			t.Errorf("literal membership %q got %t want %t", tc.value, got, tc.want)
		}
	}
	// Punctuation also shares bit positions across the uppercase and
	// lowercase halves of the mask, but is always case sensitive.
	tok := newTrackLiteral("{")
	m := computeBytePresenceMask([]byte("["))
	if tok.possible(&m) {
		t.Error("folded punctuation")
	}
}

func TestHTTPUploadHandlerPathIsNotAnUploadedFilename(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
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

func TestSmallArchiveManyLocalHeaders(t *testing.T) {
	var data strings.Builder
	z := zip.NewWriter(&data)
	for i := 0; i < 18; i++ {
		if _, err := z.CreateHeader(&zip.FileHeader{Name: fmt.Sprintf("%02d", i), Method: zip.Store}); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if data.Len() > maxProofBytes {
		t.Fatalf("test fixture exceeds proof limit: %d", data.Len())
	}
	if p := binaryZIPStructuralProof([]byte(data.String())); p.family != "" {
		t.Errorf("valid multi-entry archive classified as %s (%s)", p.family, p.chain)
	}
}

// Independent alphabet oracle for the compiled path projection.
func isURLPathTokenBytes(b []byte) bool {
	for _, c := range b {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '.' && c != '_' && c != '-' && c != '/' && c != '%' && c != '~' {
			return false
		}
	}
	return len(b) > 0
}

func TestProjectedLeafScopes(t *testing.T) {
	for _, tc := range []struct {
		text      string
		directory bool
		repeat    int
	}{
		{"reference/images/image_001.png", false, 2},
		{"Files/a//Tmp/report.csv", true, 1},
		{"tmp/files/item.tar.gz", false, 1},
		{"files.png/tmp/notes.txt", false, 1},
		{"//uploads/", true, 0},
		{"notes/" + strings.Repeat("Ff", 32) + ".log", false, 64},
	} {
		v := artifactPath.Read([]byte(tc.text))
		if got := v.Path.Exports&(1<<(pathUploadContext-1)) != 0; got != tc.directory || v.LongestRepeat != tc.repeat {
			t.Errorf("%q got directory=%v repeat=%d", tc.text, got, v.LongestRepeat)
		}
	}
	for _, s := range []string{"image_001.png", "a/b/notes.txt", "archive.part01.tar.gz", strings.Repeat("name.", 20) + "zip", "//home/user/docs/2026-12-26.log"} {
		if p := uploadFilenameProof([]byte(s), false); p.family != "" {
			t.Errorf("unrelated file %q: %v", s, p)
		}
	}
}
