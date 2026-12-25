//go:build minirehs_regions

package secvec

import (
	"fmt"
	"net/url"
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
		{"double_ext_phtml", "avatar.phtml.jpg", ClassFileUpload},
		{"ntfs_ads_filename", "shell.php::$DATA", ClassFileUpload},
		{"trailing_dot_filename", "report.php.", ClassFileUpload},
		{"htaccess_addtype_php", "AddType application/x-httpd-php .jpg", ClassFileUpload},
		{"user_ini_prepend", "auto_prepend_file=avatar.jpg", ClassFileUpload},
		{"iis_web_config", `<configuration><system.webServer><handlers><add name="x" path="*.jpg" verb="*" modules="IsapiModule" scriptProcessor="C:\php\php-cgi.exe" /></handlers></system.webServer></configuration>`, ClassFileUpload},
		{"embedded_multipart_record", "POST /upload HTTP/1.1\r\nHost: app.example\r\nContent-Type: multipart/form-data; boundary=b1\r\n\r\n--b1\r\nContent-Disposition: form-data; name=\"f\"; filename=\"shell.php.jpg\"\r\nContent-Type: image/jpeg\r\n\r\nGIF89a\r\n--b1--\r\n", ClassFileUpload},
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
	}

	for _, tc := range benignControls {
		if tc.mode == "payload" {
			r, err := pm.DetectPayload([]byte(tc.wire))
			if err != nil || r.Alert {
				t.Errorf("%s [payload] unexpected alert: %+v (%v)", tc.name, r, err)
			}
			continue
		}
		_, sh, out, err := d.ShadowResultInto([]byte(tc.wire), cfg, nil, w, HTTPInputComplete)
		if err != nil || out.Alert || sh.WouldBlock() {
			t.Errorf("%s [http] unexpected alert/block: out=%+v sh=%+v err=%v", tc.name, out, sh, err)
		}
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
