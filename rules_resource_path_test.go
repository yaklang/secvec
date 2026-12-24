package secvec

import "testing"

func TestResourcePathFormalGrammars(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  string
	}{
		// Stream, archive, Java, and Android content wrappers
		{"php://filter/convert.base64-encode/resource=index.php", ClassPathTraversal},
		{"zip://uploads/archive.jpg%23payload.php", ClassPathTraversal},
		{"phar://./avatars/thumb.png/bootstrap", ClassPathTraversal},
		{"jar:file:///opt/app/archive.jar!/META-INF/MANIFEST.MF", ClassPathTraversal},
		{"content://com.android.providers.downloads.documents/document/42", ClassPathTraversal},

		// Sensitive runtime, container socket, K8s serviceaccount, procfs, and session paths
		{"/var/run/docker.sock", ClassPathTraversal},
		{"/var/run/secrets/kubernetes.io/serviceaccount/token", ClassPathTraversal},
		{"/proc/self/environ", ClassPathTraversal},
		{"/var/lib/php/sessions/sess_0123456789abcdef", ClassPathTraversal},

		// Windows Win32 device namespace, hive config, and IIS 8.3 tilde shortname
		{`\\.\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\NTDS\ntds.dit`, ClassPathTraversal},
		{`C:\Windows\System32\config\SAM`, ClassPathTraversal},
		{"/uploads/PROGRA~1/web.config", ClassPathTraversal},

		// URI-path parser normalization differentials
		{"/%2e%2e;/admin", ClassPathTraversal},
		{"/;/admin", ClassPathTraversal},
		{"/%2fadmin", ClassPathTraversal},
		{"//admin", ClassPathTraversal},
		{"/portal;jsessionid=0123abcd/admin", ClassPathTraversal},
		{"/admin.", ClassPathTraversal},
		{"/.htaccess/", ClassPathTraversal},
		{"/index.php.en", ClassPathTraversal},
		{"/shell.ph%70", ClassPathTraversal},

		// Single-line protocol & cloud runtime SSRF/path excerpts
		{"gopher://127.0.0.1:8080/_GET / HTTP/1.0", ClassSSRF},
		{"models:/http://169.254.169.254/latest/meta-data/", ClassSSRF},
		{"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI=/v2/credentials/0000", ClassSSRF},
		{"Set-Cookie: sid=123; Path=/../../", ClassPathTraversal},
		{"http://198.51.100.10/payload.txt?", ClassPathTraversal},

		// Benign OS/log/webroot paths, static assets, matrix params, and headers
		{"/var/log/nginx/access.log", ""},
		{"/var/www/html/index.html", ""},
		{"/tmp/service.log", ""},
		{"/usr/local/bin/node", ""},
		{"//static/bundle.js", ""},
		{"/api/v1/items.json;jsessionid=?page=1", ""},
		{"/search/%2fquery=value", ""},
		{"https://store.example/extensions/security.html?", ""},
		{"https://www.example.com/?", ""},
		{"Set-Cookie: sid=123; Path=/; HttpOnly; Secure", ""},
		{"PROPFIND /webdav/docs/ HTTP/1.1", ""},
	} {
		if got := resourcePathProof([]byte(tc.input)); got.family != tc.want {
			t.Errorf("%q got %+v, want family %q", tc.input, got, tc.want)
		}
	}
}
