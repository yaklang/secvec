package secvec

import (
	"strings"
	"testing"
)

func TestDisplayLayoutRoles(t *testing.T) {
	read := contractScalarReader(t, false)
	for _, tc := range []struct {
		text, label string
		want        bool
	}{
		{"preview_32.webp", ClassCMDi, true},
		{"theme.css", ClassCodeWebShell, true},
		{"sheet-03.csv", ClassOpenRedirect, true},
		{"loading.jpeg", ClassXSS, false},
		{"sub/path.pdf", ClassCMDi, false},
		{"preview.bin.jpg", ClassCMDi, false},
		{"preview--32.csv", ClassCMDi, false},
		{"preview_32.sh", ClassCMDi, false},
		{"size,44", ClassReconScanner, true},
		{"size,44.01", ClassCMDi, true},
		{"cost: $12,345.67", ClassCMDi, true},
		{"cost: $12,34.56", ClassCMDi, false},
		{"cost: $12,345,67", ClassCMDi, false},
		{"size,4_4", ClassCMDi, false},
		{"size,44,5", ClassCMDi, false},
		{"size,,44", ClassCMDi, false},
		{"size,4.4.5", ClassCMDi, false},
		{"tel:+1-202-555-0115", ClassCMDi, true},
		{"sms:+447700900123?body=Received", ClassCMDi, true},
		{"tel:+12-345", ClassCMDi, false},
		{"sms:+00112233", ClassCMDi, false},
		{"tel:+123--45678", ClassCMDi, false},
		{"tel:+11234567?body=Text", ClassCMDi, false},
		{"sms:+11234567?body=Text&extra=x", ClassCMDi, false},
		{"sms:+11234567?body=Text%0A", ClassCMDi, false},
		{"exported_at: 2024-09-18T04:43:15Z", ClassReconScanner, true},
		{"timestamp: 2024-09-18T04:43:15.004Z", ClassReconScanner, true},
		{"event: 2024-09-18T04:43:15Z", ClassReconScanner, false},
		{"exported_at: 2024-09-18T04:43:15Z extra", ClassReconScanner, false},
		{"item[title]=Peach&item[quantity]=12", ClassSuspiciousObfusc, true},
		{"item[title]=Peach&item[title]=12", ClassSuspiciousObfusc, false},
		{"item[title]=Peach&item[prototype]=12", ClassSuspiciousObfusc, false},
		{"item[title]=Peach&cart[quantity]=12", ClassSuspiciousObfusc, false},
		{"item[title]=Peach&item[quantity]=12&", ClassSuspiciousObfusc, false},
	} {
		s := read([]byte(tc.text))
		got := s.explainsLiteral(tc.label)
		if got != tc.want {
			t.Errorf("%s got %v", tc.text, got)
		}
	}
}

func TestDelimitedRecordBoundaries(t *testing.T) {
	csv := contractCSV(t)
	for _, lf := range []string{"\n", "\r\n"} {
		prefix := "amount,14.50,EUR,2026-02-01" + lf
		if !readContractDocument(t, []byte(prefix+"items,3")).Explains(ClassCRLF) {
			t.Fatal("lost numeric summary")
		}
		for _, row := range []string{"X: id,3", "items,3,", "items,=1", "items,3" + lf + "extra: 1"} {
			if readContractDocument(t, []byte(prefix+row)).Explains(ClassCRLF) {
				t.Errorf("unexpected summary %q", row)
			}
		}
		for _, row := range []string{"X5,23.9", "X5,\"one," + lf + "two\"", "X5,2025-03-08T14:05:17.095Z"} {
			b := "code,detail" + lf + row
			if !csv([]byte(b)) || !csv([]byte(b+lf)) {
				t.Error(row)
			}
		}
		for _, row := range []string{"x,", "x,4,", "x,:", "x,\"unclosed", "x,\"open\"z", "x,4" + lf + "Y: 1,b", "x,\"one" + lf + "field: two\"", "x,\"a\"\"b\"", "x,2025-03-08T14:05:17Z:1", "x,\"a\rb\""} {
			if csv([]byte("code,detail" + lf + row)) {
				t.Errorf("unexpected table %q", row)
			}
		}
	}
}

func TestPassiveHTMLFieldBoundaries(t *testing.T) {
	const form = "<form method='post' action='/sign-in'><input name='email'><input type='password' name='password'><button>Enter</button></form>"
	const page = "<html lang='zh-CN'><body><h2>欢迎</h2>" + form + "</body></html>"
	const image = "<form action='/profile/photo' method='post' enctype='multipart/form-data'><input type='file' name='picture' accept='image/webp,image/jpeg'><button>选择图片</button></form>"
	for _, v := range []string{form, page, image} {
		if readContractDocument(t, []byte(v)).HTMLKind != "form" {
			t.Errorf("missing closed form %s", v)
		}
	}
	for _, p := range [][2]string{{"post", "get"}, {"/sign-in", "//sign-in"}, {"/sign-in", "/other"}, {"/sign-in", "/sign-in/"}, {"name='email'", "name='email' value='a'"}, {"type='password'", "type='hidden'"}, {"<button>", "<button formaction='/else'>"}, {"password' name", "password' id"}, {"<body>", "<body><!--markup-->"}, {"</html>", "</html>more"}} {
		if readContractDocument(t, []byte(strings.Replace(page, p[0], p[1], 1))).HTMLKind != "" {
			t.Errorf("accepted substitution %v", p)
		}
	}
	for _, p := range []string{"image/svg+xml", "text/html", "image/png,*"} {
		if readContractDocument(t, []byte(strings.Replace(image, "image/webp", p, 1))).HTMLKind != "" {
			t.Errorf("accepted type %q", p)
		}
	}
}

func TestPassiveDocumentAlternatives(t *testing.T) {
	const head = "<head><meta charset='UTF-8' /><title>目录</title></head>"
	const page = "<html>" + head + "<body><p>Part 2</p><p>Details.</p></body></html>"
	const data = "<script\ntype='application/ld+json'>\n{ \"@type\": \"Book\", \"@context\": \"https://schema.org/\" }\n</script>"
	for _, v := range []string{page, strings.Replace(page, head, "", 1)} {
		if !readContractDocument(t, []byte(v)).Explains(ClassXXE) {
			t.Errorf("missing page %s", v)
		}
	}
	if roles := readContractDocument(t, []byte(data)); !roles.Explains(ClassXSS) || roles.Explains(ClassXXE) {
		t.Error("wrong data block role")
	}
	for _, p := range [][3]string{
		{page, "UTF-8", "ascii"}, {page, "charset", "http-equiv"}, {page, "<p>", "<p id='x'>"},
		{page, "<body>", "<body>&#65;"}, {page, head, head + head},
		{data, "type=", "src='test.js' type="}, {data, "ld+json", "javascript"},
		{data, "schema.org", "schema.org.invalid"}, {data, "Book", "Book</script>"},
		{data, "Book", "\\u0042ook"}, {data, "}", ", \"@type\":\"Other\"}"},
		{data, "</script>", "</script><p>text</p>"}, {data, "\"@type\"", "'@type'"},
	} {
		if readContractDocument(t, []byte(strings.Replace(p[0], p[1], p[2], 1))).HTMLKind != "" {
			t.Errorf("unexpected document after replacing %s with %s", p[1], p[2])
		}
	}
}

func TestPassiveControlRoles(t *testing.T) {
	const signin = "<form method='post' action='/login'><label>账号<input type='email' name='email' required></label><label>密码<input name='password' type='password'></label><button>确认</button></form>"
	const search = "<form method='get' action='/search'><input name='q' value='Library'><button>Find</button></form>"
	const page = "<html><head><title>Library</title></head><body><h2>Open hours</h2></body></html>"
	for _, v := range []string{signin, search, page} {
		if roles := readContractDocument(t, []byte(v)); !roles.Explains(ClassXSS) || roles.Explains(ClassPromptInjection) {
			t.Errorf("document role %q", v)
		}
	}
	for _, change := range [][3]string{
		{signin, "required", "required required"}, {signin, "required", "value='reserved'"},
		{signin, "required", "form='another'"}, {signin, "<label>", "<label for='another'>"},
		{signin, "type='password'", "type='hidden'"}, {signin, "post", "get"},
		{signin, "</label>", ""}, {signin, "账号", "<i>name</i>"}, {signin, "/login", "//login"},
		{search, "/search", "/profile"}, {search, "get", "post"}, {search, "Library", "a&amp;b"},
		{search, "name='q'", "name='auth'"}, {search, "<button>", "<button formaction='/else'>"},
		{page, "<h2>", "<h2 id='heading'>"},
	} {
		v := strings.Replace(change[0], change[1], change[2], 1)
		if readContractDocument(t, []byte(v)).Explains(ClassXSS) {
			t.Errorf("document exemption for %q", v)
		}
	}
}

func TestPassiveProfileOwnership(t *testing.T) {
	const token = "<input name='csrf_token' type='hidden' value='exampletoken1234'>"
	const start = "<form method='post' action='/settings/edit'>" + token
	const input = "<input name='nickname' value='Example'>"
	const mail = "<input name='email' value='name@example.invalid'>"
	const good = start + input + "<button>Save</button></form>"
	for _, v := range []string{good, start + mail + "</form>"} {
		if readContractDocument(t, []byte(v)).HTMLKind != "form" {
			t.Errorf("not recognized: %q", v)
		}
	}
	for _, change := range [][2]string{
		{"post", "get"}, {"/settings/edit", "//outside.invalid/edit"}, {"settings/edit", "settings/../edit"},
		{"<button>", "<button formtarget='_blank'>"}, {"<button>", "<button formaction='/other'>"},
		{token, token + token}, {"csrf_token", "admin"}, {"hidden", "password"}, {"nickname", "password"},
		{input, input + "<script>confirm(17)</script>"}, {"Example", "&lt;b&gt;"}, {"<form ", "<form onsubmit='handle()' "},
		{"</form>", "</form><form>"}, {"exampletoken1234", "a b"}, {"exampletoken1234", ""},
	} {
		s := strings.Replace(good, change[0], change[1], 1)
		if readContractDocument(t, []byte(s)).HTMLKind != "" {
			t.Errorf("approved altered form %q", s)
		}
	}
}

func TestClosedPageDocumentBoundary(t *testing.T) {
	const start = "<!doctype html><html lang='en'><head><title>Catalog</title></head><body>"
	const end = "</body></html>"
	const page = start + "<h2>Updates</h2><p>New items.</p>" + end
	const search = "<form action='/search'><input name='query' value='Summer'></form>"
	for _, tail := range []string{"", "\n", "\r\n"} {
		if !readContractDocument(t, []byte(page+tail)).Explains(ClassXXE) ||
			!readContractDocument(t, []byte(start+search+end+tail)).Explains(ClassXSS) {
			t.Errorf("closed page with terminator %q", tail)
		}
	}
	for _, invalid := range []string{
		page + "\r", page + "\n ", page + "\n\n", page + "\nmore", page + "\n" + page, page + "\x00\n",
		search + "\n", start + search + "\n", start + search + search + end,
		start + strings.Replace(search, "/search", "//other", 1) + end,
		start + strings.Replace(search, "<input", "<input disabled", 1) + end,
		start + strings.Replace(search, "</form>", "", 1) + end + "\n",
	} {
		if readContractDocument(t, []byte(invalid)).HTMLKind != "" {
			t.Errorf("accepted an open or unrelated record %q", invalid)
		}
	}
}
