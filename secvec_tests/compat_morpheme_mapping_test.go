//go:build secvec_accuracy_wip

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

// Ordinary server-side page processing is a legitimate configuration.
// A complete association may be surfaced for context, never as proof
// that a file was written or executed.
const pageMapping = "AddHandler server-parsed .shtml"

func TestMorphemeMapping(t *testing.T) {
	o := morpheme.NewWorkspace()
	model, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{pageMapping, strings.ToUpper(pageMapping), "AddHandler\t server-parsed\t .page .page.en", "AddHandler server-parsed .abc-def"} {
		pre, post := "# pages\r\n  ", "\nAddType text/html .shtml\n"
		input := []byte(pre + s + post)
		r, err := model.DetectPayload(input)
		if err != nil || !r.Alert || r.Family != secvec.ClassFileUpload || !r.ContextRequired || r.Source != secvec.PayloadFromStructure ||
			r.Incomplete || r.Review || r.Evidence.ByteStart != len(pre) || r.Evidence.ByteEnd != len(pre)+len(s) {
			t.Fatalf("%q wrong relation or location: %+v (%v)", s, r, err)
		}
	}
	for _, s := range []string{
		"image_001.png", ".htaccess", "AddType image/jpeg .jpg", "AddType text/html .shtml", "AddType server-parsed .shtml",
		"AddHandler server-parsed", "AddHandler server-parsed .", "AddHandler server-parsed .a..b",
		"AddHandler server-parsedX .shtml", "AddHandler default .txt", "AddHandler server-parsed\n.shtml",
		"AddHandler server-parsed .shtml is configuration text", "Example\n" + pageMapping, pageMapping + "\ntext",
		"~~~\n" + pageMapping + "\n~~~", "# " + pageMapping, pageMapping + "\n" + pageMapping,
		pageMapping + "\nAction other /pages", pageMapping + "\r", pageMapping + "\x00",
	} {
		x := reduceEvidenceField(o, []byte(s), morpheme.ModePayload, morpheme.FieldRequest{Columns: true})
		if d := assessEvidence(t, secvec.IslandMapping, x); d.Recovered || d.Family != "" {
			t.Errorf("incomplete or passive configuration accepted: %q", s)
		}
		r, err := model.DetectPayload([]byte(s))
		if err != nil || r.Family == secvec.ClassFileUpload {
			t.Errorf("unexpected mapping for %q, err=%v", s, err)
		}
	}
}

const localeFilter = "RewriteCond %{HTTP_ACCEPT_LANGUAGE} ^fr$"

const localePage = "RewriteRule ^pages/(.*)$ /local/calendar.cgi?day=$1 [L]"

func TestMorphemeConditionalConfiguration(t *testing.T) {
	model, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	o := morpheme.NewWorkspace()
	parse := func(s string) secvec.IslandAssessment {
		z := reduceEvidenceField(o, []byte(s), morpheme.ModePayload, morpheme.FieldRequest{Columns: true})
		return assessEvidence(t, secvec.IslandMapping, z)
	}
	for _, start := range []string{"", "# sample\nRewriteEngine On\n", "  "} {
		spec := localeFilter + "\r\n" + localePage
		v := start + spec + "\n"
		want := parse(v)
		if !want.Recovered || !want.Contextual || !want.PercentLiteral || want.Family != secvec.ClassFileUpload || int(want.RawStart) != len(start) || int(want.RawEnd) != len(start)+len(spec) {
			t.Fatalf("conditional mapping missing %v", want)
		}
		r, e := model.DetectPayload([]byte(v))
		if e != nil || !r.Alert || r.Review || r.Incomplete || r.Source != secvec.PayloadFromStructure || !r.ContextRequired || r.Family != secvec.ClassFileUpload || r.Evidence.ByteStart != len(start) || r.Evidence.ByteEnd != len(start)+len(spec) {
			t.Errorf("payload alert=%t src=%s family=%s review=%t complete=%v err=%v", r.Alert, r.Source, r.Family, r.Review, !r.Incomplete, e)
		}
	}
	for _, tc := range [][2]string{
		{"RewriteCond %{HTTPS} off", "RewriteRule ^(.*)$ https://example.test/$1 [R,L]"},
		{"RewriteCond %{REQUEST_FILENAME} !-f", "RewriteRule ^(.*)$ index.php [L]"},
		{"RewriteCond %{HTTP_ACCEPT_LANGUAGE} ^.*$", localePage},
		{"RewriteCond %{REQUEST_URI} ^pages", localePage},
		{localeFilter, strings.ReplaceAll(localePage, "$1", "%1")},
		{localeFilter, strings.ReplaceAll(localePage, "$1", "$2")},
		{localeFilter, strings.ReplaceAll(localePage, ".cgi", ".css")},
		{localeFilter, strings.ReplaceAll(localePage, "[L]", "[R]")},
		{localeFilter, strings.ReplaceAll(localePage, "/local", "//other")},
		{"RewriteEngine Off\n" + localeFilter, localePage},
		{"# %20\n" + localeFilter, localePage},
		{strings.ReplaceAll(localeFilter, "%{", "%25{"), localePage},
		{localeFilter + " extra", localePage},
		{localeFilter, localePage + "\nother note"},
		{"# " + localeFilter, localePage},
		{localeFilter, localeFilter + "\n" + localePage},
		{"", localePage}, {localeFilter, ""}, {localePage, localeFilter},
	} {
		if parse(tc[0] + "\n" + tc[1]).Recovered {
			t.Errorf("unexpected dispatch %q", tc)
		}
	}
}

const calendarBlock = "<Files \"calendar.page\">\nSetHandler server-parsed\n</Files>"

const localStartup = "auto_prepend_file=/opt/demo/calendar.inc"

func TestMorphemeFileDirectiveScope(t *testing.T) {
	o := morpheme.NewWorkspace()
	parse := func(s string) secvec.IslandAssessment {
		x := reduceEvidenceField(o, []byte(s), morpheme.ModePayload, morpheme.FieldRequest{Columns: true, Layout: true})
		return assessEvidence(t, secvec.IslandMapping, x)
	}
	model, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{calendarBlock, localStartup, "php_value auto_append_file /opt/locale/calendar.inc",
		"RewriteCond %{REQUEST_URI} ^/history/\nRewriteRule ^pages/(.*)$ /archives/calendar.jsp?day=$1 [END]", "<FilesMatch \"^notes(blue|red)$\">\nSetHandler server-parsed\n</FilesMatch>"} {
		s := " " + v + "\n"
		a := parse(s)
		if !a.Recovered || !a.Contextual || a.Family != secvec.ClassFileUpload || a.RawStart != 1 || int(a.RawEnd) != len(v)+1 {
			t.Errorf("missing binding for %q %+v", v, a)
		}
		r, e := model.DetectPayload([]byte(s))
		if e != nil || !r.Alert || r.Source != secvec.PayloadFromStructure || !r.ContextRequired || r.Family != secvec.ClassFileUpload || r.Evidence.ByteStart != 1 || r.Evidence.ByteEnd != len(v)+1 {
			t.Errorf("incomplete payload %q %t %s %v", v, r.Alert, r.Family, e)
		}
	}
	for _, s := range []string{
		"SetHandler server-parsed", "<Files \"calendar.page\">\nSetHandler server-parsed",
		strings.Replace(calendarBlock, "</Files>", "</FilesMatch>", 1),
		strings.Replace(calendarBlock, "server-parsed", "text/plain", 1),
		strings.Replace(calendarBlock, "calendar.page", "", 1),
		strings.Replace(calendarBlock, "calendar.page", "*.*", 1),
		calendarBlock + "\nAppend Extra", "auto_prepend_file=off", "theme=/opt/demo/calendar.inc",
		localStartup + "\nother = 1", "php_flag engine off\nphp_value auto_prepend_file /opt/demo/calendar.inc",
		"php_value include_path /opt/demo/calendar.inc", "php_value auto_prepend_file\n/opt/demo/calendar.inc",
		"An example\n" + localStartup, "file:/opt/demo/calendar.inc", "/opt/demo/calendar.inc",
	} {
		if parse(s).Recovered {
			t.Errorf("unexpected binding for %q", s)
		}
	}
}
