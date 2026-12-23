package secvec

import (
	"strings"
	"testing"
)

func TestBrowserAttributeOwnership(t *testing.T) {
	const origin = "https://assets.example.invalid/"
	check := func(s, want string) {
		t.Helper()
		if got := browserScalar([]byte(s)); got != want {
			t.Errorf("%q gave %q want %q", s, got, want)
		}
	}
	for _, sep := range []string{" ", "\t", " \n "} {
		for _, q := range []string{"\"", "'", ""} {
			attr := func(name, value string) string { return sep + name + sep + "=" + sep + q + value + q }
			check("<bAse"+attr("hrEf", origin)+">", "external_base")
			check("<base"+attr("href", "/static/")+">", "")
			check("<link"+attr("href", origin+"main.js")+attr("rel", "preload")+attr("as", "script")+">", "external_active_resource")
			check("<link"+attr("href", origin+"main.css")+attr("rel", "stylesheet")+">", "")
			check("<link"+attr("href", origin+"main.js")+"><link"+attr("rel", "preload")+attr("as", "script")+">", "")
			check("<img"+attr("name", "cookieJar")+attr("src", "/local.png")+">", "")
		}
	}
	check("<style>@import url('"+origin+"theme.css');</style>", "external_style_directive")
	check("<style>@import url('/theme.css');</style>", "")
	check("<img title='a > b' name='cookie' src='/photo'>", "named_dom_property")
	check("<img title='name=\"cookie\"' src='/photo'>", "")
	check("<base href='/safe' href='"+origin+"'>", "")
	check("<img src='"+origin+"photo", "")
	check("<img src='"+origin+"photo?q=12'>", "")
	check("<img src='"+origin+"photo?q=", "dangling_resource")
	check("<img src='/photo?q=", "")
	check("<form action='/signin'><input type='password'></form>", "")
	check("<div><link rel='modulepreload' href='"+origin+"'></div>", "")
	check("说明文档里的链接 <base href='"+origin+"'>", "")
	check("<base"+strings.Repeat(" data-x='z'", 26)+" href='"+origin+"'>", "")
}
