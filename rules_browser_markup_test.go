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
	const frame = "<iframe src='https://media.example.invalid/' sandbox='allow-scripts allow-same-origin"
	check(frame+"'></iframe>", "")
	check(frame+" allow-top-navigation-by-user-activation'></iframe>", "")
	check(frame+" allow-top-navigation'></iframe>", "scripted_frame")
	check(frame+" allow-popups-to-escape-sandbox'></iframe>", "scripted_frame")
}

func TestActiveDocumentOwnership(t *testing.T) {
	const origin = "https://remote.example.invalid/path"
	for _, s := range []string{
		"<svg><foreignObject><iframe src='" + origin + "'></iframe></foreignObject></svg>",
		"<form action='" + origin + "?'><input name='q' value='",
		"<video poster='" + origin + "?' src='" + origin + "'",
		"<div id='cfg'><img name='sourceUrl' src='" + origin + "'></div>",
		"<meta http-equiv='refresh' content='0; url=" + origin + "'>",
		"<object type='image/svg+xml' data='" + origin + "'>",
		"<style>body {behavior:url(old.htc)}</style>",
	} {
		if browserScalar([]byte(s)) == "" {
			t.Errorf("missing %q", s)
		}
	}
	for _, s := range []string{
		"<svg><foreignObject></foreignObject><iframe src='" + origin + "'></iframe></svg>",
		"<form action='" + origin + "?' method='post'>",
		"<form action='" + origin + "?'><input name='q' value=''></form>",
		"<table><tr><td><form action='/local?'><input name='q' value='",
		"<video poster='" + origin + "?' src='" + origin + "'>",
		"<div id='cfg'></div><img name='assetUrl' src='" + origin + "'>",
		"<meta http-equiv='refresh' content='15; url=" + origin + "'>",
		"<meta http-equiv='refresh' content='0; url=/home'>",
		"<object type='image/png' data='" + origin + "'>",
		"<style>body {background:url(old.htc)}</style>",
		"<style>body {color:red;behavior:url(old.htc)}</style>",
	} {
		if r := browserScalar([]byte(s)); r != "" {
			t.Errorf("unexpected %s for %q", r, s)
		}
	}
}
