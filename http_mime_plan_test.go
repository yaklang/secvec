package secvec

import "testing"

func TestMIMEProjection(t *testing.T) {
	p := parseMIMEParams([]byte(" mUlTipArt/rElatEd \t; BOUNDARY=\"Case;Sensitive\"; note=x; charset=gbk"))
	if p.malformed || !p.unnamedParts || string(p.boundary) != "Case;Sensitive" || string(p.charset) != "gbk" {
		t.Fatal(p)
	}
	p = parseMIMEParams([]byte("multipart/form-data; boundary=One, multipart/mixed; boundary=Two"))
	if !p.malformed || p.unnamedParts || string(p.boundary) != "One" || string(p.altBoundary) != "Two" {
		t.Fatal(p)
	}
	p = parseMIMEParams([]byte("form-data; name='a%20b'; filename=paper.txt; FILENAME=next.txt; filename*0*=part; filename*1=two"))
	if !p.malformed || !p.projectName || string(p.name) != "a%20b" || string(p.filename) != "paper.txt" || string(p.altFilename) != "next.txt" || !p.hasCont || string(p.cont[0]) != "part" || string(p.cont[1]) != "two" {
		t.Fatal(p)
	}
	p = parseMIMEParams([]byte("form-data; name=\"\"; name=other; filename=\"blue; green.txt\""))
	if !p.malformed || p.name == nil || len(p.name) != 0 || p.projectName || string(p.filename) != "blue; green.txt" {
		t.Fatal(p)
	}
	p = parseMIMEParams([]byte("form-data; name=title; filename=\"\"blue.txt\"\""))
	if !p.malformed || string(p.filename) != "\"blue.txt\"" {
		t.Fatal(p)
	}
}

func TestMIMEEmptyProjection(t *testing.T) {
	if p := parseMIMEParams([]byte("text/plain; name= \t")); p.name != nil || p.malformed {
		t.Fatal("end of field", p)
	}
	if p := parseMIMEParams([]byte("text/plain; name= ; name=next")); p.name == nil || len(p.name) != 0 || !p.malformed {
		t.Fatal("empty before semicolon", p)
	}
	if p := parseMIMEParams([]byte("form-data; name=group; filename=\"\"blue; green.txt\"\"")); string(p.filename) != "\"blue; green.txt\"" || !p.malformed {
		t.Fatal("doubled quote", p)
	}
}
