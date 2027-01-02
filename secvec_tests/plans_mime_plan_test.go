package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec/plans"
)

func TestMIMEProjection(t *testing.T) {
	p := plans.ParseMIMEParams([]byte(" mUlTipArt/rElatEd \t; BOUNDARY=\"Case;Sensitive\"; note=x; charset=gbk"))
	if p.Malformed || !p.UnnamedParts || string(p.Boundary) != "Case;Sensitive" || string(p.Charset) != "gbk" {
		t.Fatal(p)
	}
	p = plans.ParseMIMEParams([]byte("multipart/form-data; boundary=One, multipart/mixed; boundary=Two"))
	if !p.Malformed || p.UnnamedParts || string(p.Boundary) != "One" || string(p.AltBoundary) != "Two" {
		t.Fatal(p)
	}
	p = plans.ParseMIMEParams([]byte("form-data; name='a%20b'; filename=paper.txt; FILENAME=next.txt; filename*0*=part; filename*1=two"))
	if !p.Malformed || !p.ProjectName || string(p.Name) != "a%20b" || string(p.Filename) != "paper.txt" || string(p.AltFilename) != "next.txt" || !p.HasCont || string(p.Cont[0]) != "part" || string(p.Cont[1]) != "two" {
		t.Fatal(p)
	}
	p = plans.ParseMIMEParams([]byte("form-data; name=\"\"; name=other; filename=\"blue; green.txt\""))
	if !p.Malformed || p.Name == nil || len(p.Name) != 0 || p.ProjectName || string(p.Filename) != "blue; green.txt" {
		t.Fatal(p)
	}
	p = plans.ParseMIMEParams([]byte("form-data; name=title; filename=\"\"blue.txt\"\""))
	if !p.Malformed || string(p.Filename) != "\"blue.txt\"" {
		t.Fatal(p)
	}
}

func TestMIMEEmptyProjection(t *testing.T) {
	if p := plans.ParseMIMEParams([]byte("text/plain; name= \t")); p.Name != nil || p.Malformed {
		t.Fatal("end of field", p)
	}
	if p := plans.ParseMIMEParams([]byte("text/plain; name= ; name=next")); p.Name == nil || len(p.Name) != 0 || !p.Malformed {
		t.Fatal("empty before semicolon", p)
	}
	if p := plans.ParseMIMEParams([]byte("form-data; name=group; filename=\"\"blue; green.txt\"\"")); string(p.Filename) != "\"blue; green.txt\"" || !p.Malformed {
		t.Fatal("doubled quote", p)
	}
}
