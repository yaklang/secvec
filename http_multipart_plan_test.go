package secvec

import (
	"reflect"
	"strings"
	"testing"
)

func projectMultipartTest(t *testing.T, ct, body string, limit int, want HTTPScanIssue) []httpParamRef {
	t.Helper()
	opts := httpRegionBudget{screen: true, decodeBytes: 4096, maxBytes: 8192, maxFields: 64}
	pb := httpParamBatch{regions: &opts}
	pb.init()
	var sketch httpTokenSketch
	n, ok := dissectMultipartBody2x([]byte(body), []byte(ct), &pb, &sketch, limit)
	if !ok || pb.stats.Issues != want || n != len(pb.slots) || n != len(pb.rawSlices) {
		t.Fatalf("got %d/%t issues %v, expected %v, fields %v", n, ok, pb.stats.Issues, want, pb.slots)
	}
	return pb.slots
}

func TestMultipartPlanSiblingOwnership(t *testing.T) {
	const ct = "multipart/form-data; boundary=b"
	const wire = "--b\r\nContent-Disposition: form-data;\r\n name=\"tea\r\n   time\"; filename=notes.txt\r\nContent-Transfer-Encoding: BaSe64\r\n\r\nYmx1ZQ==\r\n" +
		"--b\r\nContent-Disposition: form-data; name=other\r\n\r\nYmx1ZQ==\r\n--b--"
	got := projectMultipartTest(t, ct, wire, 16, HTTPMultipartFraming)
	want := []httpParamRef{{LocBody, "tea time@filename", "notes.txt"}, {LocBody, "tea time", "blue"}, {LocBody, "other", "Ymx1ZQ=="}}
	if !reflect.DeepEqual(got, want) {
		t.Fatal(got)
	}
	const two = "--b\r\nContent-Disposition: form-data; name=title\r\n\r\nblue\r\n--b\r\nContent-ID: next\r\n\r\ntruncated"
	if got := projectMultipartTest(t, ct, two, 1, HTTPFieldLimit); len(got) != 1 || got[0].value != "blue" {
		t.Fatal(got)
	}
}

func TestMultipartPlanDeclaredViews(t *testing.T) {
	const ct = "multipart/mixed; boundary=A; boundary=B"
	const inner = "--B\r\nContent-Disposition: form-data; name=inside\r\n\r\nblue\r\n--B--"
	const wire = "--A\r\nContent-Disposition: form-data; name=outer\r\n\r\ntext\r\n" + inner + "\r\n--A--"
	got := projectMultipartTest(t, ct, wire, 4, HTTPMultipartFraming)
	want := []httpParamRef{{LocBody, "outer", "text\r\n" + inner}, {LocBody, "inside", "blue"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatal(got)
	}
}

func TestMultipartPlanRecordSeparators(t *testing.T) {
	const ct = "multipart/mixed; boundary=B"
	head := "--B\nContent-Disposition: form-data; name=first\n\n"
	for _, tc := range []struct {
		rest, name, value string
		want              HTTPScanIssue
	}{
		{"one\n\ntwo", "first", "one\n\ntwo", 0},
		{"one\r\n\r\ntwo", "first", "two", HTTPMultipartFraming},
		{"Content-Disposition: form-data; name=second\r\n\r\nlast", "second", "last", HTTPMultipartFraming},
		{"Content-Disposition: form-data; name=second\n\nlast", "first", "Content-Disposition: form-data; name=second\n\nlast", 0},
	} {
		got := projectMultipartTest(t, ct, head+tc.rest+"\r\n--B--", 16, tc.want)
		if len(got) != 1 || got[0].name != tc.name || got[0].value != tc.value {
			t.Fatal(tc, got)
		}
	}
	got := projectMultipartTest(t, ct, "--B\n\n\nblue\n--B--", 16, 0)
	if len(got) != 1 || got[0].value != "blue" {
		t.Fatal(got)
	}
	got = projectMultipartTest(t, ct, "--B\r\nContent-ID: a\r\n "+strings.Repeat("x", 513)+"\r\n\r\nblue\r\n--B--", 16, HTTPMultipartFraming)
	if len(got) != 1 || got[0].value != "blue" {
		t.Fatal(got)
	}
}
