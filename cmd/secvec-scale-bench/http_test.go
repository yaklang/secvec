//go:build minirehs_regions

package main

import (
	"bytes"
	"encoding/json"

	"io"

	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
)

func TestBusinessAliasInput(t *testing.T) {
	for _, s := range []string{
		"[]\r\n",
		`[{"As":"sku","Name":"articleRef","Location":"body"}]`,
		`[{"name":"\u6570\u91cf","location":"body","as":"quantity"}]`,
		`[{"name":"\ud83d\udce6","as":"product","location":"query"}]`,
	} {
		if _, err := businessProfile([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := parse([]string{"-mode", "http", "-business-observe"}, io.Discard); err == nil {
		t.Fatal("observed outside shadow")
	}
	if _, err := parse([]string{"-mode", "shadow", "-business-aliases", "unused"}, io.Discard); err == nil {
		t.Fatal("ignored alias file")
	}
	for _, s := range []string{
		"null", "[] []", "[] trailing", "[{}]", "[\"\xff\"]",
		"[] null", "[] 1", "[", "[null]", "[{},]", "[[]]",
		`[{"location":"body","name":"articleRef","as":"sku","as":"qty"}]`,
		`[{"Location":"body","Name":"copies","As":"sku","as":"qty"}]`,
		`[{"location":"body","name":"a","\u006eame":"b","as":"sku"}]`,
		`[{"location":"body","name":"a","Name":"b"}]`,
		`[{"location":"body","name":null,"as":"sku"}]`,
		`[{"Location":"body","Name":"\ud800","As":"sku"}]`,
		`[{"Location":"body","Name":"\ufffd","As":"sku"}]`,
		`[{"Location":"body","Name":"copies","As":"qty"},]`,
		`[{"Location":"body","Name":"copies","As":"qty"}`,
		`[{"Location":"query","Name":"term1","As":"q","Other":true}]`,
		`[{"location":"query","name":"a","as":"q"},{"location":"query","name":"a","as":"text"}]`,
	} {
		if _, err := businessProfile([]byte(s)); err == nil {
			t.Fatalf("invalid vocabulary accepted %q", s)
		}
	}
}

func FuzzBusinessAliases(f *testing.F) {
	f.Add(`[{"location":"body","name":"itemRef","as":"sku"}]`)
	f.Add(`[{"location":"body","name":"itemRef","Name":"other","as":"sku"}]`)
	f.Add(`[] null`)
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 16384 {
			return
		}
		data := []byte(text)
		if _, err := businessProfile(data); err != nil {
			return
		}
		var aliases []sv.HTTPBusinessAlias
		if json.Unmarshal(data, &aliases) != nil || aliases == nil {
			t.Fatal("accepted an invalid alias array")
		}
		if _, err := (*sv.HTTPProfile)(nil).WithBusinessAliases(aliases...); err != nil {
			t.Fatal("alias validation mismatch", err)
		}
	})
}

func TestBusinessRelations(t *testing.T) {
	signals := uint32(sv.HTTPBusinessEvent | sv.HTTPBusinessMetric)
	row := func(o observation) input {
		o.businessStatus = "observed"
		return input{want: o}
	}
	x, err := summarizeBusiness([]input{
		row(observation{businessSignals: signals, Alert: true}),
		row(observation{businessSignals: signals, Review: true}),
		row(observation{businessSignals: signals, businessGaps: uint16(sv.HTTPBusinessFieldGap)}),
		row(observation{businessSignals: signals, businessConflict: true}),
		row(observation{}),
	})
	want := relationCounts{Records: 2, Alerts: 1, Reviews: 1}
	if err != nil || x.BusinessRelations["any"] != want || x.BusinessRelations["event"] != want ||
		x.BusinessRelations["metric"] != want || x.BusinessRelations["none"].Records != 1 ||
		x.BusinessRelations["conflict"].Records != 1 || x.BusinessGaps["field"] != 1 {
		t.Fatal(x, err)
	}
}

func TestJointLimitsCheckedBeforeInput(t *testing.T) {
	for _, s := range []settings{{FieldEdits: 1025}, {SyntaxTokens: 65536}} {
		_, err := configureJoint(s, sv.HTTPWorkerConfig{}, sv.HTTPInputComplete, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "interpretation limits") {
			t.Fatalf("invalid budgets reached model loading: %v", err)
		}
	}
}

// Exercise actual selection instead of only the configuration parser.
func TestLocalVectorFloor(t *testing.T) {
	for _, mode := range []string{"http", "shadow"} {
		const raw = "GET /?a=1&b=2&c=3&d=4 HTTP/1.1\r\nHost: svc.invalid\r\n\r\n"
		for _, k := range []string{"1", "3", "4"} {
			s := cli(t, "-mode", mode, "-runs", "1", "-workers", "2", "-capture-complete", "-min-k", k, "-max-k", k)
			var dst bytes.Buffer
			if err := run(s, bytes.NewReader(frames(raw, raw)), &dst); err != nil {
				t.Fatal(err)
			}
			var r report
			if err := json.Unmarshal(dst.Bytes(), &r); err != nil {
				t.Fatal(err)
			}
			if r.Settings.MinK != s.MinK || r.Selected != 2*int64(s.MinK) {
				t.Fatalf("%s K=%s selected %d", mode, k, r.Selected)
			}
		}
	}
}
