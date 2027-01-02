//go:build minirehs_regions && secvec_accuracy_wip

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	sv "github.com/yaklang/secvec"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBusinessReplay(t *testing.T) {
	if _, err := parse([]string{"-business-model", "unused"}, io.Discard); err == nil {
		t.Fatal("ignored model")
	}
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w sv.HTTPRegionWorkspace
	defer w.Close()
	raw := "GET /?q=tea&page=2 HTTP/1.1\r\nHost: test.invalid\r\n\r\n"
	_, obs, err := d.DetectBusinessInto([]byte(raw), cfg, nil, &w)
	if err != nil {
		t.Fatal(err)
	}
	const label = "private-demo-category"
	var examples []sv.HTTPBusinessExample
	for _, key := range []string{"books", "clothes", "coffee"} {
		examples = append(examples, sv.HTTPBusinessExample{Label: label, Group: key, Observation: obs})
	}
	model, err := sv.FitHTTPBusiness(examples, sv.HTTPBusinessOptions{})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := model.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "private-demo-model")
	if err = os.WriteFile(file, wire, 0600); err != nil {
		t.Fatal(err)
	}
	replay := func(args ...string) report {
		t.Helper()
		s := cli(t, append([]string{"-mode", "shadow", "-runs", "1", "-workers", "2", "-wire"}, args...)...)
		var dst bytes.Buffer
		if err := run(s, bytes.NewReader(frames(raw, "", raw)), &dst); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(dst.String(), "private-demo-") {
			t.Fatal("exposed model path or label")
		}
		var r report
		if err := json.Unmarshal(dst.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	base := replay("-capture-complete")
	if base.BusinessStatuses != nil || base.BusinessReference != "" || base.BusinessGaps != nil ||
		base.BusinessRelations != nil || base.RelationReference != "" {
		t.Fatal("unexpected classification")
	}
	a := replay("-capture-complete", "-business-model", file)
	obsOnly := replay("-capture-complete", "-business-observe")
	if obsOnly.Reference != base.Reference || len(obsOnly.RelationReference) != 64 ||
		obsOnly.RelationReference != a.RelationReference || obsOnly.BusinessStatuses["observed"] != 2 ||
		obsOnly.BusinessStatuses["incomplete"] != 1 || obsOnly.BusinessRelations["any"].Records != 2 ||
		obsOnly.BusinessRelations["search"].Matched != 0 || a.BusinessRelations["search"].Matched != 2 {
		t.Fatalf("observed %v, classified %v", obsOnly.BusinessRelations, a.BusinessRelations)
	}
	b := replay("-capture-complete", "-business-model", file, "-shuffle", "2", "-workers", "1")
	if a.Reference != base.Reference || len(a.Models["business"]) != 64 || len(a.BusinessReference) != 64 ||
		a.BusinessReference != b.BusinessReference || a.BusinessStatuses["matched"] != 2 || a.BusinessStatuses["incomplete"] != 1 {
		t.Fatal("business replay", a.BusinessStatuses)
	}
	const center = "business/center/1"
	for _, r := range []report{a, b} {
		if r.BusinessGaps["unverified"] != 1 || len(r.BusinessGaps) != 1 {
			t.Fatal("incomplete business observation without its cause", r.BusinessGaps)
		}
		g := r.Groups[center]
		missing := r.Groups["business/incomplete"]
		if g.Records != 2 || g.Complete != 2 || g.Bytes != r.InputBytes || g.PayloadBytes != r.PayloadBytes ||
			g.Alerts+missing.Alerts != r.Alerts || g.Reviews+missing.Reviews != r.Reviews ||
			missing.Records != 1 || missing.Complete != 0 || missing.Records+g.Records != r.Records {
			t.Fatal("lost or double-counted anonymous business groups", g, missing)
		}
	}
	if base.Groups[center].Records != 0 || base.Groups["business/incomplete"].Records != 0 {
		t.Fatal("unexpected business groups without a model")
	}
	if unknown := replay("-business-model", file); unknown.BusinessStatuses["incomplete"] != 3 ||
		unknown.BusinessGaps["unverified"] != 3 ||
		unknown.Groups["business/incomplete"].Records != 3 || unknown.Groups[center].Records != 0 {
		t.Fatal("classified unknown capture")
	}
	aliasFile := filepath.Join(t.TempDir(), "private-demo-aliases")
	data := []byte(`[{"location":"query","name":"private-demo-term","as":"q"}]`)
	profile, err := businessProfile(data)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := model.BindVocabulary(profile)
	if err != nil {
		t.Fatal(err)
	}
	wire, err = bound.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, wire, 0600); err != nil {
		t.Fatal(err)
	}
	s := cli(t, "-mode", "shadow", "-business-model", file)
	if _, err := configure(s); err == nil {
		t.Fatal("accepted missing vocabulary")
	}
	s.aliases = aliasFile
	if err := os.WriteFile(aliasFile, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := configure(s); err == nil {
		t.Fatal("accepted wrong vocabulary")
	}
	if err := os.WriteFile(aliasFile, data, 0600); err != nil {
		t.Fatal(err)
	}
	raw = strings.Replace(raw, "?q=", "?private-demo-term=", 1)
	plain := replay("-capture-complete")
	unbound := replay("-capture-complete", "-business-observe")
	withAlias := replay("-capture-complete", "-business-observe", "-business-aliases", aliasFile)
	boundRun := replay("-capture-complete", "-business-model", file, "-business-aliases", aliasFile)
	if unbound.BusinessRelations["none"].Records != 2 || withAlias.BusinessRelations["search"].Records != 2 ||
		unbound.RelationReference == withAlias.RelationReference || withAlias.RelationReference != boundRun.RelationReference ||
		withAlias.Reference != plain.Reference {
		t.Fatalf("unmapped %v mapped %v", unbound.BusinessRelations, withAlias.BusinessRelations)
	}
	if boundRun.BusinessStatuses["matched"] != 2 || len(boundRun.Models["business_aliases"]) != 64 ||
		boundRun.Reference != plain.Reference || boundRun.BusinessReference != a.BusinessReference {
		t.Fatalf("alias coverage %v", boundRun.BusinessStatuses)
	}
}

func TestHTTPFraming(t *testing.T) {
	message := func(body string) string {
		return fmt.Sprintf("POST /events HTTP/1.1\r\nHost: test.invalid\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	}
	good := []string{message("{}[]"), message("e30="), message("{key:'text'}")}
	data := frames(append(good, message("{}["))...)
	flags := []string{"-json-containers", "-base64-json", "-json-bare-keys", "-json-single-quotes", "-unfold-headers"}
	for _, opt := range flags {
		if _, err := parse([]string{"-mode", "payload", opt}, io.Discard); err == nil {
			t.Fatal("accepted HTTP contract for payload", opt)
		}
	}
	for _, mode := range []string{"http", "shadow"} {
		for _, enabled := range []bool{false, true} {
			args := []string{"-mode", mode, "-runs", "1", "-workers", "2", "-capture-complete"}
			if enabled {
				args = append(args, "-wire-framing")
				args = append(args, flags...)
			} else {
				args = append(args, "-wire")
			}
			var dst bytes.Buffer
			if err := run(cli(t, args...), bytes.NewReader(data), &dst); err != nil {
				t.Fatal(err)
			}
			var r report
			if err := json.Unmarshal(dst.Bytes(), &r); err != nil {
				t.Fatal(err)
			}
			o := r.Settings.Framing
			if !r.Settings.Wire || (o != nil) != enabled {
				t.Fatalf("%s framing settings lost", mode)
			}
			if !enabled {
				if r.Incomplete != len(good)+1 {
					t.Fatalf("%s strict parsing omitted gaps, got %d", mode, r.Incomplete)
				}
				continue
			}
			if !o.WireMessage || !o.JSONContainers || !o.Base64JSON || !o.JSONBareKeys || !o.JSONSingleQuotes || !o.UnfoldHeaders {
				t.Fatalf("%s options changed in report, got %+v", mode, o)
			}
			if r.Incomplete != 1 || r.Protocol < len(good) {
				t.Fatalf("%s gaps=%d protocol observations=%d", mode, r.Incomplete, r.Protocol)
			}
		}
	}
}

func TestHTTPEnvelope(t *testing.T) {
	const sample = "GET /demo?q=happy%20day HTTP/1.1\r\nHost: test.invalid\r\n\r\n"
	in := frames(sample, "", sample)
	for _, m := range []string{"http", "shadow"} {
		for _, trusted := range []bool{false, true} {
			s := cli(t, "-mode", m, "-runs", "1", "-workers", "2")
			s.Capture = trusted
			var dst bytes.Buffer
			if err := run(s, bytes.NewReader(in), &dst); err != nil {
				t.Fatal(err)
			}
			var r report
			if err := json.Unmarshal(dst.Bytes(), &r); err != nil {
				t.Fatal(err)
			}
			if r.Groups["media/no-body"].Records != 2 || r.InputBytes != int64(len(sample)*2) || r.PayloadBytes == 0 || r.Fields != 2 || r.Selected != 0 || len(r.Models) != 4 {
				t.Fatal(m, r)
			}
			if trusted {
				if r.CompleteBytes != r.InputBytes || r.Incomplete != 1 || r.CompletePayload != r.PayloadBytes {
					t.Fatal(r)
				}
			} else if r.CompleteBytes != 0 || r.Incomplete != 3 || r.Passes != 0 || r.CompletePayload != 0 {
				t.Fatal(r)
			}
		}
	}
}

func TestHTTPRecordReserve(t *testing.T) {
	request := func(body string) string {
		return fmt.Sprintf("POST /form HTTP/1.1\r\nHost: test.invalid\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	}
	value := strings.Repeat("a", 96)
	pair := request(fmt.Sprintf(`{"left":"%s","right":"%s"}`, value, value))
	large := request(fmt.Sprintf(`{"single":"%s"}`, value+value))
	for _, mode := range []string{"http", "shadow"} {
		for _, share := range []bool{false, true} {
			args := []string{"-mode", mode, "-runs", "1", "-workers", "2", "-capture-complete", "-standard-bytes", "128", "-stage-bytes", "512"}
			if share {
				args = append(args, "-record-reserve")
			}
			s := cli(t, args...)
			var dst bytes.Buffer
			if err := run(s, bytes.NewReader(frames(pair, large)), &dst); err != nil {
				t.Fatal(err)
			}
			var r report
			if err := json.Unmarshal(dst.Bytes(), &r); err != nil {
				t.Fatal(err)
			}
			want := int64(0)
			if share {
				want = int64(len(pair))
			}
			if r.CompleteBytes != want || r.Settings.StandardBytes != 128 || r.Settings.RecordReserve != share {
				t.Fatalf("%s share=%v: completed %d bytes, want %d; issues %v", mode, share, r.CompleteBytes, want, r.Issues)
			}
		}
	}
}
