package secvec

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

func TestLinkMemberContext(t *testing.T) {
	const uri = "javascript:confirm('preview')"
	for _, tc := range []struct {
		prefix, suffix string
		want, decoded  bool
	}{
		{`{"link":"`, `"}`, true, false},
		{`[{"itemUrl" : "`, `","after":`, true, false},
		{`{"card":"{\"image_src\":\"`, `\"}"}`, true, false},
		{`{"card":"{\"entryUrl\":\"`, `\"}"}`, true, false},
		{`{"card":"{\"entryUrl\":\"`, `"}"}`, false, false},
		{`{"card":"{\"entryUrl":\"`, `\"}"}`, false, false},
		{`{"link":"safe","title":"`, `"}`, false, false},
		{`{"curl":"`, `"}`, false, false},
		{`{"transaction":"`, `"}`, false, false},
		{`{"link":"see `, `"}`, false, false},
		{`{"link":"`, ` later"}`, false, false},
		{`{"link":"`, "", false, false},
		{`{"link":"safe", "desc": {"hint":"`, `"}}`, false, false},
		{`{"` + strings.Repeat("abc", 14) + `Url":"`, `"}`, false, false},
		{"plain ", "", false, false},
	} {
		raw := []byte(tc.prefix + uri + tc.suffix)
		contractBehavior(t, raw, func(s *contractInterval) {
			d := s.candidate(PayloadDetection{})
			got := d.Source == PayloadFromBehavior
			if got != tc.want || d.Alert != got {
				t.Errorf("prefix %q suffix %q got %+v", tc.prefix, tc.suffix, d)
			}
			if got {
				v := d.Evidence
				if d.Family != ClassXSS || !v.Localized || v.Decoded != tc.decoded || v.ByteStart != len(tc.prefix) || v.ByteEnd != len(tc.prefix)+len(uri) {
					t.Errorf("wrong projection for %q: %+v", tc.prefix, v)
				}
				vetoed := PayloadDetection{Prediction: Prediction{AllowlistVetoed: true}}
				if s.candidate(vetoed).Alert {
					t.Fatal("overrode veto")
				}
			}

		})
	}
}

func TestLinkSourceInterval(t *testing.T) {
	const target = `javascript:con\u0066irm('preview')`
	raw := []byte(`{"item_url":"` + target + `","title":"note"}`)
	contractBehavior(t, raw, func(s *contractInterval) {
		d := s.candidate(PayloadDetection{})
		if d.Source != PayloadFromBehavior {
			t.Fatalf("missing decoded proof: %+v", d.Evidence)
		}
		ev := d.Evidence
		if !ev.Decoded || string(raw[ev.ByteStart:ev.ByteEnd]) != target {
			t.Fatalf("wrong interval: %+v", ev)
		}

	})
}

func FuzzLinkMember(f *testing.F) {
	for _, s := range []string{`{"next_url":"javascript:confirm('preview')"}`, `,"src" : "javascript:alert(12)"`, `"url":"ordinary"`, `{"url":"javascript:void(0)"`, `{"href":"javascript:alert('`, `{\"url\":\"javascript:confirm(2)\"}`} {
		f.Add([]byte(s))
	}
	left := regexp.MustCompile(`[{,][ \t]{0,4}"([a-zA-Z][a-zA-Z0-9_-]{2,39})"[ \t]{0,4}:[ \t]{0,4}"$`)
	nested := regexp.MustCompile(`[{,][ \t]{0,4}\\"([a-zA-Z][a-zA-Z0-9_-]{2,39})\\"[ \t]{0,4}:[ \t]{0,4}\\"$`)
	call := regexp.MustCompile(`(?i)^javascript:(?:alert|prompt|confirm|eval|fetch|window\.open|document\.write)\((?:'[a-z0-9_. -]{1,64}'|[0-9]{1,64}|[a-z_][a-z0-9_]{0,63})\);?`)
	read := contractLayoutReader(f, false, true)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 512 || bytes.IndexFunc(b, func(r rune) bool { return r >= 128 }) >= 0 {
			return
		}
		i := bytes.IndexByte(b, ':')
		if i < 0 {
			return
		}
		i += 1 + bytes.IndexByte(b[i+1:], '"')
		i++
		read(t, b, func(l contractLayout) {
			lo, hi, escaped, isLink, got := l.facts.linkMember(i)
			if lo < hi && (lo < 0 || hi > len(b) || isLink != independentKey(string(b[lo:hi])).link()) {
				t.Fatalf("bad link identity or span %d..%d", lo, hi)
			}
			m := left.FindSubmatchIndex(b[:i])
			if i >= 2 && b[i-2] == '\\' {
				m = nested.FindSubmatchIndex(b[:i])
			}
			if (lo < hi && isLink) != (m != nil && independentKey(string(b[m[2]:m[3]])).link()) ||
				m != nil && (lo != m[2] || hi != m[3] || escaped != (b[i-2] == '\\')) {
				t.Errorf("member boundaries %d %d want %v", lo, hi, m)
			}

			c := call.FindIndex(b[i:])
			if got == 0 && c != nil || got != 0 && (c == nil || i+c[1] != got) {
				t.Errorf("call end %d want %v", got, c)
			}
		})
	})
}
