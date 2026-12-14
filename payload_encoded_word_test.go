package secvec

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestEncodedWord(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{url.QueryEscape("春天"), true},
		{url.QueryEscape("naïve café"), true},
		{url.QueryEscape("книга"), true},
		{url.QueryEscape("## Museum Hours"), true},
		{url.PathEscape("### Weekly Notes"), true},
		{url.QueryEscape("## no # label"), false},
		{url.QueryEscape("####### Excess"), false},
		{url.QueryEscape("##\nNew line"), false},
		{url.QueryEscape("## Heading ${entry}"), false},
		{url.QueryEscape("##  "), false},
		{url.QueryEscape("prefix ## Heading"), false},
		{url.QueryEscape(url.QueryEscape("语言")), true},
		{`\u5b57\u6bb5`, true},
		{`\u0041\u6bb5`, false},
		{`\u5b57\u6bb5\`, false},
		{`\u5b57\u6bb5x`, false},
		{`\u01000\0000`, false}, // invalid after first word, same total length
		{`\u6bb5\u002f`, false},
		{`\u5b57\ud800`, false},
		{`\u5b57\u202e`, false},
		{`\u5b57\u6bb5\u003c`, false},
		{url.QueryEscape("文字 👋"), false},
		{url.QueryEscape("文字。"), false},
		{url.QueryEscape("文字\u200b"), false},
		{url.QueryEscape("文字\u202e"), false},
		{url.QueryEscape("文字\x00"), false},
		{url.QueryEscape("文字\n下一行"), false},
		{url.QueryEscape("文字/字段"), false},
		{url.QueryEscape(url.QueryEscape(url.QueryEscape("文字"))), false},
		{url.QueryEscape("文字") + "%25E6%2596%2587", false},
		{url.QueryEscape("文字") + "%41", false},
		{url.QueryEscape("文字") + "|head|section", false},
		{url.QueryEscape("文字") + "%FF", false},
		{"%E6%96", false}, {"%ED%A0%80", false}, {"%C0%AF", false},
		{"title+description", false}, {"plain%20word", false},
	} {
		s := newPayloadStream([]byte(tc.value))
		if !s.next() {
			s.close()
			t.Fatal(tc.value)
		}
		got := s.pre.active == 0 && s.encodedWord(ClassOpenRedirect)
		if got != tc.want {
			t.Errorf("%q: got %v, want %v", tc.value, got, tc.want)
		}
		if s.encodedWord(ClassPromptInjection) {
			t.Fatal("reinterpreted intent")
		}
		s.sum.hardExploit = true
		if s.encodedWord(ClassOpenRedirect) {
			t.Fatal("dropped an independent signal")
		}
		s.close()
	}
}

func FuzzEncodedWord(f *testing.F) {
	for _, v := range []string{`\u6771\u4eac`, `\u0041\u4eac`, url.QueryEscape("冬季"), url.QueryEscape(url.QueryEscape("요리")), url.QueryEscape("東京 東京"), "", "%80", "%00%60", "%e4%ba%ba%20"} {
		f.Add(v)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) == 0 || len(raw) > 192 {
			return
		}
		s := newPayloadStream([]byte(raw))
		defer s.close()
		if !s.next() || s.pre.active != 0 || !s.encodedWord(ClassOpenRedirect) {
			return
		}
		var text string
		if strings.HasPrefix(raw, `\u`) {
			if err := json.Unmarshal([]byte(`"`+raw+`"`), &text); err != nil {
				t.Fatal(err)
			}
		} else {
			text = raw
			for i := 0; i < s.ws.sc.Stats.NestedLayers; i++ {
				v, err := url.QueryUnescape(text)
				if err != nil {
					t.Fatal(err)
				}
				text = v
			}
		}
		if !utf8.ValidString(text) {
			t.Fatal("malformed word")
		}
		heading := strings.HasPrefix(text, "#")
		if heading {
			tail := strings.TrimLeft(text, "#")
			if len(text)-len(tail) > 6 || !strings.HasPrefix(tail, " ") || len(tail) < 3 {
				t.Fatal("invalid heading")
			}
			text = tail
		}
		letters := 0
		for _, c := range text {
			if c >= 128 {
				if !unicode.IsLetter(c) {
					t.Fatalf("non-letter U+%04X", c)
				}
				letters++
			} else if c != ' ' && !isASCIIAlphaByte(byte(c)) && !(c >= '0' && c <= '9') {
				t.Fatalf("unexpected U+%04X", c)
			}
		}
		if letters == 0 && !heading {
			t.Fatal("missing non-ASCII letter")
		}
	})
}
