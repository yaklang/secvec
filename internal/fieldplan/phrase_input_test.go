package fieldplan

import "testing"

// The envelope, trimmed argument and whole-token classifier must agree
// on scope. No commands are run and the consumer never sees a byte slice.
func TestInputRolesAtEverySplit(t *testing.T) {
	for i, tc := range []struct {
		text     string
		complete bool
	}{
		{"cat /notes/day.txt", false}, {"cat /tmp/notes.txt", true},
		{"cat '/tmp/notes.txt' extra", false}, {"cat '/tmp/notes.txt'", true},
		{"cat /tmp/", false}, {"CAT /tmp/paper", false},
		{"source '/tmp/notes.txt'", true}, {"source notes.txt", false},
		{"sh -o posix", false}, {"sh -o posix -c 'hostname'", true},
		{"sh -o posix -c 'hostname' extra", false},
		{"sh -o label -c 'hostname'", false}, {"sh -c 'hostname", false},
		{"sh -c 'hostname\n'", false}, {"sh -c 'hostname\u0085'", false},
		{"sh -c 'hostname'\x00", false}, {"sh -c 'hostname'\t", false},
		{"source <(echo notebook)", false}, {"cat <(echo notebook)", true},
		{"cat <(echo notebook) after", false}, {"cat <(echo notebook", false},
		{"cat <(echo notebook.txt)   ", true},
	} {
		data := []byte(tc.text)
		for offset := 0; offset <= len(data); offset++ {
			r := OperandPhrases().Start()
			r.Feed(data[:offset], false)
			v := r.Feed(data[offset:], true)
			if v.Status != 0 || (v.Output&PhraseComplete != 0) != tc.complete {
				t.Fatalf("case %d split %d got %+v", i, offset, v)
			}
		}
	}
}

func TestToolScopeSplit(t *testing.T) {
	for i, tc := range []struct {
		value string
		ok    bool
	}{
		{"find /notes -name page.txt", false}, {"find /notes -name .env", true},
		{"find /notes -name .env extra", false}, {"find /notes -name", false},
		{"zip -T pages.zip", false}, {"zip -TT hostname -T pages.zip", true},
		{"zip -TT hostname -T -T pages.zip", false}, {"zip -T -TT hostname pages.zip", true},
		{"zip -T -TT hostname pages.txt", false}, {"zip -t -TT hostname pages.zip", false},
		{"sendmail -X notes.txt -t < news.eml", false},
		{"soffice --headless --convert-to txt --outdir /tmp https://example.invalid/pages.odt", true},
		{"soffice --headless --convert-to txt --outdir /tmp https://example.invalid/pages.txt", false},
		{"soffice --headless --headless --outdir /tmp https://example.invalid/pages.odt", false},
		{"sed -n '1e hostname' /notes", true}, {"sed -n '1e hostname' /notes extra", false},
		{"awk 'BEGIN {print title}' /notes", false},
	} {
		b := []byte(tc.value)
		for j := 0; j <= len(b); j++ {
			r := OperandPhrases().Start()
			r.Feed(b[:j], false)
			f := r.Feed(b[j:], true)
			if f.Status != 0 || (f.Output&PhraseComplete != 0) != tc.ok {
				t.Fatalf("item %d at %d got %+v", i, j, f)
			}
		}
	}
}
