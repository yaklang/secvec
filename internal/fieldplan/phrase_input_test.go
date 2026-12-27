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
