package secvec

import (
	"testing"
)

func TestIslandLexemeClasses(t *testing.T) {
	for _, tc := range []struct {
		token string
		class uint8
		event bool
	}{
		{"query", ecGraphQLKw, false}, {"Query", ecWord, false},
		{"Object", ecProtoKw, false}, {"object", ecWord, false},
		{"Class", ecProtoKw, false}, {"sElecT", ecSQLStrongKw, false},
		{"ONFOCUS", ecShellHeadKw, true}, {"onfocus2", ecWord, false},
		{"one", ecWord, false}, {"select_image_001", ecWord, false},
		{"query_with_a_long_common_prefix", ecWord, false},
	} {
		s := islandWords.Start()
		for i := 0; i < len(tc.token); i++ {
			if !islandWords.Step(&s, tc.token[i]) {
				t.Fatal(tc.token)
			}
		}
		mask, h := islandWords.Result(s)
		end, m, h2 := islandWords.Prefix([]byte(tc.token + ".jpg"))
		class, event := islandActivation.WordClass(mask)
		if m != mask || h != h2 || end != len(tc.token) || class != tc.class || event != tc.event {
			t.Errorf("%s: class %d event %t length %d", tc.token, class, event, end)
		}
	}
}
