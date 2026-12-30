package secvec_tests

import (
	"bytes"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestStreamDecodeSpecWiring(t *testing.T) {
	pfx, ok := ragel.Base64PriorityPrefix()
	if !ok || pfx != [3]byte{'e', 'y', 'J'} {
		t.Fatalf("Base64PriorityPrefix() = (%q, %v), want (\"eyJ\", true)", pfx[:], ok)
	}
	aliases := ragel.PercentAliasTable()
	if len(aliases) != 4 {
		t.Fatalf("len(PercentAliasTable()) = %d, want 4", len(aliases))
	}

	for _, pure := range []bool{false, true} {
		reader, err := secvec.NewPayloadActionCheck(pure)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()

		// 1. Verify eyJ priority prefix is decoded alongside a longer Base64 run.
		jwtAndLong := []byte("tok=eyJhbGciOiJub25lIn0.e30.sig&body=bG9uZ2VyIHBheWxvYWQgdGV4dCAwMTIzNDU2Nzg5")
		sc := readActionTracks(t, reader, jwtAndLong)
		if !bytes.Contains(sc.views.Base64, []byte(`"alg":"none"`)) {
			t.Fatalf("expected priority-prefix eyJ payload in TrackBase64, got %q", sc.views.Base64)
		}
		if !bytes.Contains(sc.views.Base64, []byte("longer payload text 0123456789")) {
			t.Fatalf("expected longest Base64 run in TrackBase64, got %q", sc.views.Base64)
		}

		// 2. Verify all 4 caller-registered percent-pair aliases decode identically.
		for _, tc := range []struct {
			in   string
			want string
		}{
			{"..%bg%qfetc%bg%qfpasswd", "../etc/passwd"},
			{"..%c0%qfetc%c0%9vpasswd", "../etc/passwd"},
			{"..%c1%pcwindows%c1%pcsystem32", `..\windows\system32`},
		} {
			sc := readActionTracks(t, reader, []byte(tc.in))
			if string(sc.views.Normalized) != tc.want {
				t.Fatalf("decode(%q) = %q, want %q", tc.in, sc.views.Normalized, tc.want)
			}
			if sc.stats.EvasionUnicodeHits == 0 {
				t.Fatalf("decode(%q): expected EvasionUnicodeHits > 0", tc.in)
			}
		}
	}

	// 3. End-to-end embedding check for %bg%qf traversal.
	v := secvec.EmbedPayload2xString("..%bg%qf..%bg%qfetc%bg%qfpasswd")
	if v[secvec.DimEvasionUnicodeSplit] <= 0 {
		t.Fatalf("expected DimEvasionUnicodeSplit > 0 for %%bg%%qf traversal, got %.3f", v[secvec.DimEvasionUnicodeSplit])
	}
}
