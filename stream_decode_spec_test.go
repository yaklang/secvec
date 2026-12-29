package secvec

import (
	"bytes"
	"testing"

	"github.com/yaklang/minirehs/ragel"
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

	eng := getRulesEngine()
	opts := summaryStreamOptions(eng, 256)

	for _, engine := range []*ragel.Program{eng.prog, eng.prog.PureGoView()} {
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()

		// 1. Verify eyJ priority prefix is decoded alongside a longer Base64 run.
		jwtAndLong := []byte("tok=eyJhbGciOiJub25lIn0.e30.sig&body=bG9uZ2VyIHBheWxvYWQgdGV4dCAwMTIzNDU2Nzg5")
		if _, err := engine.ScanStream(jwtAndLong, 0, opts, sc); err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(sc.B64Bytes(), []byte(`"alg":"none"`)) {
			t.Fatalf("expected priority-prefix eyJ payload in TrackBase64, got %q", sc.B64Bytes())
		}
		if !bytes.Contains(sc.B64Bytes(), []byte("longer payload text 0123456789")) {
			t.Fatalf("expected longest Base64 run in TrackBase64, got %q", sc.B64Bytes())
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
			if _, err := engine.ScanStream([]byte(tc.in), 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			if string(sc.NormBytes()) != tc.want {
				t.Fatalf("decode(%q) = %q, want %q", tc.in, sc.NormBytes(), tc.want)
			}
			if sc.Stats.EvasionUnicodeHits == 0 {
				t.Fatalf("decode(%q): expected EvasionUnicodeHits > 0", tc.in)
			}
		}
	}

	// 3. End-to-end embedding check for %bg%qf traversal.
	v := EmbedPayload2xString("..%bg%qf..%bg%qfetc%bg%qfpasswd")
	if v[DimEvasionUnicodeSplit] <= 0 {
		t.Fatalf("expected DimEvasionUnicodeSplit > 0 for %%bg%%qf traversal, got %.3f", v[DimEvasionUnicodeSplit])
	}
}
