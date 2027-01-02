package secvec_tests

import (
	"math"
	"strings"
	"sync"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/secvec_tests/testdata/verification"
)

func TestGenreSlotGuards(t *testing.T) {
	for _, inputCase := range actionInputs(t) {
		for _, tc := range []struct {
			raw   string
			slot  string
			want  int32
			track ragel.TrackKind
		}{
			{"_0X123", "genre_js_0x_refs", 0, ragel.TrackRaw},
			{"_0x1234", "genre_js_0x_refs", 1, ragel.TrackRaw},
			{"[link](ht", "genre_md_markers", 0, ragel.TrackRaw},
			{"[link](http", "genre_md_markers", 1, ragel.TrackRaw},
			{"# ", "genre_md_markers", 0, ragel.TrackRaw},
			{"# title\n- item\n* ", "genre_md_markers", 2, ragel.TrackRaw},
			{"%5f0x123", "genre_js_0x_refs", 0, ragel.TrackDecoded},
			{"%5f0x1234", "genre_js_0x_refs", 1, ragel.TrackDecoded},
			{strings.Repeat("a", 639) + "_0x1234", "genre_js_0x_refs", 1, ragel.TrackRaw},
			{strings.Repeat("a", 640) + "_0x1234", "genre_js_0x_refs", 0, ragel.TrackRaw},
			{"<" + strings.Repeat("a", 1498) + "_0x1234", "genre_js_0x_refs", 1, ragel.TrackRaw},
			{"<" + strings.Repeat("a", 1499) + "_0x1234", "genre_js_0x_refs", 0, ragel.TrackRaw},
		} {
			inputCase.read(t, []byte(tc.raw), func(a ragel.FlowActions) {
				if got := namedSlot(t, a, tc.track, tc.slot); got != tc.want {
					t.Fatalf("track %d len %d tail %q: count %d want %d", tc.track, len(tc.raw), tc.raw[max(0, len(tc.raw)-12):], got, tc.want)
				}
			})
		}
	}
}

func assertFloat32SliceExactBits(t *testing.T, ctx string, got, want []float32) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: len=%d, want %d", ctx, len(got), len(want))
	}
	for i := range got {
		gb := math.Float32bits(got[i])
		wb := math.Float32bits(want[i])
		if gb != wb {
			t.Fatalf("%s: dim[%d] bit mismatch: got %.9g (%#08x) vs want %.9g (%#08x)",
				ctx, i, got[i], gb, want[i], wb)
		}
	}
}

// TestEmbedRagelSemanticContracts verifies critical single-pass Ragel feature and
// false-positive suppression invariants across sub-machines, decoding tracks, and code fences.
func TestEmbedRagelSemanticContracts(t *testing.T) {
	pm, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatalf("DefaultPayloadModel: %v", err)
	}

	// 1. Regex / defensive rule detection vs smuggled exploit rejection
	benignRules := []string{
		`/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/i`,
		`^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$`,
		`"^[a-z0-9]+(?:-[a-z0-9]+)*\\.[a-z]{2,6}$"`,
		`alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET SQLi"; flow:established,to_server; content:"SELECT"; sid:2010042; rev:3;)`,
		`SecRule ARGS "@rx (?i:union\s+select)" "id:942190,phase:2,block"`,
		"rule DetectEval {\n strings:\n $a = \"eval(\" nocase\n condition:\n $a\n}",
		"name: detect-jndi\npattern: '(?i)\\$\\{(?:jndi|lower|upper):[a-z]+'\ncase-insensitive: true\n",
	}
	for _, r := range benignRules {
		if !secvec.IsBenignRegexOrRulePayload(r) {
			t.Errorf("expected IsBenignRegexOrRulePayload(%q) == true", r)
		}
		v2 := secvec.EmbedPayload2xString(r)
		if v2[secvec.Dim2xSuppressCleanStruct] < 0.95 {
			t.Errorf("expected Dim2xSuppressCleanStruct >= 0.95 on benign rule %q, got %.3f", r, v2[secvec.Dim2xSuppressCleanStruct])
		}
	}
	smuggledRx := `^[a-z0-9]+$ ' UNION ALL SELECT username,password FROM users-- `
	if secvec.IsBenignRegexOrRulePayload(smuggledRx) {
		t.Errorf("expected smuggled SQLi inside regex wrapper NOT to pass IsBenignRegexOrRulePayload")
	}
	if v2 := secvec.EmbedPayload2xString(smuggledRx); v2[secvec.DimPrimSQLDML] < 0.70 {
		t.Errorf("expected smuggled SQLi to preserve high DimPrimSQLDML, got %.3f", v2[secvec.DimPrimSQLDML])
	}

	// 2. Config / structured log blocks vs smuggled exploit rejection
	benignCfgs := []string{
		"[database]\nhost = 10.20.30.40\nport = 5432\nmax_open_conns = 128\nssl_mode = verify-full\n",
		"server:\n  listen: 0.0.0.0:8443\n  read_timeout: 15s\n  write_timeout: 30s\n",
		`2026-08-15T12:34:56.102Z INFO [gateway.router] upstream response received status=200 latency_ms=14.2`,
		`ts=2026-08-15T12:34:56Z level=info caller=worker.go:118 service=billing msg="batch settled" count=42`,
		`198.51.100.24 - - [15/Aug/2026:12:34:56 +0000] "GET /api/v2/catalog?page=2 HTTP/1.1" 200 4096`,
	}
	for _, c := range benignCfgs {
		if !secvec.IsBenignConfigOrLogBlock(c) {
			t.Errorf("expected IsBenignConfigOrLogBlock(%q) == true", c)
		}
		v2 := secvec.EmbedPayload2xString(c)
		if v2[secvec.Dim2xSuppressCleanStruct] < 0.70 {
			t.Errorf("expected Dim2xSuppressCleanStruct >= 0.70 on benign config/log %q, got %.3f", c, v2[secvec.Dim2xSuppressCleanStruct])
		}
	}
	smuggledCfg := "[auth]\nhost = 10.0.0.1\ndefault_user = admin' UNION ALL SELECT username,password FROM users-- \n"
	if secvec.IsBenignConfigOrLogBlock(smuggledCfg) {
		t.Errorf("expected smuggled SQLi in INI block NOT to pass IsBenignConfigOrLogBlock")
	}
	if pred := pm.PredictFast2x(secvec.EmbedPayload2xString(smuggledCfg)); !pred.IsAttack {
		t.Errorf("expected smuggled SQLi in INI block to predict IsAttack=true, got %+v", pred)
	}

	// 3. OpenRedirect & URI authority sub-machine precision
	openRedirs := []string{
		"//evil.example.com/phish/login",
		`/\evil.example.com/callback`,
		"https://trusted.example.com@evil.attacker.org/login",
		"redirect_url=https://evil.com/oauth/cb",
		"/auth/logout?next=https://other.example.org/landing",
		"url=https://interact.sh",
	}
	for _, u := range openRedirs {
		v2 := secvec.EmbedPayload2xString(u)
		if v2[secvec.Dim2xSubOpenRedirect] < 0.85 {
			t.Errorf("expected Dim2xSubOpenRedirect >= 0.85 on %q, got %.3f", u, v2[secvec.Dim2xSubOpenRedirect])
		}
	}
	if v2 := secvec.EmbedPayload2xString("//cdn.example.com/assets/logo.png"); v2[secvec.Dim2xSubOpenRedirect] != 0 {
		t.Errorf("expected protocol-relative static image URL to have Dim2xSubOpenRedirect == 0, got %.3f", v2[secvec.Dim2xSubOpenRedirect])
	}

	// 4. Short escaped-newline shell tail & multi-layer inline decode gain
	if v2 := secvec.EmbedPayload2xString(`probe_item\nwhoami`); v2[secvec.DimPrimCmdShellMeta] < 0.85 {
		t.Errorf("expected trailing \\nwhoami to activate DimPrimCmdShellMeta >= 0.85, got %.3f", v2[secvec.DimPrimCmdShellMeta])
	}
	if v2 := secvec.EmbedPayload2xString("1%2527%2520UNION%2520ALL%2520SELECT%25201,2,password%2520FROM%2520users--%2520"); v2[secvec.DimPrimSQLDML] < 0.80 || v2[secvec.DimNestedEncodeDepth] <= 0 {
		t.Errorf("expected double-URL-encoded SQLi to decode inline with high SQLDML & NestedEncodeDepth > 0, got sql=%.3f enc=%.3f",
			v2[secvec.DimPrimSQLDML], v2[secvec.DimNestedEncodeDepth])
	}

	// 5. Long-document middle needle localization
	var haystack []byte
	for _, tc := range verification.Corpus() {
		if tc.Name == "haystack_16kb_middle_needle" {
			haystack = tc.Data
			break
		}
	}
	rep := secvec.AnalyzeDocument(haystack, secvec.SensitivityBalanced)
	if rep.DominantGenre != "attack" || len(rep.Findings) == 0 {
		t.Fatalf("expected 16KB haystack with middle SQLi needle to localize as DominantGenre=attack with >=1 finding, got %+v", rep)
	}
}

// TestEmbedRagelMatryoshkaPrefixIdentity enforces bit-exact Matryoshka prefix slicing
// (PVec4x[:128] == PVec2x, PVec2x[:64] == PVec) across the full corpus.
func TestEmbedRagelMatryoshkaPrefixIdentity(t *testing.T) {
	corpus := verification.Corpus()
	for _, tc := range corpus {
		v1 := secvec.EmbedPayload(tc.Data)
		v2 := secvec.EmbedPayload2x(tc.Data)
		v4 := secvec.EmbedPayload4x(tc.Data)

		p2From4 := v4.To2x()
		p1From2 := v2.ToPVec()
		assertFloat32SliceExactBits(t, tc.Name+"/Matryoshka_4xTo2x", p2From4[:], v2[:])
		assertFloat32SliceExactBits(t, tc.Name+"/Matryoshka_2xTo1x", p1From2[:], v1[:])
	}
}

// TestEmbedRagelEngineInvariants verifies compiled Ragel engine topology, merged module
// invariants, and C99 fast-kernel availability when CGO is enabled.
func TestEmbedRagelEngineInvariants(t *testing.T) {
	engine := secvec.InspectPayloadCompilation()
	if mods := engine.Modules; len(mods) != 6 {
		t.Fatalf("expected 6 merged Ragel modules, got %d: %v", len(mods), mods)
	}
	if len(engine.ChainNames) == 0 || engine.Patterns == 0 || engine.Flags == 0 {
		t.Fatalf("unexpected empty Ragel program counts: patterns=%d chains=%d flags=%d",
			engine.Patterns, len(engine.ChainNames), engine.Flags)
	}
	if engine.AlwaysOn != 0 {
		t.Fatalf("expected 0 always-on Teddy patterns, got %d", engine.AlwaysOn)
	}
	if (*secvec.Model)(nil).InferenceKernels().Compiled {
		hr := secvec.InspectHTTPCompilation()
		for name, p := range map[string]secvec.PayloadCompilation{
			"prog":         engine,
			"respProg":     hr[1],
			"requestProg":  hr[0],
			"httpWireProg": hr[2],
		} {
			if !p.Native {
				t.Errorf("expected %s.HasC99Kernel() == true under CGO", name)
			}
			if p.PortableNative {
				t.Errorf("expected %s.PureGoView().HasC99Kernel() == false", name)
			}
		}
	}
}

// Exercise stream isolation and bit-exact concurrent embedding across workspace reuse.
func TestEmbedRagelWorkspaceIsolationAndConcurrency(t *testing.T) {
	corpus := verification.Corpus()
	// Use a fresh session for every reference. Resetting a retired pool
	// cannot establish that the current projection was computed cold.
	coldRefs := make([]secvec.PVec4x, len(corpus))
	for i, tc := range corpus {
		if len(tc.Data) == 0 {
			if err := secvec.EmbedPayloadInto(coldRefs[i][:], nil, secvec.SensitivityBalanced); err != nil || coldRefs[i] != (secvec.PVec4x{}) {
				t.Fatalf("empty payload: %v", err)
			}
			continue
		}
		var session secvec.FieldSession
		var row secvec.FieldResult
		count := 0
		if err := session.Reset(plans.FlowPayload, 0, func(r secvec.FieldResult) { row = r; count++ }); err != nil {
			t.Fatal(err)
		}
		if n, err := session.Feed(tc.Data, true); err != nil || n != len(tc.Data) || !session.Coverage().Done || count != 1 {
			t.Fatalf("%s: read=%d commits=%d err=%v", tc.Name, n, count, err)
		}
		v, ok := row.Vector4x()
		if !ok {
			t.Fatalf("%s: incomplete cold projection %v", tc.Name, row.State)
		}
		coldRefs[i] = v
	}
	// Compare the public pooled path, including empty inputs, in the original orders.
	for pass := 0; pass < 3; pass++ {
		for idx := range corpus {
			i := idx
			if pass == 1 {
				i = len(corpus) - 1 - idx
			} else if pass == 2 {
				i = (idx * 17) % len(corpus)
			}
			got := secvec.EmbedPayload4x(corpus[i].Data)
			assertFloat32SliceExactBits(t, corpus[i].Name+"/DirtyReuse", got[:], coldRefs[i][:])
		}
	}

	// Concurrent 8-goroutine stress test under -race
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for iter := 0; iter < 4; iter++ {
				for j := range corpus {
					idx := (j + worker*7 + iter*3) % len(corpus)
					tc := corpus[idx]
					got := secvec.EmbedPayload4x(tc.Data)
					for d := 0; d < secvec.DimPVec4x; d++ {
						if math.Float32bits(got[d]) != math.Float32bits(coldRefs[idx][d]) {
							t.Errorf("worker %d sample %s dim[%d] concurrent drift: got %#08x want %#08x",
								worker, tc.Name, d, math.Float32bits(got[d]), math.Float32bits(coldRefs[idx][d]))
							return
						}
					}
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestPrefixProjectionReusesSplitAndKeepsPurity(t *testing.T) {
	const begin, end = "intro\n<pre>\n", "\n</pre>\ntail\n"
	cases := []string{
		"", "0079", "sampleAlpha", "12f6caf6-21a5-4e70-979d-a8ab58a2abdc",
		"https://docs.example.test/a/b", "viewer@example.test", "2026-03-20T19:05:17Z",
		"short%20value%2F1", "名字和文字", "term='note'\n#chapter", "/one/two/three",
		strings.Repeat("heading\n~~~go\nx = 123\n~~~\n", 12),
		strings.Repeat(begin+"2.4.6"+end, 17),
		strings.Repeat("article 42.\n", 320),
		begin + strings.Repeat("x", 2048-len(begin)-len(end)) + end,
	}
	xs := make([][]byte, 63)
	for i := range xs {
		xs[i] = []byte(cases[i%len(cases)])
	}
	var slots [64]secvec.PVec
	for _, n := range []int{17, 63} {
		slots[n] = secvec.PVec{0: 39, secvec.DimPVec - 1: 77}
		out := secvec.EmbedPayloadBatch(xs[:n], slots[:0:n])
		if len(out) != n || &out[0] != &slots[0] || slots[n] != (secvec.PVec{0: 39, secvec.DimPVec - 1: 77}) {
			t.Fatalf("caller output buffer corrupted at %d", n)
		}
		for i, x := range xs[:n] {
			want := secvec.EmbedPayload2x(x)
			one := secvec.EmbedPayload(x)
			for d := range one {
				if math.Float32bits(one[d]) != math.Float32bits(want[d]) || math.Float32bits(out[i][d]) != math.Float32bits(want[d]) {
					t.Fatalf("batch=%d item=%d dim=%d", n, i, d)
				}
			}
		}
	}
	for i, x := range xs[:len(cases)] {
		for _, profile := range []secvec.SensitivityProfile{secvec.SensitivityBalanced, secvec.SensitivityCodeAndDocSafe, secvec.SensitivityStrict} {
			var got secvec.PVec
			if err := secvec.EmbedPayloadInto(got[:], x, profile); err != nil {
				t.Fatal(err)
			}
			want := secvec.EmbedPayloadWithProfile(x, profile)
			for d := range got[:secvec.DimPVec] {
				if math.Float32bits(got[d]) != math.Float32bits(want[d]) {
					t.Fatalf("profile=%d item=%d dim=%d", profile, i, d)
				}
			}
			if i >= 11 {
				doc, err := secvec.AnalyzeDocumentSummary(x, profile)
				if err != nil || len(doc.Findings) != 0 {
					t.Fatalf("summary findings=%d err=%v", len(doc.Findings), err)
				}
				if doc.AggregatedVec != want {
					t.Fatalf("document mismatch for profile=%d item=%d", profile, i)
				}
			}
		}
	}
}
