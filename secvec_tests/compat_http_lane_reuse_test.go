//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/featureplan"
)

func laneParityCheck(t *testing.T) func([]byte, int, string) {
	t.Helper()
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var shared, independent secvec.HTTPRegionWorkspace
	t.Cleanup(func() { shared.Close(); independent.Close() })

	// A probe observes candidates before selection and disables reuse.
	if err = independent.SetSelectionProbe(&secvec.HTTPSelectionProbe{Selection: ragel.RegionSelection{MaxK: 8}, Visit: func(secvec.HTTPSelectionSample) {}}); err != nil {
		t.Fatal(err)
	}
	return func(raw []byte, n int, s string) {
		t.Helper()
		got, tr, sp, err := d.DetectSpanTraceInto(raw, cfg, nil, &shared, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		want, tr2, sp2, err := d.DetectSpanTraceInto(raw, cfg, nil, &independent, nil, nil)
		if err != nil || !reflect.DeepEqual(got, want) || !reflect.DeepEqual(tr, tr2) || !reflect.DeepEqual(sp, sp2) {
			t.Fatalf("fields=%d value=%.80q trace or evidence diverged: %v", n, s, err)
		}
		a, err := secvec.EmbedHTTPMultiInto(raw, cfg, &shared)
		if err != nil {
			t.Fatal(err)
		}
		z, err := secvec.EmbedHTTPMultiInto(raw, cfg, &independent)
		if err != nil || !reflect.DeepEqual(a, z) {
			t.Fatalf("fields=%d value=%.80q embedding changed: %v", n, s, err)
		}
		if j, pending := shared.PendingField(); pending {
			t.Fatalf("field %d still pending", j)
		}
	}
}

func TestSharedLaneRetainsEveryOccurrence(t *testing.T) {
	check := laneParityCheck(t)
	for _, n := range []int{2, 7, 8, 9, 15, 16, 17, 32, 35, 47, 128, 255, 256, 257, 265, 513} {
		for _, s := range []string{
			"v1.0", "%2B", "/", "red%20blue%20green", "abc%2520def%2526a",
			"daily%00calendar", "day%80%81week%82%83", "Z3JlZW4gYmFza2V0IGxpc3Q=",
			strings.Repeat("z", 63) + ".", strings.Repeat("blue%20item", 16),
		} {
			var b strings.Builder
			b.WriteString("GET /shop?")
			for j := 0; j < n; j++ {
				if j > 0 {
					b.WriteByte('&')
				}
				if n <= 35 && j%9 == 7 || n == 47 && j == 29 || n == 265 && j == 258 {
					b.WriteString("page=34&")
				}
				fmt.Fprintf(&b, "k%d=%s", j%5, s)
			}
			b.WriteString(" HTTP/1.1\r\nHost: example.invalid\r\n\r\n")
			check([]byte(b.String()), n, s)
		}
	}
}

func TestHTTPRecurringValues(t *testing.T) {
	check := laneParityCheck(t)
	// The first, middle and last byte and length of these spellings
	// coincide. Exercise the actual selected fields across the former
	// preview boundary with both adjacent and recurring values.
	for _, n := range []int{8, 15, 16, 24, 25, 48, 96} {
		for _, collision := range []string{"blue", "brue"} {
			var b strings.Builder
			b.WriteString("GET /labels?")
			for i := 0; i < n; i++ {
				if i != 0 {
					b.WriteByte('&')
				}
				label := fmt.Sprintf("item%02d", i)
				switch i {
				case 0, 1, 23, 25, 31, 40, 47, 89:
					label = "blue"
				case 4, 24, 27, 33, 45, 88:
					label = collision
				}
				fmt.Fprintf(&b, "field%d=group%%20%s%%20display", i, label)
			}
			b.WriteString(" HTTP/1.1\r\nHost: example.invalid\r\n\r\n")
			check([]byte(b.String()), n, collision)
		}
	}
}

func TestHTTPFieldGrammarWithRepeatedValues(t *testing.T) {
	check := laneParityCheck(t)
	const filter = "%5B%7B%22filter%22%3A%22color%22%7D%5D"
	for _, pos := range []int{0, 7, 8, 15, 30, 39} {
		for _, period := range []int{1, 3} {
			var cookies []string
			for i := 0; i < 40; i++ {
				value := []string{"red%20car", "blue+item", "wide%252Bfit"}[i%period]
				if i == pos || i == pos+1 {
					value = filter
				}
				cookies = append(cookies, fmt.Sprintf("k%d=%s", i, value))
			}
			req := "GET / HTTP/1.1\r\nHost: example.invalid\r\nCookie: " + strings.Join(cookies, "; ") + "\r\n\r\n"
			check([]byte(req), len(cookies), filter)
		}
	}
}

func TestHTTPInterleavedEqualValues(t *testing.T) {
	check := laneParityCheck(t)
	// The same raw field may occupy a query, a cookie and a form slot.
	// Change the name and its peers while moving it through every lane.
	for _, n := range []int{7, 8, 9, 24, 39, 73} {
		for _, values := range [][3]string{
			{"blue.tag", "blue.tog", "blue%2Etag"},
			{"a=b+c%2Bd", "a=b%20c%2Bd", "a=b%2Bc%2Bd"},
			{"weekly%00report", "%2541", "weekly%80report"},
			{"Z3JlZW4gYmFza2V0IGxpc3Q=", "note%20one", "note%20two"},
			{strings.Repeat("blue%20", 20), "id.00017", "id.00018"},
		} {
			var fields []string
			for i := 0; i < n; i++ {
				v := values[i%len(values)]
				switch i % 13 {
				case 3:
					v = "17"
				case 5:
					v = values[(i-1)%len(values)]
				}
				fields = append(fields, fmt.Sprintf("k%d=%s", i%7, v))
			}
			form := strings.Join(fields, "&")
			raw := fmt.Sprintf("POST /save?%s HTTP/1.1\r\nHost: example.invalid\r\nCookie: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s",
				form, strings.Join(fields, "; "), len(form), form)
			check([]byte(raw), 3*n, values[0])
		}
	}
}

func TestCookieLaneDetectionParity(t *testing.T) {
	check := laneParityCheck(t)
	for _, n := range []int{2, 7, 8, 9, 16, 65, 257} {
		for _, val := range []string{
			"%20", "x.y", "%252b", "/", "a+b", "界",
			"blue+green%20pink", "a=b+c&group=hello+world", "test%2520label%25",
			"part%00key%80end", "Z3JlZW4gYmFza2V0IGxpc3Q=",
			strings.Repeat("window%20", 16), strings.Repeat("x", 127) + ".",
		} {
			var b strings.Builder
			b.WriteString("GET /test?prefix=green%20filter HTTP/1.1\r\nHost: example.invalid\r\nCookie: ")
			for j := 0; j < n; j++ {
				if j != 0 {
					b.WriteString("; ")
				}
				if j == 17 {
					b.WriteString("page=7; ")
				}
				v := val
				if n == 65 && j%7 >= 3 {
					v = "alt%20value+two"
				}
				fmt.Fprintf(&b, "k%d=%s", j%3, v)
			}
			// The same prefix and length do not prove equality. Retain
			// the distinct final field, even across a full batch.
			b.WriteString("; last=" + val[:len(val)-1] + "!\r\n\r\n")
			check([]byte(b.String()), n, val)
		}
	}
	for _, length := range []int{expectedRegionDecodeLimit - 1, expectedRegionDecodeLimit, expectedRegionDecodeLimit + 1} {
		val := strings.Repeat("display%20", length/10+1)[:length]
		check([]byte("GET / HTTP/1.1\r\nHost: example.invalid\r\nCookie: a="+val+"; b="+val+"\r\n\r\n"), 2, val)
	}
}

// Keep the unique cases next to the favorable runs. All cases measure
// the full decision with the same number of fields and a warm workspace.
func BenchmarkHTTPCookieLanes(b *testing.B) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		b.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		b.Fatal(err)
	}
	const plain = "job-3429877239.feature-AB_431.site."
	const encoded = "%7B%22color%22%3A%22royal%20blue%22%2C%22sort%22%3A%22created%22%7D-"
	for _, tc := range []struct {
		name, prefix string
		run          int
	}{
		{"Unique", plain, 1}, {"Run4", plain, 4},
		{"EncodedUnique", encoded, 1}, {"EncodedRun3", encoded, 3},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var w secvec.HTTPRegionWorkspace
			defer w.Close()
			var reqs [256][]byte
			for i := range reqs {
				var buf strings.Builder
				buf.WriteString("GET /service HTTP/1.1\r\nHost: example.test\r\nCookie: ")
				for j := 0; j < 72; j++ {
					if j > 0 {
						buf.WriteString("; ")
					}
					fmt.Fprintf(&buf, "v%d=%s%04d-%03d", j, tc.prefix, i, j/tc.run)
				}
				buf.WriteString("\r\n\r\n")
				reqs[i] = []byte(buf.String())
				r, err := d.DetectInto(reqs[i], cfg, nil, &w)
				wantBatched := 72
				if tc.prefix == plain {
					wantBatched = 0
				}
				if err != nil || r.Incomplete || r.Regions.Stats.InputFields < 72 || r.Regions.Stats.BatchedFields < wantBatched {
					b.Fatalf("warmup: err=%v incomplete=%v input=%d fields=%d", err, r.Incomplete, r.Regions.Stats.InputFields, r.Regions.Stats.BatchedFields)
				}
			}
			b.SetBytes(int64(len(reqs[0])))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r, err := d.DetectInto(reqs[i%len(reqs)], cfg, nil, &w)
				if err != nil || r.Incomplete {
					b.Fatalf("err=%v incomplete=%v", err, r.Incomplete)
				}
				regionBenchmarkHit = r.Alert
			}
		})
	}
}

func TestSharedPostScanMixedNames(t *testing.T) {
	check := laneParityCheck(t)
	names := []string{"blue", "green", "lang", "edition", "page", "key", "location", "resource", "target"}
	for _, s := range []string{"summer", "item=small", "hello%20world", "day%3Dmonday", "%7B%22page%22%3A1%7D", "/assets/images/sky.png", "[1,2,3]", "Q2hhcHRlcjE="} {
		for _, n := range []int{3, 19, 41} {
			q, c := make([]string, n), make([]string, n)
			for i := range q {
				q[i] = names[i%len(names)] + fmt.Sprint(i) + "=" + s
				c[i] = q[i]
			}
			q[n-1] = "target=" + s
			check([]byte("GET /?"+strings.Join(q, "&")+" HTTP/1.1\r\nHost: example.invalid\r\n\r\n"), n, s)
			check([]byte("GET / HTTP/1.1\r\nHost: example.invalid\r\nCookie: "+strings.Join(c, "; ")+"\r\n\r\n"), n, s)
		}
	}
}

func TestSharedDestinationKeepsPeerRanks(t *testing.T) {
	status := new(secvec.HTTPRegionWorkspace).ReuseStatus()
	if featureplan.Eager || status.MemoEnabled || status.SharingEnabled {
		t.Skip("requires sparse lane admission")
	}
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var shared, probe secvec.HTTPRegionWorkspace
	defer shared.Close()
	defer probe.Close()
	if err = probe.SetSelectionProbe(&secvec.HTTPSelectionProbe{
		Selection: ragel.RegionSelection{MaxK: 8}, Visit: func(secvec.HTTPSelectionSample) {},
	}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{2, 4, 9, 35} {
		for _, role := range []string{"target", "out", "label"} {
			fields := make([]string, n)
			for j := range fields {
				fields[j] = fmt.Sprintf("note%d=daily%%20report", j)
			}
			fields[n-1] = role + "=daily%20report"
			form := strings.Join(fields, "&")
			for _, msg := range []string{
				"GET /?" + form + " HTTP/1.1\r\nHost: example.invalid\r\n\r\n",
				fmt.Sprintf("POST / HTTP/1.1\r\nHost: example.invalid\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(form), form),
			} {
				v := []byte(msg)
				a, q, err := d.ShadowInto(v, cfg, nil, &shared, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
				if err != nil {
					t.Fatal(err)
				}
				b, q2, err := d.ShadowInto(v, cfg, nil, &probe, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
				if err != nil || !reflect.DeepEqual(a, b) || !reflect.DeepEqual(q, q2) {
					t.Fatalf("independent selection changed a result for %d fields ending in %s: %v", n, role, err)
				}
				want := 2
				if role == "label" {
					want = 0
				}
				if len(a.Regions.Fields) != want {
					t.Fatalf("%d fields ending in %s retained %d, want %d", n, role, len(a.Regions.Fields), want)
				}
			}
		}
	}
}
