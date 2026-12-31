//go:build minirehs_regions

package secvec

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Each result is detached during a single action delivery. Individual
// language witnesses are deliberately separate from the policy resolver.
// The tests never reconstruct a decision from dictionary hits.
type contractParameterViews struct {
	peeled, direct, maskedDirect, afterPeel, markup, maskedMarkup HTTPBehavior
	scopes                                                        [16]HTTPBehavior
	combined                                                      HTTPBehavior
}

const (
	checkMarkup = 1 << iota
	checkDirect
	checkPeeled
	checkMasked
)

func contractParameterColumn(t testing.TB) func([]byte) parameterFacts {
	t.Helper()
	p, err := parameterSubscription()
	if err != nil {
		t.Fatal(err)
	}
	sc, err := p.program.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sc.Close() })
	var sub ragel.ColumnSubscription
	return func(input []byte) parameterFacts {
		t.Helper()
		_, a, rd, err := p.reduce.ScanColumn(&sub, p.program, segmentLanguages(), input, 0, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, sc, 0)
		if err != nil {
			t.Fatal(err)
		}
		f, ok := p.capture(a, rd.Result())
		if !ok {
			t.Fatalf("unavailable input %d: actions=%d, relations=%d", len(input), a.Status(), rd.Result().Status)
		}
		return f
	}
}
func contractPolicyReader(t testing.TB) func([]byte) contractParameterViews {
	t.Helper()
	read := contractParameterColumn(t)
	return func(b []byte) (v contractParameterViews) {
		t.Helper()
		f := read(b)
		all := peelCue((1 << cueBitCount) - 1)
		cue := peelCue(f.cues[0])
		v.peeled, v.direct, v.maskedDirect = f.peeled(cue), f.direct(all), f.direct(cue)
		v.markup, v.maskedMarkup = f.markup(all), f.markup(cue)
		check := parameterPolicy{facts: f}
		check.selectChecks(false, false, true, false)
		v.afterPeel = check.selectChecks(false, true, false, false)
		for i := 1; i < len(v.scopes); i++ {
			v.scopes[i] = check.selectChecks(i&checkMarkup != 0, i&checkDirect != 0, i&checkPeeled != 0, i&checkMasked != 0)
		}
		v.combined = f.combined()
		return
	}
}
func contractParameterTracks(t testing.TB, opts ragel.StreamOptions) (*parameterPlan, *ragel.ClosedActions) {
	t.Helper()
	p, err := parameterSubscription()
	if err != nil {
		t.Fatal(err)
	}
	reader, err := p.program.NewClosedActions(opts, 1<<16, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := reader.Close(); e != nil {
			t.Error(e)
		}
	})
	return p, reader
}
func TestHTTPObfuscatedLiteralViews(t *testing.T) {
	_, e := declaredPayload()
	opts := ragel.StreamOptions{
		EnableInlineDecode: true, MaxDecodeBytes: 1024, EnableBase64Peek: true,
		CollectMorphology: true, SkipLegacyMaterialize: true,
		SkipSubMachines: 1<<e.subs.regexDef | 1<<e.subs.configLog,
	}
	reader := contractActions(t, false, opts)
	for _, literal := range immediatePeelLiterals() {
		word := strings.ToUpper(literal)
		// Force a fork inside the word so the decoded track needs its
		// prefix. The next ordinary lane must not inherit the flag.
		mid := len(word) / 2
		escaped := word[:mid] + fmt.Sprintf("%%%02X", word[mid]) + word[mid+1:]
		for _, tc := range []struct {
			text  string
			track ragel.TrackKind
			want  bool
		}{
			{word, ragel.TrackRaw, true},
			{escaped, ragel.TrackDecoded, true},
			{"catalogue", ragel.TrackRaw, false},
		} {
			contractTracks(t, reader, []byte(tc.text), func(a ragel.FlowActions, norm []byte) {
				facts := a.Results()
				if !facts.Available(tc.track) {
					t.Fatalf("unavailable track %v for %q", tc.track, tc.text)
				}
				// A percent escape may complete an HTML entity. The decoded
				// verifier then sees the replacement, not the entity name.
				if tc.track == ragel.TrackDecoded && strings.HasPrefix(word, "&") && strings.HasSuffix(word, ";") &&
					len(norm) == 1 {
					tc.want = false
				}
				if got := facts.Flag(tc.track, e.flags.httpExecutable); got != tc.want {
					t.Fatalf("%q track %v cue = %v, want %v, normalized %q", tc.text, tc.track, got, tc.want, norm)
				}
			})
		}
	}
}

func TestHTTPObfuscatedMarkupScope(t *testing.T) {
	read := contractPolicyReader(t)
	for _, tc := range []struct {
		value  string
		active bool
	}{
		{`<body onload="document.prepare();"></body>`, false},
		{`<button onclick="document.getElementById('title').focus()">`, false},
		{`<a onclick="window.open(this.href,'tab','location=no');return false">`, false},
		{`"https://example.invalid/search?location=Paris (city)&count=1"`, false},
		{`<a onclick="toggle()" title="alert(1)">`, false},
		{`<a onclick="log('alert(1)')">`, false},
		{`<div data-onload="alert(1)">`, false},
		{`<article><iframe src="https://media.example.invalid/" class="preview"></iframe></article>`, false},
		{`<script type="application/json">{"label":"prompt("}</script>`, false},
		{`<button onclick="alert(1)">`, true},
		{`<body onload="log('label');confirm(1)">`, true},
		{`<script>prompt('confirm')</script>`, true},
	} {
		b := []byte(tc.value)
		facts := read(b)
		for i, got := range [...]HTTPBehavior{facts.scopes[checkMarkup|checkMasked], facts.scopes[checkMarkup], facts.peeled} {
			if (got == HTTPBehaviorActiveMarkup) != tc.active {
				t.Errorf("view %d: %q behavior=%d", i, tc.value, got)
			}
		}
	}
}

func TestHTTPObfuscatedTokenScope(t *testing.T) {
	read := contractPolicyReader(t)
	for _, b := range []string{
		"SELECT * FROM (SELECT 1 AS n UNION ALL SELECT 2 AS n)",
		"status_1;whoami_today", "/docs/search?a=1&b=sort `id`",
		`code=example (&(note))(fragment)`, `{"text":"unit$lt: example"}`,
	} {
		facts := read([]byte(b))
		if h := facts.peeled; h != 0 {
			t.Errorf("%q behavior=%d", b, h)
		}
		if h := facts.scopes[checkDirect]; h != 0 {
			t.Errorf("%q direct=%d", b, h)
		}
	}
}

func TestHTTPObfuscatedPathCandidate(t *testing.T) {
	for _, s := range []string{"alpha report", "topic中文 label", "Read / write example."} {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding} {
			token := enc.EncodeToString([]byte(s))
			v := plans.RequestPath().Segment([]byte(token))
			if !v.EncodedText {
				t.Errorf("text segment %q missed", token)
			}
		}
	}
	for _, s := range []string{"userProfileEntry", base64.StdEncoding.EncodeToString([]byte("abc\xff\x00abcde")), "alphaProfile===="} {
		v := plans.RequestPath().Segment([]byte(s))
		if v.EncodedText {
			t.Errorf("binary or malformed route %q admitted", s)
		}
	}
}

func TestHTTPObfuscatedSearchScope(t *testing.T) {
	read := contractParameterColumn(t)
	search := func(b []byte) bool { return read(b).search() }
	for _, q := range []string{
		"https://search.example.invalid/search?q=term&next=中文",
		"https://search.example.invalid/search?q=中文&other=select text from logs",
		"https://search.example.invalid/search?q=中文&q=duplicate",
	} {
		if search([]byte(q)) {
			t.Errorf("unbound query %q", q)
		}
	}
	if !search([]byte("https://search.example.invalid/search?q=site:docs.example.invalid union select 中文&lang=zh")) {
		t.Error("bounded search query missed")
	}
}

// A candidate index can overestimate the work but may never veto an
// applicable verifier. Check case folding, offsets and short delimiters
// against the same exact recognizers with every candidate enabled.
func TestHTTPObfuscatedCueParity(t *testing.T) {
	read := contractParameterColumn(t)
	for _, s := range []string{
		"/etc/shadow", `..\..\`, "https://example.invalid/docs/entry",
		"news and events", "price or delivery", "q=note=onload=alert(1)",
		"<iframe src='https://example.invalid/'></iframe>", "<svg>example</svg>",
		"top['alert'](1)", `"/onload="confirm(1)`, "onload=eval(",
		"update(&amp;)", "(&(|(name=x))(key=y))", "field=&#00",
		"7 or 1=1", "x UNION SELECT null", `{"name":{$lt:10,$gt:0}}`,
		"text\nquit\r", "1\nCapAbiLity FETCH flag", "x;whoami",
		"%{#context}", "{{17*23}}", "#{12*24}", "SELECT * FROM pg_catalog.test",
	} {
		for _, view := range []string{s, strings.ToUpper(s), strings.ToLower(s)} {
			for _, n := range []int{0, 1, 3, 8, 127} {
				b := []byte(strings.Repeat(" ", n) + view)
				facts := read(b)
				cues := peelCue(facts.cues[0])
				all := cues | ((1 << cueBitCount) - 1)
				px, dx, mx := facts.peeled(cues), facts.direct(cues), facts.markup(cues)
				py, dy, my := facts.peeled(all), facts.direct(all), facts.markup(all)
				if px != py || dx != dy || mx != my {
					t.Fatalf("%q offset %d gated %d/%d/%d forced %d/%d/%d", view, n, px, dx, mx, py, dy, my)
				}

			}
		}
	}
}

// A field containing a source fragment is different from a predicate at
// an object boundary. Check both the direct and the peeled verifier.
func TestHTTPObfuscatedDatabaseBinding(t *testing.T) {
	read := contractPolicyReader(t)
	for _, tc := range []struct {
		value  string
		active bool
	}{
		{`// Parse $where with a field: "string"`, false},
		{`query Get($where: Filter) { entries(where:$where) { id } }`, false},
		{`const expr = { $where: 'this.status === true', name: 'filter' };`, false},
		{`const expr = { $where: { title: 'notes' } };`, false},
		{`alert http any any -> any any (msg:"test"; content:"$where"; sid:23;)`, false},
		{`const filter = { dept: 'store' }; db.catalog.find(filter);`, false},
		{`db.catalog.find({type:'page',active:true}).sort({price:1}).limit(3)`, false},
		{`db.connection.id && records.find('x')`, false},
		{`(&(objectClass=person)(team=store))`, false},
		{"const f = `(&(kind=person)(uid=${escape(value)}))`;", false},
		{`true, $where: 'a == b'`, true},
		{`{"$where": "this.active == true"}`, true},
		{`{ $where: function() { return true; } }`, true},
		{`db.orders.insert({status:1})`, true},
		{`x; db.logs.drop()`, true},
		{`(&(name=x)(!(active=1)))`, true},
		{`*)(|(user=*)(uid=x))`, true},
	} {
		b := []byte(tc.value)
		facts := read(b)
		for i, h := range [...]HTTPBehavior{facts.scopes[checkDirect], facts.scopes[checkDirect|checkMasked], facts.peeled} {
			if (h == HTTPBehaviorSQL) != tc.active {
				t.Errorf("view %d: %q got %v", i, b, h)
			}
		}
	}
}

func allBytesMaskForTest(b []byte) *[4]uint64 {
	var m [4]uint64
	for _, c := range b {
		m[c>>6] |= 1 << (c & 63)
	}
	return &m
}

func TestHTTPObfuscatedExecutionBinding(t *testing.T) {
	read := contractPolicyReader(t)
	for _, tc := range []struct {
		v    string
		want HTTPBehavior
	}{
		{`<?php echo htmlspecialchars($_GET['name']); ?>`, 0},
		{`<?php $a=$_POST['id'] ?? ''; return isset($a); ?>`, 0},
		{`<?php $name=$_COOKIE['name']; ?> system("documentation")`, 0},
		{`<?php eval($_REQUEST['op']); ?>`, HTTPBehaviorServerScript},
		{`<?php include $_GET['path']; ?>`, HTTPBehaviorServerScript},
		{`<?php $_POST['op']($value); ?>`, HTTPBehaviorServerScript},
		{`<?php echo $_GET['name']; ?>`, HTTPBehaviorServerScript},
		{`command: ["/bin/sh","-c"] args: ["echo 'ready;'"]`, 0},
		{`const interpreter="/bin/bash"; run(interpreter);`, 0},
		{`alert http any any -> any any (msg:"powershell command"; content:"powershell "; sid:1;)`, 0},
		{`x; /bin/sh -c id`, HTTPBehaviorCommand},
		{`exec("/bin/sh -i");`, HTTPBehaviorCommand},
		{`run -e /bin/sh|`, HTTPBehaviorCommand},
		{`echo x | powershell -command whoami`, HTTPBehaviorCommand},
		{`<% Runtime.getRuntime().exec(new String[]{"/bin/sh","-c",cmd}); %>`, HTTPBehaviorCommand},
		{`alert http any any -> any any (msg:"test"; content:"${jndi:"; sid:1;)`, 0},
		{`prefix ${jndi:ldap://example.invalid/test}`, HTTPBehaviorTemplateProbe},
		{`<head><iframe src="javascript:void(0)" id="hidden"></iframe></head>`, 0},
		{`<iframe src="javascript:void(0);alert(1)">`, HTTPBehaviorActiveMarkup},
		{`<iframe src="javascript:void(0)"><iframe src="javascript:alert(1)">`, HTTPBehaviorActiveMarkup},
	} {
		b := []byte(tc.v)
		if h := read(b).peeled; h != tc.want {
			t.Errorf("%q got %v want %v", b, h, tc.want)
		}
	}
}

func TestHTTPObfuscatedQuotedRules(t *testing.T) {
	read := contractPolicyReader(t)
	for _, tc := range []struct {
		value  string
		active bool
	}{
		{`rule example { strings: $q = "or 1=1" condition: $q }`, false},
		{`rule example { meta: desc="detect or 1=1 searches" strings: $q = "union select " nocase condition: $q }`, false},
		{`alert http any any -> any any (msg:"SQL union select test"; content:"UNION SELECT "; sid:1;)`, false},
		{`rule example { strings: $q = "union select " condition: $q } 1' or 1=1`, true},
		{`' UNION SELECT a,b FROM t`, true},
		{`topic' or 1=1 --`, true},
		{`alert hello ' or 1=1`, true},
		{`rule something ' UNION SELECT 1,2`, true},
	} {
		if got := read([]byte(tc.value)).peeled; (got == HTTPBehaviorSQL) != tc.active {
			t.Errorf("%q behavior=%v", tc.value, got)
		}
	}
}

func TestHTTPObfuscatedPathHeaderBinding(t *testing.T) {
	p, reader := contractParameterTracks(t, contractColumnOptions())
	// Complete form-encoded header transcripts start on the first line.
	// Real response directives and trailing data remain eligible.
	for _, tc := range []struct {
		v      string
		active bool
	}{
		{"X-Hop-IP: 192.0.2.1, 192.0.2.2\r\nX-Trace-ID: aabbcc11-0022-3344\r\nX-Client-IP: 192.0.2.1", false},
		{"page\r\nX-Hop-IP: 192.0.2.1", true},
		{"X-Trace-ID: aabbcc11-0022-3344\r\nSet-Cookie: name=value", true},
		{"X-Client-IP: 192.0.2.1\r\nX-Forwarded-Host: 127.0.0.1", true},
		{"X-Hop-IP: 192.0.2.1\r\nX-Trace-ID: aabbcc11-0022-3344\r\nLocation: https://example.invalid/", true},
	} {
		b := []byte(tc.v)
		raw := []byte(strings.NewReplacer(" ", "+", ":", "%3A", "\r\n", "%0D%0A").Replace(tc.v))
		contractTracks(t, reader, raw, func(a ragel.FlowActions, norm []byte) {
			st := a.Statistics()
			if st.RawByteMask != *allBytesMaskForTest(raw) || !st.HasDecoded || st.NormLen != len(b) || !strings.EqualFold(string(norm), string(b)) {
				t.Fatalf("wrong path view %q for %q", norm, b)
			}
			v, known := p.pathHeader(a)
			if !known {
				t.Fatal("unavailable header view")
			}
			if (v == HTTPBehaviorSmuggling) != tc.active {
				t.Errorf("header block %q behavior=%v", tc.v, v)
			}
		})
	}
}

func TestHTTPObfuscatedSharedFolds(t *testing.T) {
	read := contractPolicyReader(t)
	independent := contractParameterColumn(t)
	for _, s := range []string{
		`top['al' + 'ert'](0)`, `self[/alert/.source](0)`, `top['al\x65rt'](0)`,
		`top['al\u0065rt'](0)`, `parent['al'/**/+'ert'](0)`,
		`a+b:[tag] + top['alert'](0)`, `field[0] + 2`,
		`top[&apos;alert&apos;](0)`, `&lt;script&gt;alert(0)&lt;/script&gt;`,
		`a+b &amp; <b>hello</b>`, "a\x00b+1", "a+b+c\\x",
	} {
		for _, pad := range []int{0, 2016, 2037, 2048} {
			b := []byte(strings.Repeat(" ", pad) + s)
			facts := read(b)
			want := facts.peeled
			if want == 0 {
				want = facts.markup
			}
			if got := facts.combined; got != want {
				t.Fatalf("fold %q with %d padding bytes got %v want %v", s, pad, got, want)
			}
			if strings.ContainsAny(s, "+\\") || strings.Contains(s, ".source") {
				if independent(b).bracket() != contractBracketReference(string(b), 2048) {
					t.Fatalf("bracket fold %q with %d padding bytes", s, pad)
				}
			}
		}
	}
}

func TestHTTPObfuscatedNestedFilterScope(t *testing.T) {
	read := contractParameterColumn(t)
	prefix := strings.Repeat("(&", 4096)
	for _, tc := range []struct {
		input string
		want  bool
	}{
		{prefix + "(name=alice)(org=office))", false},
		{prefix + "(uid=*)", false},
		{prefix + "(uid=*)(org=office))", true},
		{"(&(name=alice)(org=office)) (&(1=1)(uid=x))", true},
		{"(&(name=alice)(org=office)) (&(name=b)(uid=x))", false},
		{"(&(!(!(=))) (|(cn=a)(org=b))", true},
		{"(&(name~=alice)(org=office))", false},
		{"(&(name~=alice)(org=*))", true},
	} {
		if got := read([]byte(tc.input)).filter(); got != tc.want {
			t.Fatalf("length %d got %v want %v", len(tc.input), got, tc.want)
		}
	}
}

func TestHTTPObfuscatedEntityWindowPriority(t *testing.T) {
	read := contractPolicyReader(t)
	for _, n := range []int{1450, 1490, 1520, 1535, 1536, 1537, 1600, 2000, 2047, 2048, 2049} {
		for _, source := range []string{"top['alert'](0) ", "&lt;b&gt; ", "prefix\x00 ", "text "} {
			for _, later := range []string{"&#123;&#123;12*34}}", "&#123;&#123;12*34}} &#60;script>alert(0)&#60;/script>", "&#x3c;script>alert(0)&#60;/script>", "&#123;&#123;12*34}}&#x00;"} {
				b := []byte(source + strings.Repeat(" ", n) + later)
				facts := read(b)
				want := facts.peeled
				if want == 0 {
					want = facts.markup
				}
				if got := facts.combined; got != want {
					t.Fatalf("window %d prefix %q suffix %q got %v want %v", n, source, later, got, want)
				}
			}
		}
	}
}

// The oracle is deliberately independent of the compiled table. Check
// punctuation and the complete output set, including shared suffixes.
func TestHTTPPeelDictionary(t *testing.T) {
	var spec []ragel.LiteralBit
	visitPeelDictionary(func(bit int, words ...string) {
		for _, w := range words {
			spec = append(spec, ragel.LiteralBit{Text: w, Bit: bit})
		}
	})
	for _, word := range spec {
		s := "[@" + strings.ToUpper(word.Text) + "|]" + string([]byte{0, 'a', 0xff})
		var byteset [4]uint64
		for i := range []byte(s) {
			c := s[i]
			byteset[c>>6] |= 1 << (c & 63)
		}
		var want [2]uint64
		fold := strings.ToLower(s[:len(s)-1]) + "\xff"
		for _, key := range spec {
			if strings.Contains(fold, key.Text) {
				want[key.Bit>>6] |= 1 << (key.Bit & 63)
			}
		}
		b := []byte(s)
		for i := 0; i <= len(b); i++ {
			var v ragel.LiteralView
			peelDictionary.Observe(&v, b[:i])
			peelDictionary.Observe(&v, b[i:])
			if v.Mask != byteset || v.Bits != want {
				t.Fatalf("bit %d split %d got %x, want %x", word.Bit, i, v.Bits, want)
			}
		}
	}
}

func TestHTTPPeelSeparatePolicies(t *testing.T) {
	// A completed direct check cannot suppress an independent core decision.
	read := contractPolicyReader(t)
	verify := func(b []byte) {
		f := read(b)
		for checks := 1; checks < len(f.scopes); checks++ {
			var want HTTPBehavior
			masked := checks&checkMasked != 0
			if checks&checkMarkup != 0 {
				want = f.markup
				if masked {
					want = f.maskedMarkup
				}
			}
			if want == 0 && checks&checkDirect != 0 {
				want = f.direct
				if masked {
					want = f.maskedDirect
				}
			}
			if want == 0 && checks&checkPeeled != 0 {
				want = f.peeled
			}
			if got := f.scopes[checks]; got != want {
				t.Fatalf("scope %d length %d: %d != %d", checks, len(b), got, want)
			}
		}
		if f.combined == 0 && f.afterPeel != f.direct {
			t.Fatalf("tail result changed for length %d", len(b))
		}
	}
	visitPeelDictionary(func(_ int, words ...string) {
		for _, word := range words {
			verify([]byte(word))
			verify([]byte("label=[" + strings.ToUpper(word) + "] + note(&amp;)"))
		}
	})
	for _, n := range []int{3, 512, 1535, 1536, 1537, 2047, 2048, 2049} {
		verify([]byte("name=ABC" + strings.Repeat(" ", n) + "&lt;b&gt;note\x00"))
	}
}

func TestHTTPPeelProjectionOwnership(t *testing.T) {
	read := contractParameterColumn(t)
	var cursor ragel.FlowCursor
	plan, err := browserPlan()
	if err != nil {
		t.Fatal(err)
	}
	// The form grammar owns plus substitution. In particular, the derived
	// view keeps the same parent even when no lexical cue has fired.
	var value ragel.FieldFacts
	capture := contractParameterSpelling{capture: func(f ragel.FieldFacts) { value = f }}
	if err = cursor.Reset(plan, plans.FlowForm, 0, &capture); err != nil {
		t.Fatal(err)
	}
	raw := []byte("photo+2026")
	text := []byte("photo 2026")
	frame := append([]byte("file="), raw...)
	if n, err := cursor.Feed(frame, true); err != nil || n != len(frame) || !cursor.Done() || capture.n != 1 {
		t.Fatalf("form %d/%d: %v", n, len(frame), err)
	}
	f := read(raw)
	policy := parameterPolicy{facts: f}
	policy.selectChecks(true, false, false, false)
	if policy.completed == 0 {
		t.Fatal("policy failed to record completion")
	}
	b := read(text)
	next := parameterPolicy{facts: f}
	if value.Derived.View != ragel.FormView || !value.Raw.ContainsByte('+') || value.Derived.ContainsByte('+') || !value.Derived.ContainsByte(' ') ||
		value.Raw.Bytes != len(raw) || value.Derived.Bytes != len(text) || value.Raw.Mask != f.mask || value.Derived.Mask != b.mask ||
		!maskHas(&f.mask, '+') || maskHas(&b.mask, '+') || next.completed != 0 || next.facts.mask != policy.facts.mask {
		t.Fatal("view or policy state crossed tracks")
	}
	if d := read(text); maskHas(&d.mask, '+') || d.mask != b.mask {
		t.Fatal("field reset retained literal facts")
	}
}

type contractParameterSpelling struct {
	n       int
	capture func(ragel.FieldFacts)
}

func (c *contractParameterSpelling) CommitField(o ragel.FlowOutput) {
	if o.Identity().Part == plans.FlowFormValue {
		c.n++
		c.capture(o.Facts())
	}
}

// The reference lexes a bounded prefix independently, using the standard
// Go escape interpreter and a separate matcher over decoded member names.
var contractBracketExpr = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])(?:top|self|parent|frames|window|globalthis|this)\[([^\]]+)\]\s*\(`)
var contractQuotedJoin = regexp.MustCompile(`['"](?:\s|/\*[^*]*\*/)*\+(?:\s|/\*[^*]*\*/)*['"]`)

func contractBracketReference(b string, budget int) bool {
	if len(b) > budget {
		b = b[:budget]
	}
	for _, m := range contractBracketExpr.FindAllStringSubmatch(b, -1) {
		v := m[1]
		if strings.HasPrefix(v, "/") && strings.HasSuffix(v, "/.source") {
			v = v[1 : len(v)-len("/.source")]
		} else {
			v = contractQuotedJoin.ReplaceAllString(v, "")
			if len(v) < 2 || v[0] != v[len(v)-1] || v[0] != '\'' && v[0] != '"' {
				continue
			}
			z, err := strconv.Unquote("\"" + v[1:len(v)-1] + "\"")
			if err != nil {
				continue
			}
			v = z
		}
		switch strings.ToLower(v) {
		case "alert", "prompt", "confirm", "eval", "fetch":
			return true
		}
	}
	return false
}

func TestHTTPFieldDictionaryTrackIsolation(t *testing.T) {

	opts := ragel.StreamOptions{
		EnableInlineDecode: true, MaxDecodeBytes: 2048, EnableBase64Peek: true,
		CollectMorphology: true, SkipLegacyMaterialize: true,
	}
	_, reader := contractParameterTracks(t, opts)
	check := func(s string) {
		raw := []byte(s)
		contractTracks(t, reader, raw, func(a ragel.FlowActions, norm []byte) {
			st := a.Statistics()
			for tr, b := range [][]byte{raw, norm} {
				kind := ragel.TrackKind(tr)
				if tr == 1 && !st.HasDecoded {
					if _, ok := a.Literals(kind).Mask(peelDictionary); ok {
						t.Fatal("unavailable track retained facts")
					}
					continue
				}
				if _, ok := contractLiterals(a, kind, len(b)+1).source.Mask(peelDictionary); ok {
					t.Fatal("truncated lane subscribed")
				}
				literals := contractLiterals(a, kind, len(b))
				got, ready := literals.source.Mask(peelDictionary)
				if !ready {
					t.Fatalf("complete track %d lost binding", tr)
				}
				var want ragel.LiteralView
				peelDictionary.Observe(&want, b)
				mask := st.RawByteMask
				if tr == 1 {
					mask = st.NormByteMask
				}
				if got != want.Bits || mask != want.Mask {
					t.Fatalf("track %d dictionary delta %x/%x, alphabet equal %v", tr, got[0]^want.Bits[0], got[1]^want.Bits[1], mask == want.Mask)
				}
				if x, ok := literals.source.Mask(markupTerms.LiteralMask); !ok || matchedTerms(x[0]) != markupTerms.read(b) {
					t.Fatalf("track %d markup delta", tr)
				}
				if n := len(b) / 2; n > 0 {
					if _, ok := contractLiterals(a, kind, n).source.Mask(markupTerms.LiteralMask); ok || literals.terms(markupTerms, b[:n]) != markupTerms.read(b[:n]) {
						t.Fatal("partial span used the full term set")
					}
				}
			}
		})
	}
	visitPeelDictionary(func(_ int, words ...string) {
		for _, w := range words {
			word := strings.ToUpper(w)
			mid := len(word) / 2
			check("L:" + word + "-R")
			check("L:" + word[:mid] + fmt.Sprintf("%%%02X", word[mid]) + word[mid+1:] + "-R")
			check("catalogue")
		}
	})
	for _, s := range []string{"<article><a HrEf=sample>", "image%20src=a", "<%78sl:stylesheet>", "新品", "\x00", "title"} {
		check(s)
	}
}
