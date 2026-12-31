//go:build minirehs_regions

package secvec

import (
	"encoding/base64"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	fd "github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/plans"
)

// Synthetic labels let the tracks disagree without depending on the security
// dictionary. The oracle reads the original predicates, not the packed bits.
type argumentEffectCase struct {
	effects                                                                              fd.Effects
	rawHTTP, decHTTP, header, native, global, rawLaunch, decLaunch, rawOp, decOp, fences bool
	normLen                                                                              int
}

func argumentEffectCases(t *testing.T, inspect func(int, argumentEffectCase)) {
	t.Helper()
	var f payloadFlagIDs
	b := ragel.NewBuilder()
	f.httpExecutable = b.Flag("color")
	f.interruptedClause = b.Flag("season")
	b.RuleFlag(f.httpExecutable, b.GuardTrack(ragel.TrackMaskRaw, b.Lit("blue")))
	b.RuleFlag(f.httpExecutable, b.GuardTrack(ragel.TrackMaskDecoded, b.Lit("green")))
	b.RuleFlag(f.interruptedClause, b.GuardTrack(ragel.TrackMaskRaw, b.Lit("spring")))
	b.RuleFlag(f.interruptedClause, b.GuardTrack(ragel.TrackMaskDecoded, b.Lit("autumn")))
	for _, pair := range []struct {
		flag *ragel.FlagID
		word string
	}{
		{&f.headerTransition, "orchard"}, {&f.nativeWord, "fern"}, {&f.nativeBinding, "rose"},
		{&f.templateRuntime, "cloud"}, {&f.sliceProgram, "peach"},
	} {
		*pair.flag = b.Flag(pair.word)
		b.RuleFlag(*pair.flag, b.Lit(pair.word))
	}
	reg := b.Reg("weather")
	effects, err := ragel.CompileEffectPlan(
		ragel.EffectGroup{Output: fd.Executable, Tracks: ragel.TrackMaskAll, Flags: []ragel.FlagID{f.httpExecutable}},
		ragel.EffectGroup{Output: fd.Interrupted, Tracks: ragel.TrackMaskAll, Flags: []ragel.FlagID{f.interruptedClause}},
		ragel.EffectGroup{Output: fd.Header, Tracks: ragel.TrackMaskAll, Flags: []ragel.FlagID{f.headerTransition}},
		ragel.EffectGroup{Output: fd.Native, Tracks: ragel.TrackMaskAll, Flags: []ragel.FlagID{f.nativeWord, f.nativeBinding}},
		ragel.EffectGroup{Output: fd.Program, Tracks: ragel.TrackMaskAll, Flags: []ragel.FlagID{f.templateRuntime, f.sliceProgram}},
		ragel.EffectGroup{Output: fd.Launch, Tracks: ragel.TrackMaskAll, Regs: []ragel.RegID{reg}},
	)
	if err != nil {
		t.Fatal(err)
	}
	mark := func(c *ragel.ActionCtx) { c.SetReg(reg, 1) }
	b.OnPrefixTrack(ragel.PrefixSOI, ragel.TrackMaskRaw, false, mark, "rain")
	b.OnPrefixTrack(ragel.PrefixSOI, ragel.TrackMaskDecoded, false, mark, "snow")
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	rs, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	opts := ragel.StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 128, EnableBase64Peek: true}
	delivered := 0
	texts := []string{
		"sun", "blue", "blue%20sky", "light%20green", "blue%20green", "blue%20autumn",
		"spring%20green", "spring", "warm%20autumn", "rain%20drop", "snow%20flake",
		"orchard", "fern", "rose", "cloud", "peach", "orchard%20green",
		base64.StdEncoding.EncodeToString([]byte("a small orchard with apples and pears")),
	}
	for i, text := range texts {
		raw := []byte(text)
		if err = rs.BeginOptionsOutputs(0, opts, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
			st := out.BorrowStats()
			acts := out.Actions()
			rawHTTP := acts.Flag(ragel.TrackRaw, f.httpExecutable)
			decHTTP := acts.Flag(ragel.TrackDecoded, f.httpExecutable)
			header := acts.AnyFlag(f.headerTransition)
			native := acts.AnyFlag(f.nativeWord) || acts.AnyFlag(f.nativeBinding)
			global := header || native || acts.AnyFlag(f.templateRuntime) || acts.AnyFlag(f.sliceProgram)
			rawLaunch := acts.Register(ragel.TrackRaw, reg) != 0
			decLaunch := acts.Register(ragel.TrackDecoded, reg) != 0
			rawOp := rawLaunch || acts.Flag(ragel.TrackRaw, f.interruptedClause)
			decOp := decLaunch || acts.Flag(ragel.TrackDecoded, f.interruptedClause)
			result := out.Effects(effects)
			if result.Valid&ragel.TrackMaskRaw == 0 || st.HasDecoded != (result.Valid&ragel.TrackMaskDecoded != 0) || result.ZeroDecision != out.Meta().ZeroDecisionEffects {
				t.Fatalf("case %d incomplete effect delivery: %+v", i, result)
			}
			delivered++
			inspect(i, argumentEffectCase{
				effects: fd.Effects{Raw: result.Raw, Decoded: result.Decoded, Base64: result.Base64, Known: true, HasDecoded: st.HasDecoded, Zero: result.ZeroDecision},
				rawHTTP: rawHTTP, decHTTP: decHTTP, header: header, native: native, global: global, rawLaunch: rawLaunch, decLaunch: decLaunch,
				rawOp: rawOp, decOp: decOp, fences: st.HasFences, normLen: st.NormLen,
			})
		}); err != nil {
			t.Fatal(err)
		}
		if _, err = rs.Push(0, raw); err != nil {
			t.Fatal(err)
		}
		if _, err = rs.Finish(); err != nil {
			t.Fatal(err)
		}
	}
	if delivered != len(texts) {
		t.Fatalf("delivered %d effects for %d fields", delivered, len(texts))
	}
}

const (
	argumentGlobal         = fd.ExecHeader | fd.ExecNative | fd.ExecProgram
	argumentOperationsMask = fd.ExecRawOperation | fd.ExecDecodedOperation
	argumentBlockers       = argumentGlobal | fd.ExecRawHTTP | fd.ExecDecodedHTTP | argumentOperationsMask
)

// Keep the independent action-to-effect comparison runnable even when a
// downstream field admission consumer is unavailable.
func TestArgumentContractEffectDelivery(t *testing.T) {
	var seen uint16
	argumentEffectCases(t, func(i int, c argumentEffectCase) {
		e := c.effects
		x := e.Execution(true)
		seen |= x
		if light := e.Execution(false); light != x&^argumentOperationsMask {
			t.Fatalf("case %d non-verified flags", i)
		}
		if (x&fd.ExecRawHTTP != 0) != c.rawHTTP || (x&fd.ExecDecodedHTTP != 0) != (e.HasDecoded && c.decHTTP) ||
			(x&fd.ExecHeader != 0) != c.header || (x&(fd.ExecHeader|fd.ExecNative) != 0) != (c.header || c.native) ||
			(x&argumentGlobal != 0) != c.global ||
			(x&argumentBlockers == 0) != !(c.rawHTTP || c.rawOp || c.global || e.HasDecoded && (c.decHTTP || c.decOp)) {
			t.Fatalf("case %d unexpected execution flags %#x", i, x)
		}
		if n := testing.AllocsPerRun(10, func() { seen |= e.Execution(true) }); n != 0 {
			t.Errorf("allocations %v", n)
		}
	})
	if seen&argumentBlockers != argumentBlockers {
		t.Fatalf("missing synthetic blockers %#x", argumentBlockers&^seen)
	}
}

// The field policy owns visibility, carrier and sparse admission. The
// test supplies committed effects, never an executable scanner.

func TestBehaviorExecViews(t *testing.T) {
	proof := argumentMorphologyProof{index: 0, checked: true, clean: true}
	var seen uint16
	argumentEffectCases(t, func(i int, c argumentEffectCase) {
		e := c.effects
		x := uint16(argumentExecutionFor(e))
		seen |= x
		if light := e.Execution(false); light != x&^argumentOperationsMask {
			t.Fatalf("case %d non-verified flags", i)
		}
		if quiet, _, _, _, _, _ := argumentExecutionFacts(x).selectView(e.HasDecoded); quiet != !(c.rawHTTP || c.rawOp || c.global || e.HasDecoded && (c.decHTTP || c.decOp)) {
			t.Fatalf("case %d admission", i)
		}
		for _, view := range []struct {
			n         int
			truncated bool
		}{{c.normLen, false}, {0, false}, {c.normLen, true}} {
			norm := e.HasDecoded && view.n > 0 && !view.truncated
			active := c.rawHTTP
			if norm {
				active = c.decHTTP
			}
			stop := c.global || c.rawOp || norm && c.decOp
			quiet, http, header, native, global, blocked := argumentExecutionFacts(x).selectView(norm)
			if quiet != !(c.rawHTTP || norm && c.decHTTP || stop) || blocked != (active || stop) ||
				http != active || header != c.header || (header || native) != (c.header || c.native) || global != c.global {
				t.Fatalf("case %d view %+v", i, view)
			}
		}
		if got := uint16(proof.execution(1, e)); got != x {
			t.Fatalf("case %d cross-field reuse", i)
		}
		activeHTTP := !e.HasDecoded && c.rawHTTP || e.HasDecoded && c.decHTTP
		if !activeHTTP && !c.global && !c.rawLaunch && !c.decLaunch {
			if got := uint16(proof.execution(0, e)); got != x {
				t.Fatalf("case %d residual checks", i)
			}
		}
		full, other, obf, carrier := (argumentAdmission{Location: LocCookie, Fenced: c.fences}).project(e)
		if !full || other || obf || (carrier != 0) != e.Zero {
			t.Fatalf("case %d premature full-inspection work", i)
		}
		full, other, obf, carrier = (argumentAdmission{Location: LocBody, Literal: true, Fenced: c.fences, Verify: true}).project(e)
		want := x
		if e.Zero {
			want = fd.ExecZero
		}
		if !full || other || obf || carrier != want {
			t.Fatalf("case %d carrier mismatch", i)
		}
		full, _, obf, _ = (argumentAdmission{Location: LocCookie, Truncated: true, Fenced: c.fences, Verify: true, Screen: true, CleanSpelling: true}).project(e)
		wantObf := !c.fences && !e.Zero && (c.rawHTTP || c.rawOp || c.global || e.HasDecoded && (c.decHTTP || c.decOp))
		if full || obf != wantObf {
			t.Fatalf("case %d decoded admission changed by truncation", i)
		}
		if n := testing.AllocsPerRun(10, func() { seen |= uint16(argumentExecutionFor(e)) }); n != 0 {
			t.Errorf("allocations %v", n)
		}
	})
	if seen&argumentBlockers != argumentBlockers {
		t.Fatalf("missing synthetic blockers %#x", argumentBlockers&^seen)
	}
}

func TestBehaviorExecCookie(t *testing.T) {
	var session FieldSession
	check := func(value string, want bool) {
		t.Helper()
		b := []byte("id=" + value)
		var result FieldResult
		delivered := 0
		if err := session.Reset(plans.FlowCookie, 0, func(f FieldResult) {
			if f.Identity.Part == plans.FlowCookieValue {
				result = f
				delivered++
			}
		}); err != nil {
			t.Fatal(err)
		}
		if n, err := session.Feed(b, true); err != nil || n != len(b) || delivered != 1 || result.Facts.RawStart != 3 || result.Facts.RawEnd != len(b) {
			t.Fatalf("cookie width %d: %d deliveries, %d bytes, %v", len(b), delivered, n, err)
		}
		clear(b)
		if got, ok := cookiePlusOnly(result.Identity.Part, &result.Facts); !ok || got != want {
			t.Fatalf("cookie spelling selection %q got=%t known=%t want=%t", value, got, ok, want)
		}
	}
	for _, tc := range []struct {
		raw  string
		want bool
	}{{"a+b", true}, {"+Apple", false}, {"+apple", true}} {
		check(tc.raw, tc.want)
		check(tc.raw+"%20", false)
	}
}
