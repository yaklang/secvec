//go:build minirehs_regions

package secvec

import (
	"encoding/base64"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Synthetic labels let the tracks disagree without depending on the security
// dictionary. The oracle reads the original predicates, not the packed bits.
func TestBehaviorExecViews(t *testing.T) {
	var e payloadRulesEngine
	b := ragel.NewBuilder()
	f := &e.flags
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
	e.regs.scalarLaunch = reg
	e.regs.attributeEnd = b.Reg("boundary")
	e.regs.activeMarkup = b.Reg("markup")
	mark := func(c *ragel.ActionCtx) { c.SetReg(reg, 1) }
	b.OnPrefixTrack(ragel.PrefixSOI, ragel.TrackMaskRaw, false, mark, "rain")
	b.OnPrefixTrack(ragel.PrefixSOI, ragel.TrackMaskDecoded, false, mark, "snow")
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	w := &HTTPRegionWorkspace{engine: &e, effectPlan: compileHTTPFieldEffects(&e)}
	rs, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	opts := ragel.StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 128, EnableBase64Peek: true}
	var seen behaviorExec
	texts := []string{
		"sun", "blue", "blue%20sky", "light%20green", "blue%20green", "blue%20autumn",
		"spring%20green", "spring", "warm%20autumn", "rain%20drop", "snow%20flake",
		"orchard", "fern", "rose", "cloud", "peach", "orchard%20green",
		base64.StdEncoding.EncodeToString([]byte("a small orchard with apples and pears")),
	}
	for i, text := range texts {
		raw := []byte(text)
		if err = rs.BeginOptionsOutputs(0, opts, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
			var snap ragel.StreamStats
			st := out.Statistics().Read(&snap)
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
			w.resetPostC99Cache(0)
			x := w.readBehaviorExecOutput(0, out, true)
			seen |= x
			if light := w.readBehaviorExecOutput(0, out, false); light != x&^(execRawOperation|execDecodedOperation) {
				t.Fatalf("case %d non-verified flags", i)
			}
			if x.quiet(st.HasDecoded) != !(rawHTTP || rawOp || global || st.HasDecoded && (decHTTP || decOp)) {
				t.Fatalf("case %d admission", i)
			}
			for _, view := range []struct {
				n         int
				truncated bool
			}{{st.NormLen, false}, {0, false}, {st.NormLen, true}} {
				norm := st.HasDecoded && view.n > 0 && !view.truncated
				trackHTTP := rawHTTP
				if norm {
					trackHTTP = decHTTP
				}
				stop := global || rawOp || norm && decOp
				a := x.selected(norm)
				if x.quiet(norm) != !(rawHTTP || norm && decHTTP || stop) ||
					(a&execBoth == 0) != !(trackHTTP || stop) ||
					(a&execHTTP != 0) != trackHTTP || (a&execHeader != 0) != header ||
					(a&(execHeader|execNative) != 0) != (header || native) || (a&execGlobal != 0) != global {
					t.Fatalf("case %d view %+v", i, view)
				}
			}
			// Seed just the implications of a successful cached morphology
			// check. Never initialize the process-wide rule masks with test IDs.
			w.postCache.morphChecked, w.postCache.morphOK = true, true
			if got := w.readBehaviorExecOutput(1, out, true); got != x {
				t.Fatalf("case %d cross-field reuse", i)
			}
			activeHTTP := !st.HasDecoded && rawHTTP || st.HasDecoded && decHTTP
			if !activeHTTP && !global && !rawLaunch && !decLaunch {
				if got := w.readBehaviorExecOutput(0, out, true); got != x {
					t.Fatalf("case %d residual checks", i)
				}
			}
			w.resetPostC99Cache(0)
			zero := out.ZeroDecisionEffects()
			var meta httpFieldMeta
			mask := w.computeCandidateBehaviorMaskOutput(0, out, httpParamRef{loc: LocCookie}, &meta, st, acts, nil, zero, false)
			if mask&(candBehaviorAny|candIslandAny) != candFullInspect || (mask>>behaviorExecShift != 0) != zero {
				t.Fatalf("case %d premature full-inspection work", i)
			}
			meta.literal = true
			mask = w.computeCandidateBehaviorMaskOutput(0, out, httpParamRef{loc: LocBody}, &meta, st, acts, nil, zero, true)
			want := x
			if zero {
				want = execZeroEffects
			}
			if mask&(candBehaviorAny|candIslandAny) != candFullInspect || behaviorExec(mask>>behaviorExecShift) != want {
				t.Fatalf("case %d carrier mismatch", i)
			}
			// Force an already discharged spelling proof. Only the admission
			// flags can request the obfuscation consumer in this configuration.
			w.context.screen = true
			w.embed.witness.ready, w.embed.witness.morphologyOnly = true, true
			w.postCache.obfChecked, w.postCache.obfClean = true, true
			meta = httpFieldMeta{truncated: true, nameBinding: bindingReady}
			mask = w.computeCandidateBehaviorMaskOutput(0, out, httpParamRef{loc: LocCookie}, &meta, st, acts, nil, zero, true)
			wantObf := !st.HasFences && !zero && (rawHTTP || rawOp || global || st.HasDecoded && (decHTTP || decOp))
			if mask&candFullInspect != 0 || (mask&candObfuscation != 0) != wantObf {
				t.Fatalf("case %d decoded admission changed by truncation", i)
			}
			w.context.screen = false
			w.embed.witness.ready, w.embed.witness.morphologyOnly = false, false
			if i == len(texts)-1 {
				if n := testing.AllocsPerRun(10, func() { seen |= w.readBehaviorExecOutput(0, out, true) }); n != 0 {
					t.Errorf("allocations %v", n)
				}
			}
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
	if seen&execBoth != execBoth {
		t.Fatalf("missing synthetic blockers %#x", execBoth&^seen)
	}
}

func TestBehaviorExecCookie(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{{"a+b", true}, {"+Apple", false}, {"+apple", true}} {
		st := ragel.StreamStats{QueryPlusDecoded: true, NormLen: len(tc.raw)}
		st.RawByteMask[0] = 1 << '+'
		var anc uint64
		if len(tc.raw) >= 2 && tc.raw[0] == '+' && tc.raw[1] == 'A' {
			anc = ancPlusA
		}
		if cookiePlusOnlyOutput(len(tc.raw), &st, anc) != tc.want {
			t.Fatal("cookie spelling selection")
		}
		st.URLEncBytes = 3
		if cookiePlusOnlyOutput(len(tc.raw), &st, anc) {
			t.Fatal("other escape suppressed")
		}
	}
}
