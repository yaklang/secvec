package secvec

import (
	"bytes"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// Exercise the same two spelling modes and production window sizes with a
// harmless index term. The oracle checks each requested window separately.
func TestArchiveLiteralMargins(t *testing.T) {
	const label = "__LIBRARY_TITLE"
	plan, err := ragel.CompileLiteralBounds(ragel.LiteralTerm{Text: label, FoldASCII: true}, ragel.LiteralTerm{Text: label})
	if err != nil {
		t.Fatal(err)
	}
	b := ragel.NewBuilder()
	b.ObserveLiteralBounds(plan)
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	s, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	check := func(src []byte) {
		t.Helper()
		if _, err := p.ScanStream(src, 0, ragel.StreamOptions{}, s); err != nil {
			t.Fatal(err)
		}
		n := len(src)
		f := contractProjection(s.ProjectLiterals(ragel.TrackRaw, n), n)
		if _, ok := f.source.Bounds(plan); !ok {
			t.Fatal("missing bound output")
		}
		oracle := func(v []byte) archiveWindows {
			fold := func(x []byte) bool { return bytes.Contains(bytes.ToUpper(x), []byte(label)) }
			return archiveWindows{
				head:   fold(v[:min(len(v), 16384)]),
				tail:   len(v) > 16384 && fold(v[len(v)-16384:]),
				footer: bytes.Contains(v[max(0, len(v)-8192):], []byte(label)),
			}
		}
		// A case-independent projection may describe the same positions in
		// a different spelling. Its exact-case footer is not transferable.
		lower := bytes.ToLower(src)
		aligned := literalEvidence{source: f.source.FoldedOnly(), size: n}
		if m := aligned.literalMargins(plan, lower, archiveEdgeSpan, archiveEdgeSpan); archiveWindowsAt(m, n) != oracle(lower) {
			t.Fatalf("carried exact case across views, width=%d", n)
		}
		for j, span := range [][]byte{src, src[1:], src[:n-1]} {
			want := oracle(span)
			for k, reader := range []literalEvidence{f, {}} {
				got := reader.literalMargins(plan, span, archiveEdgeSpan, archiveEdgeSpan)
				if v := archiveWindowsAt(got, len(span)); v != want {
					t.Fatalf("width=%d subspan=%d reader=%d got=%v want=%v", n, j, k, v, want)
				}
			}
		}
	}
	for _, n := range []int{28, 8191, 8192, 8193, 16383, 16384, 16385, 24576, 32767, 32768, 32769, 65536} {
		for _, at := range []int{0, 16384 - len(label), 16385 - len(label), n - 16385, n - 16384, n - 8193, n - 8192, n - len(label)} {
			if at < 0 || at+len(label) > n {
				continue
			}
			src := bytes.Repeat([]byte{' '}, n)
			copy(src[at:], label)
			check(src)
			copy(src[at:], bytes.ToLower([]byte(label)))
			if n > 32768 && at > 16384 {
				copy(src[1:], label)
			}
			check(src)
		}
	}
}

func TestArchiveLiteralProductionBinding(t *testing.T) {
	for _, portable := range []bool{false, true} {
		capture := contractColumn(t, portable)
		raw := bytes.Repeat([]byte("classroom%20notes. 文档\n"), 1700)
		capture(raw, func(a ragel.FlowActions, decoded []byte) {
			st := a.Statistics()
			if !st.HasDecoded || len(decoded) != st.NormLen || len(decoded) == 0 {
				t.Fatal("missing decoded archive view")
			}
			for k, v := range [][]byte{raw, decoded} {
				tr := ragel.TrackKind(k)
				f := contractLiterals(a, tr, len(v))
				if m, ok := f.source.Bounds(archiveLiterals); !ok || m != (ragel.LiteralBounds{}) {
					t.Fatalf("track %d missing committed absence", k)
				}
				if f.archiveMarkers(v) != (archiveWindows{}) || f.hasPharPolyglotArchive(v) || hasPharPolyglotArchive(v) {
					t.Fatal("ordinary document changed")
				}
				// The new column separates archive evidence from the classical
				// mask. Require the archive product on *each* complete spelling.
				records, ok := vecplan.Containers(a, tr)
				if !ok {
					t.Fatalf("track %d missing container column", k)
				}
				if archive, ready := records.Archive(a, tr, f.source, archiveLiterals); !ready || archive {
					t.Fatalf("track %d did not commit a negative archive result: ready=%v match=%v", k, ready, archive)
				}
				if got, ok := contractWitness(t, a, tr, observedTerms(f.source)); ok || got.serialized != 0 {
					t.Fatal("unexpected field result")
				}
			}
		})
	}
}
