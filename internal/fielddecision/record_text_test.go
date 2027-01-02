//go:build minirehs_regions

package fielddecision

import "testing"

func TestRecordTextChecks(t *testing.T) {
	for i, c := range []struct {
		v    RecordText
		want RecordCheck
	}{
		{RecordText{}, RecordOK},
		{RecordText{Length: 128}, RecordOK},
		{RecordText{Length: 129}, RecordDecline},
		{RecordText{Length: 16, Preview: true}, RecordDecline},
		{RecordText{Length: 16, Preview: true, Element: true}, RecordOK},
		{RecordText{Length: 3, Transfer: true}, RecordOK},
		{RecordText{Length: 4, Transfer: true}, RecordDecline},
		{RecordText{Length: 3, Dot: true, Terminal: true}, RecordDecline},
		{RecordText{Length: 3, Dot: true, LeadingDot: true, Element: true}, RecordOK},
		{RecordText{Length: 512, Rich: true, Slash: true}, RecordPath},
		{RecordText{Length: 513, Rich: true, Slash: true}, RecordDecline},
		{RecordText{Length: 15, Rich: true, Slash: true, RepeatedSlash: true, HTTP: true}, RecordOK},
		{RecordText{Length: 15, Rich: true, Slash: true, RepeatedSlash: true, HTTP: true, FurtherSlash: true}, RecordDecline},
	} {
		if c.v.Check() != c.want {
			t.Fatalf("case %d", i)
		}
	}
}

func TestRecordTextPathChecks(t *testing.T) {
	for i, c := range []struct {
		v    RecordPathFacts
		want RecordCheck
	}{
		{RecordPathFacts{Length: 199, Simple: true, LongestRepeat: 64}, RecordOK},
		{RecordPathFacts{Length: 200, Simple: true, LongestRepeat: 64}, RecordDecline},
		{RecordPathFacts{Length: 200, Simple: true, SingleDirectories: 25}, RecordDecline},
		{RecordPathFacts{Length: 200, Simple: true, SingleDirectories: 25, EmptyLeaf: true}, RecordOK},
		{RecordPathFacts{Length: 40, Simple: true, Dot: true, Chained: true}, RecordDecline},
		{RecordPathFacts{Length: 22, Simple: true, Dot: true, Root: true}, RecordOK},
		{RecordPathFacts{Length: 22, Simple: true, Dot: true, Root: true, LeafDots: 2}, RecordResource},
		{RecordPathFacts{Length: 22, Simple: true, Root: true, RootGroup: true, Several: true}, RecordResource},
		{RecordPathFacts{Length: 22, Space: true, Dot: true}, RecordFilename | RecordResource},
		{RecordPathFacts{Length: 22, Space: true}, RecordResource},
		{RecordPathFacts{Length: 22, Pipe: true, Dot: true}, RecordFilename},
	} {
		if c.v.Check() != c.want {
			t.Fatalf("path case %d", i)
		}
	}
}
