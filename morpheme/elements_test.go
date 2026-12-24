package morpheme

import (
	"strings"
	"testing"
)

func TestElementLayout(t *testing.T) {
	w := NewWorkspace()
	parse := func(s string) Elements {
		w.Reset(DefaultConfig())
		w.ObserveLayout()
		w.FeedChunk([]byte(s))
		w.Finish()
		return w.CompleteLayout().ElementTree(0)
	}
	const doc = " <Book>\n <v.Chapter><part label = \"Intro\"/></v.Chapter><last />\n</Book>\n"
	tree := parse(doc)
	n := tree.Nodes()
	if len(n) != 4 || !tree.Is(1, "v.Chapter") || tree.Is(1, "v") || tree.Is(4, "") || n[1].Parent != 0 || n[2].Parent != 1 ||
		n[0].Parent != -1 || n[3].Parent != 0 || n[2].Attributes() != 1 || doc[n[1].RawStart:n[1].RawEnd] != "<v.Chapter><part label = \"Intro\"/></v.Chapter>" {
		t.Fatalf("tree %+v", n)
	}
	key, val := n[2].Attribute(0)
	if !tree.r.Is(key, "label") || !tree.r.QuotedWord(val, "") {
		t.Fatal("attribute ownership")
	}
	for _, s := range []string{"<Book><p/></book>", "<n><a></n></a>", "<n name=word/>", "<a/><b/>", "<a>x</a>", "<x>", "<a.B></a.b>", "<a .B/>", "<a><b></b>", "</x>", "<x/>\n?", strings.Repeat("<q>", MaxExprStackDepth+1) + strings.Repeat("</q>", MaxExprStackDepth+1)} {
		v := parse(s)
		if len(v.Nodes()) != 0 {
			t.Errorf("accepted %q", s)
		}
	}
}
