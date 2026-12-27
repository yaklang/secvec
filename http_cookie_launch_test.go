package secvec

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/cookieplan"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Only inspect local declarations. If a finite first-token case is added
// to the shared grammar the Cookie filter must not exclude it.
func TestCookieLaunchPrefixCoverage(t *testing.T) {
	spec := cookieplan.LaunchPrefixes()
	have := map[string]bool{}
	for _, w := range spec.Exact {
		have[w] = true
	}
	folded := map[string]bool{}
	for _, w := range spec.FoldASCII {
		folded[w] = true
	}

	check := func(word string, fold bool) {
		if word == "." {
			return
		} // rejected by the original first-byte check
		for _, gap := range []string{" ", "\t"} {
			bits, _ := cookieplan.FragmentForms().PrefixClasses([]byte(word + gap))
			dynamic := bits&(1<<(cookieplan.DynamicHead-cookieplan.Simple)) != 0
			if !dynamic && !folded[strings.ToLower(word)+gap] && (fold || !have[word+gap]) {
				t.Errorf("uncovered first-word declaration %q (fold=%v)", word, fold)
			}
		}
	}
	// Use the same finite declaration as the compiled terminal, including
	// roles previously hidden behind helpers outside this syntax tree.
	for _, group := range fieldplan.ProgramGroups() {
		for _, name := range strings.Fields(group.Names) {
			check(name, group.Fold)
			if role := fieldplan.ProgramClass([]byte(name)); role != group.Role {
				t.Fatalf("class %q: got %q", name, role)
			}
		}
	}
	tools := 0
	for _, group := range fieldplan.ToolGroups() {
		for _, name := range strings.Fields(group.Names) {
			check(name, false)
			for _, prefix := range []string{"", "/bin/", "/usr/bin/"} {
				head := fieldplan.IdentifyProgram([]byte(prefix + name))
				if head.Tool != group.Role || head.Role != "" {
					t.Fatal("tool entry", name)
				}
			}
			tools++
		}
	}
	if tools != 20 {
		t.Fatal("tool vocabulary changed", tools)
	}
	// This vocabulary no longer lives in a switch. Check the actual
	// role registry, not a second hand-maintained subset.
	nativeCount := 0
	for _, g := range fieldplan.NativeGroups() {
		for _, name := range strings.Split(g.Names, "|") {
			nativeCount++
			check(name, true)
			check(name+".exe", true)
			for _, v := range []string{name, strings.ToUpper(name), name + ".ExE"} {
				if role := fieldplan.NativeProgram([]byte(v)); role != g.Role {
					t.Errorf("native alias %q assigned %q", v, role)
				}
			}
		}
	}
	if nativeCount < 37 {
		t.Fatalf("native coverage dropped to %d aliases", nativeCount)
	}
	for _, fn := range []struct {
		source, name string
		fold         bool
	}{
		{"rules_launch.go", "word", false},
	} {
		file, err := parser.ParseFile(token.NewFileSet(), fn.source, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, d := range file.Decls {
			f, ok := d.(*ast.FuncDecl)
			if !ok || f.Name.Name != fn.name {
				continue
			}
			var root ast.Node = f.Body
			if fn.name == "word" {
				root = nil
				ast.Inspect(f.Body, func(n ast.Node) bool {
					if clause, ok := n.(*ast.CaseClause); ok && len(clause.List) == 1 {
						if name, ok := clause.List[0].(*ast.Ident); ok && name.Name == "launchProgram" {
							root = clause
						}
					}
					return true
				})
				if root == nil {
					t.Fatal("missing launchProgram branch")
				}
			}
			literal := func(e ast.Expr, fold bool) {
				if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					v, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					check(v, fold)
					found++
				}
			}
			ast.Inspect(root, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CaseClause:
					for _, e := range x.List {
						literal(e, fn.fold)
					}

				}
				return true
			})
		}
		if found == 0 {
			t.Fatalf("missing declaration in %s", fn.name)
		}
	}
}

func TestCookieLaunchPrefixScope(t *testing.T) {
	for i, tc := range []struct {
		text string
		want bool
	}{
		{"Meadow Rain", false}, {"Reading\tNotes", false}, {"Nice weather", false},
		{"PiNg 早安", false}, {" /bin/Calendar July", true}, {"C:\\Books\\Read.exe April", true},
		{"Calendar.ExE May", true}, {"python3 文档", true}, {"print 七月", false}, {"Lake Mountain=leaf", false},
	} {
		c := cookieplan.ScreenFields().Read([]byte("; " + tc.text))
		var e ragel.CookieEvent
		if !c.Next(&e, nil, false) {
			t.Fatal("missing event")
		}
		got := fielddecision.CookieLaunchPossible(e.Has(cookieplan.Launch), e.PrefixExcluded, e.Has(cookieplan.DynamicHead))
		if i == 3 && !e.Has(cookieplan.Ping) {
			t.Fatal("case-insensitive role lost")
		}
		if got != tc.want {
			t.Fatalf("case %d: eligibility %v", i, got)
		}
	}
}
