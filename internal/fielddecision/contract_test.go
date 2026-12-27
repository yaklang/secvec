package fielddecision_test

import (
	"errors"
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"testing"
)

var errNoDecisions = errors.New("no fielddecision production sources")

func TestFieldDecisionContract(t *testing.T) {
	err := checkDecisions(os.DirFS("."))
	if errors.Is(err, errNoDecisions) {
		t.Skip(err) // The checker can be exercised before the first consumer lands.
	}
	if err != nil {
		t.Fatal(err)
	}
}

// Check the whole package, not just exported entry points. A helper, new
// receiver or build-tagged file must not acquire a byte source of its own.
// Include all production variants in one closed world; never import code
// from the filesystem or use the test package to resolve a dependency.
func checkDecisions(dir fs.FS) error {
	entries, err := fs.ReadDir(dir, ".")
	if err != nil {
		return err
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || name[0] == '.' || name[0] == '_' || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := fs.ReadFile(dir, name)
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		if f.Name.Name != "fielddecision" {
			return fmt.Errorf("%s: expected package fielddecision", name)
		}
		if len(f.Imports) != 0 {
			return fmt.Errorf("%s: production import %s", fset.Position(f.Imports[0].Pos()), f.Imports[0].Path.Value)
		}
		files = append(files, f)
	}
	if len(files) == 0 {
		return errNoDecisions
	}

	c := decisionCheck{
		Info: types.Info{
			Types:      make(map[ast.Expr]types.TypeAndValue),
			Defs:       make(map[*ast.Ident]types.Object),
			Uses:       make(map[*ast.Ident]types.Object),
			Selections: make(map[*ast.SelectorExpr]*types.Selection),
		},
		facts:   make(map[types.Type]bool),
		callees: make(map[ast.Expr]bool),
		labels:  make(map[ast.Expr]bool),
	}
	cfg := types.Config{Sizes: types.SizesFor("gc", runtime.GOARCH)}
	c.pkg, err = cfg.Check("fielddecision", fset, files, &c.Info)
	if err != nil {
		return fmt.Errorf("fielddecision type check: %w", err)
	}
	// Diagnose a prohibited capability at its declaration before a use
	// in another file (such as passing nil to an old callback).
	for _, f := range files {
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				if d.Tok == token.VAR {
					return fmt.Errorf("%s: mutable package state", fset.Position(d.Pos()))
				}
			case *ast.FuncDecl:
				if err := c.signature(d); err != nil {
					return fmt.Errorf("%s: %w", fset.Position(d.Pos()), err)
				}
			}
		}
	}
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			if n == nil || err != nil {
				return false
			}
			if problem := c.node(n); problem != nil {
				err = fmt.Errorf("%s: %w", fset.Position(n.Pos()), problem)
			}
			return err == nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

type decisionCheck struct {
	types.Info
	pkg             *types.Package
	facts           map[types.Type]bool
	callees, labels map[ast.Expr]bool
}

// The boundary is structural even through aliases, embedded fields and
// arrays. Keep nominal enums and numeric masks, but exclude bare byte and
// rune buffers (including their uint8 and int32 aliases).
func (c *decisionCheck) fact(t types.Type) bool {
	t = types.Unalias(t)
	if ok, known := c.facts[t]; known {
		return ok
	}
	ok := false
	switch u := t.Underlying().(type) {
	case *types.Basic:
		ok = u.Info()&(types.IsBoolean|types.IsNumeric) != 0
	case *types.Array:
		e := u.Elem()
		ok = !types.Identical(e, types.Typ[types.Byte]) && !types.Identical(e, types.Typ[types.Rune]) && c.fact(e)
	case *types.Struct:
		ok = true
		for i := 0; i < u.NumFields(); i++ {
			if !c.fact(u.Field(i).Type()) {
				ok = false
				break
			}
		}
	}
	c.facts[t] = ok
	return ok
}

func isLabel(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Info()&types.IsString != 0
}

func (c *decisionCheck) signature(d *ast.FuncDecl) error {
	if d.Body == nil || d.Recv == nil && d.Name.Name == "init" {
		return fmt.Errorf("external or init function %s", d.Name)
	}
	sig := c.Defs[d.Name].Type().(*types.Signature)
	if sig.TypeParams().Len() != 0 || sig.RecvTypeParams().Len() != 0 {
		return fmt.Errorf("open type parameters on %s", d.Name)
	}
	if r := sig.Recv(); r != nil && !c.fact(r.Type()) {
		return fmt.Errorf("non-fact receiver of %s: %s", d.Name, r.Type())
	}
	for i := 0; i < sig.Params().Len(); i++ {
		if v := sig.Params().At(i); !c.fact(v.Type()) {
			return fmt.Errorf("non-fact input to %s: %s", d.Name, v.Type())
		}
	}
	for i := 0; i < sig.Results().Len(); i++ {
		if t := sig.Results().At(i).Type(); !c.fact(t) && !isLabel(t) {
			return fmt.Errorf("non-fact result from %s: %s", d.Name, t)
		}
	}
	return nil
}

// Permit a function or method only at its direct call site. Resolving the
// object distinguishes a conversion or builtin from a shadowed callback.
func (c *decisionCheck) call(call *ast.CallExpr) error {
	f := ast.Unparen(call.Fun)
	if c.Types[f].IsType() {
		return nil // The result and arguments are checked as expressions.
	}
	var obj types.Object
	switch x := f.(type) {
	case *ast.Ident:
		obj = c.Uses[x]
	case *ast.SelectorExpr:
		if sel := c.Selections[x]; sel != nil {
			obj = sel.Obj()
		}
	}
	switch fn := obj.(type) {
	case *types.Func:
		if fn.Pkg() == c.pkg {
			c.callees[f] = true
			return nil
		}
	case *types.Builtin:
		switch fn.Name() {
		case "min", "max", "len", "cap", "real", "imag", "complex":
			c.callees[f] = true
			return nil
		}
	}
	return errors.New("indirect call or effectful builtin")
}

// Strings may only be declared constants, constant return labels, or the
// direct forwarded result of another checked function. Never pass a label
// back into the decision logic, even to index or iterate over it.
func (c *decisionCheck) label(e ast.Expr) {
	e = ast.Unparen(e)
	if v := c.Types[e].Value; v != nil && v.Kind() == constant.String {
		c.labels[e] = true
		switch x := e.(type) {
		case *ast.BinaryExpr:
			c.label(x.X)
			c.label(x.Y)
		case *ast.CallExpr:
			for _, arg := range x.Args {
				c.label(arg)
			}
		}
	} else if x, ok := e.(*ast.CallExpr); ok && !c.Types[ast.Unparen(x.Fun)].IsType() {
		c.labels[e] = true
	}
}

func (c *decisionCheck) node(n ast.Node) error {
	switch x := n.(type) {
	case *ast.FuncLit:
		return errors.New("closure or function literal")
	case *ast.GoStmt, *ast.DeferStmt:
		return errors.New("asynchronous or deferred execution")
	case *ast.TypeSpec:
		t := c.Defs[x.Name].Type()
		if x.TypeParams != nil || !c.fact(t) && !isLabel(t) {
			return fmt.Errorf("non-fact type %s", x.Name)
		}
	case *ast.GenDecl:
		if x.Tok == token.CONST {
			for _, sp := range x.Specs {
				for _, v := range sp.(*ast.ValueSpec).Values {
					c.label(v)
				}
			}
		}
	case *ast.ValueSpec:
		for _, id := range x.Names {
			if v, ok := c.Defs[id].(*types.Var); ok && !c.fact(v.Type()) {
				return fmt.Errorf("non-fact local %s: %s", id, v.Type())
			}
		}
	case *ast.ReturnStmt:
		for _, v := range x.Results {
			c.label(v)
		}
	case *ast.CallExpr:
		if err := c.call(x); err != nil {
			return err
		}
	case *ast.ParenExpr:
		return nil // The enclosed expression is checked at its own position.
	}
	e, ok := n.(ast.Expr)
	if !ok || c.callees[e] {
		return nil
	}
	tv := c.Types[e]
	if !tv.IsValue() {
		return nil
	}
	valid := func(t types.Type) bool { return c.fact(t) || c.labels[e] && isLabel(t) }
	if tuple, ok := tv.Type.(*types.Tuple); ok {
		for i := 0; i < tuple.Len(); i++ {
			if !valid(tuple.At(i).Type()) {
				return errors.New("non-fact tuple value")
			}
		}
	} else if !valid(tv.Type) {
		return fmt.Errorf("non-fact expression of type %s", tv.Type)
	}
	return nil
}
