package events

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"testing"
)

func TestKindsListsEveryConstant(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "events.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var declared []string
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs := spec.(*ast.ValueSpec)
			if id, ok := vs.Type.(*ast.Ident); !ok || id.Name != "Kind" {
				continue
			}
			for i, name := range vs.Names {
				lit, ok := vs.Values[i].(*ast.BasicLit)
				if !ok {
					t.Fatalf("%s: kind constants must be string literals", name.Name)
				}
				declared = append(declared, lit.Value[1:len(lit.Value)-1])
			}
		}
	}
	var listed []string
	for _, k := range Kinds() {
		listed = append(listed, string(k))
	}
	slices.Sort(declared)
	slices.Sort(listed)
	if !slices.Equal(declared, listed) {
		t.Fatalf("Kinds() = %v, constants = %v", listed, declared)
	}
	if len(slices.Compact(slices.Clone(listed))) != len(listed) {
		t.Fatalf("duplicate kind in %v", listed)
	}
}

func TestKindValid(t *testing.T) {
	for _, k := range Kinds() {
		if !k.Valid() {
			t.Errorf("%q should be valid", k)
		}
	}
	for _, k := range []Kind{"", "nope", "ERROR"} {
		if k.Valid() {
			t.Errorf("%q should be invalid", k)
		}
	}
}

func TestKindsReturnsCopy(t *testing.T) {
	Kinds()[0] = "mutated"
	if Kinds()[0] == "mutated" {
		t.Fatal("Kinds exposes internal slice")
	}
}
