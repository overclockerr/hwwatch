// SPDX-License-Identifier: MIT

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// translatable extracts every string literal passed to T() or N() in the
// package sources.
func translatable(t *testing.T) map[string]string {
	t.Helper()
	files, _ := filepath.Glob("*.go")
	fset := token.NewFileSet()
	out := map[string]string{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(af, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			id, ok := call.Fun.(*ast.Ident)
			if !ok || (id.Name != "T" && id.Name != "N") {
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatal(err)
			}
			out[s] = fset.Position(lit.Pos()).String()
			return true
		})
	}
	return out
}

var verbRe = regexp.MustCompile(`%[-+# 0-9.]*[a-zA-Z%]`)

func TestCatalogsComplete(t *testing.T) {
	msgs := translatable(t)
	if len(msgs) < 100 {
		t.Fatalf("only %d translatable strings found; extraction is broken", len(msgs))
	}
	for name, cat := range catalogs {
		var missing []string
		for m, pos := range msgs {
			tr, ok := cat[m]
			if !ok {
				missing = append(missing, pos+": "+strconv.Quote(m))
				continue
			}
			if a, b := verbRe.FindAllString(m, -1), verbRe.FindAllString(tr, -1); strings.Join(a, " ") != strings.Join(b, " ") {
				t.Errorf("[%s] format verbs differ for %q: %v vs %v", name, m, a, b)
			}
		}
		sort.Strings(missing)
		for _, m := range missing {
			t.Errorf("[%s] missing translation: %s", name, m)
		}
		for k := range cat {
			if _, ok := msgs[k]; !ok {
				t.Errorf("[%s] unused translation: %q", name, k)
			}
		}
	}
}

func TestSetLang(t *testing.T) {
	defer setLang("en")
	t.Setenv("LC_ALL", "")
	t.Setenv("LC_MESSAGES", "")
	t.Setenv("LANG", "pt_BR.UTF-8")
	if setLang("auto"); lang != "pt" {
		t.Errorf("LANG=pt_BR: got %q", lang)
	}
	t.Setenv("LC_ALL", "C")
	if setLang("auto"); lang != "en" {
		t.Errorf("LC_ALL=C must win over LANG: got %q", lang)
	}
	if err := setLang("de"); err == nil {
		t.Error("unsupported language accepted")
	}
	setLang("pt")
	if got := T("Kernel module removed"); got != "Módulo do kernel removido" {
		t.Errorf("pt lookup: %q", got)
	}
	setLang("en")
	if got := T("Kernel module removed"); got != "Kernel module removed" {
		t.Errorf("en lookup: %q", got)
	}
}
