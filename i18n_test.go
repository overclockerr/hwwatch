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

// translatable extracts every string literal passed to T(), C() or N() in the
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
			if !ok || (id.Name != "T" && id.Name != "N" && id.Name != "C") {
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
	if setLang("auto"); userLang != "pt" {
		t.Errorf("LANG=pt_BR: got %q", userLang)
	}
	t.Setenv("LC_ALL", "C")
	if setLang("auto"); userLang != "en" {
		t.Errorf("LC_ALL=C must win over LANG: got %q", userLang)
	}
	if err := setLang("de"); err == nil {
		t.Error("unsupported language accepted")
	}
	if got := Tl("pt", "Kernel module removed"); got != "Módulo do kernel removido" {
		t.Errorf("pt lookup: %q", got)
	}
	if got := Tl("en", "Kernel module removed"); got != "Kernel module removed" {
		t.Errorf("en lookup: %q", got)
	}
}

// Alerts are built in English for the log, JSON and journal, and in -lang for
// the terminal and desktop notifications.
func TestLocalize(t *testing.T) {
	defer setLang("en")
	build := func() *Alert {
		return &Alert{Sev: SevWarn, Title: T("Kernel module removed"), Detail: T("by %s", "modprobe")}
	}
	setLang("pt")
	a := localize(build)
	if a.Title != "Kernel module removed" || a.Detail != "by modprobe" {
		t.Errorf("English text: %q %q", a.Title, a.Detail)
	}
	if a.LocTitle != "Módulo do kernel removido" || a.LocDetail != "por modprobe" {
		t.Errorf("pt text: %q %q", a.LocTitle, a.LocDetail)
	}
	if lang != "en" {
		t.Errorf("render language not restored: %q", lang)
	}
	if got := T("Kernel module removed"); got != "Kernel module removed" {
		t.Errorf("T outside localize must be English: %q", got)
	}

	t.Setenv("JOURNAL_STREAM", "")
	if consoleLang() != "pt" {
		t.Error("terminal must follow -lang")
	}
	t.Setenv("JOURNAL_STREAM", "8:1234")
	if consoleLang() != "en" {
		t.Error("journal must be English")
	}
}
