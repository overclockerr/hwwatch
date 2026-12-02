// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"os"
	"strings"
	"sync"
)

// Messages are written in English in the code and looked up in the catalog of
// the target language, keyed by the English format string, falling back to
// English when there is no translation.
//
// Only what a person reads live is translated: the interactive terminal and
// desktop notifications follow -lang. Everything that is stored or read by
// other tools stays in English: the -log file, -json output and anything
// written to the systemd journal (alerts and startup messages alike).

var catalogs = map[string]map[string]string{
	"pt": ptBR,
}

var (
	// userLang is the language chosen with -lang.
	userLang = "en"
	// lang is the language T() renders in. It is "en" except while
	// localize() builds the translated copy of an alert, under renderMu.
	lang     = "en"
	renderMu sync.Mutex
)

// setLang selects the user language: "en", "pt", or "auto" (LC_ALL,
// LC_MESSAGES, LANG, in POSIX precedence order).
func setLang(want string) error {
	if want == "" || want == "auto" {
		want = "en"
		for _, v := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
			if val := os.Getenv(v); val != "" {
				if strings.HasPrefix(val, "pt") {
					want = "pt"
				}
				break
			}
		}
	}
	want = strings.ToLower(want)
	if strings.HasPrefix(want, "pt") {
		want = "pt"
	}
	if want != "en" && catalogs[want] == nil {
		return fmt.Errorf("unsupported language %q (use en, pt or auto)", want)
	}
	userLang = want
	return nil
}

// toJournal reports whether stderr/stdout are connected to the systemd journal.
func toJournal() bool { return os.Getenv("JOURNAL_STREAM") != "" }

// consoleLang is the language of messages printed to stdout/stderr outside of
// alerts (startup, -check): English when they end up in the journal.
func consoleLang() string {
	if toJournal() {
		return "en"
	}
	return userLang
}

// Tl translates format into language l and, when args are given, formats it.
func Tl(l, format string, args ...any) string {
	if c := catalogs[l]; c != nil {
		if tr, ok := c[format]; ok {
			format = tr
		}
	}
	if len(args) == 0 {
		return format
	}
	return fmt.Sprintf(format, args...)
}

// T translates alert text. Outside localize() it always renders English.
func T(format string, args ...any) string { return Tl(lang, format, args...) }

// C translates console messages (see consoleLang).
func C(format string, args ...any) string { return Tl(consoleLang(), format, args...) }

// N marks a string for translation without translating it (for package-level
// tables evaluated before the language is chosen). Translate at use with T().
func N(s string) string { return s }

// localize builds an alert in English and, when -lang selects another
// language, builds it again in that language for the terminal and desktop
// notifications. build must not have side effects that matter if run twice.
func localize(build func() *Alert) *Alert {
	renderMu.Lock()
	defer renderMu.Unlock()
	a := build()
	if a == nil || userLang == "en" {
		return a
	}
	lang = userLang
	defer func() { lang = "en" }()
	if l := build(); l != nil {
		a.LocTitle, a.LocDetail = l.Title, l.Detail
	}
	return a
}
