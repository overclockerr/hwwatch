// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"os"
	"strings"
)

// Messages are written in English in the code. T() looks up the active
// language catalog, keyed by the English format string, and falls back to
// English when there is no translation. JSON output keeps stable English
// identifiers (category, severity); only human-readable text is translated.

var lang = "en"

var catalogs = map[string]map[string]string{
	"pt": ptBR,
}

// setLang selects the language: "en", "pt", or "auto" (LC_ALL, LC_MESSAGES,
// LANG, in POSIX precedence order).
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
	lang = want
	return nil
}

// T translates format and, when args are given, formats it.
func T(format string, args ...any) string {
	if c := catalogs[lang]; c != nil {
		if tr, ok := c[format]; ok {
			format = tr
		}
	}
	if len(args) == 0 {
		return format
	}
	return fmt.Sprintf(format, args...)
}

// N marks a string for translation without translating it (for package-level
// tables evaluated before the language is chosen). Translate at use with T().
func N(s string) string { return s }
