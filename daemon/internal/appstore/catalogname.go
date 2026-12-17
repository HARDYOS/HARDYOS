package appstore

import (
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/hardyos/hardyos/daemon/internal/apps"
	"github.com/hardyos/hardyos/daemon/internal/lookalike"
)

// reservedCatalogNames are the built-in catalog's names, now and before the
// rename (decision 570), in their skeleton form (see catalogSkeleton).
var reservedCatalogNames = map[string]bool{catalogSkeleton("HardlineOS"): true, catalogSkeleton("HardyOS"): true}

// smallCapital reports the Latin small capital letters, which only pass for
// ordinary letters in a name.
func smallCapital(r rune) bool {
	switch r {
	case 'ʙ', 'ɢ', 'ʜ', 'ɪ', 'ʟ', 'ɴ', 'ʀ', 'ʏ', 'ɶ':
		return true
	}
	return r >= 0x1D00 && r <= 0x1D22 || r == 'ꜱ' || r == 'ꞯ'
}

// invisibleRune reports characters that change how a name reads without
// showing: format characters (zero-width space and joiners, U+FEFF,
// direction overrides, soft hyphen) and the other default-ignorable ones
// (Hangul fillers, the combining grapheme joiner, variation selectors).
func invisibleRune(r rune) bool {
	return unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) ||
		unicode.Is(unicode.Variation_Selector, r)
}

// cjkScripts are the scripts that are written together with Han (and
// Latin) in Japanese, Chinese and Korean text: UTS #39's "highly
// restrictive" level allows Latin with Han and Hiragana and Katakana, with
// Han and Bopomofo, or with Han and Hangul.
var cjkScripts = []*unicode.RangeTable{unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Bopomofo, unicode.Hangul}

// letterScript is the script of a letter or digit, nil for Common and
// Inherited ones (ASCII digits, combining marks) and for anything else.
func letterScript(r rune) *unicode.RangeTable {
	if !unicode.IsLetter(r) && !unicode.IsDigit(r) || unicode.Is(unicode.Common, r) || unicode.Is(unicode.Inherited, r) {
		return nil
	}
	if unicode.Is(unicode.Latin, r) {
		return unicode.Latin
	}
	for _, t := range unicode.Scripts {
		if unicode.Is(t, r) {
			return t
		}
	}
	return nil
}

// mixedScript reports a name that mixes Latin letters with letters or
// digits of any other script (Cyrillic, Greek, Lisu, Coptic, Canadian
// Syllabics, ...), or with Latin small capitals or regional indicator
// letters. The one exception is UTS #39's "highly restrictive" set: Latin
// with Han, Hiragana and Katakana (Japanese), Han and Bopomofo (Chinese) or
// Han and Hangul (Korean). A name in one script other than Latin (with
// Common characters such as digits, spaces and punctuation) is fine.
func mixedScript(name string) bool {
	latin, tricks := false, false
	others := map[*unicode.RangeTable]bool{}
	for _, r := range name {
		if _, ok := regionalIndicator(r); ok || smallCapital(r) {
			tricks = true
			continue
		}
		switch t := letterScript(r); t {
		case nil:
		case unicode.Latin:
			latin = true
		default:
			others[t] = true
		}
	}
	if !latin {
		return false
	}
	if tricks {
		return true
	}
	if len(others) == 0 {
		return false
	}
	for _, t := range cjkScripts {
		delete(others, t)
	}
	return len(others) > 0 || mixedCJK(name)
}

// mixedCJK reports a name that mixes the CJK scripts in a way no language
// does: Hiragana or Katakana with Bopomofo or Hangul, or Bopomofo with
// Hangul.
func mixedCJK(name string) bool {
	has := func(t *unicode.RangeTable) bool {
		return strings.IndexFunc(name, func(r rune) bool { return unicode.Is(t, r) }) >= 0
	}
	japanese := has(unicode.Hiragana) || has(unicode.Katakana)
	n := 0
	for _, b := range []bool{japanese, has(unicode.Bopomofo), has(unicode.Hangul)} {
		if b {
			n++
		}
	}
	return n > 1
}

// catalogSkeleton reduces a name to what it looks like (lookalike.Skeleton:
// "Hardline OS", "hardline-os" and "Hard|ine OS" all become "hardllneos").
func catalogSkeleton(name string) string { return lookalike.Skeleton(name) }

// regionalIndicator maps the regional indicator symbols (flag letters) to a-z.
func regionalIndicator(r rune) (rune, bool) { return lookalike.RegionalIndicator(r) }

// sameCatalogName reports two names that look the same: equal
// lookalike.Confusable forms (other scripts' look-alikes, case, accents and
// punctuation ignored, but not digits for letters or i/I/l, so "Mail" and
// "Mall" are two names), or (for names without letters or digits) equal
// ignoring case. The reserved-name check uses the stricter skeleton.
func sameCatalogName(a, b string) bool {
	sa, sb := lookalike.Confusable(a), lookalike.Confusable(b)
	if sa == "" || sb == "" {
		return strings.EqualFold(a, b)
	}
	return sa == sb
}

// checkCatalogName checks the name a new catalog's index gives itself.
func checkCatalogName(name string) error {
	if name == "" || len(name) > 60 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return apps.Problems{"the catalog needs a name of 1-60 characters"}
	}
	if strings.IndexFunc(name, invisibleRune) >= 0 {
		return apps.Problems{"the catalog's name has invisible characters (such as zero-width spaces or direction marks)"}
	}
	if reservedCatalogNames[catalogSkeleton(name)] {
		return apps.Problems{`a third-party catalog can't be called "HardlineOS" (or "HardyOS"), however it's written`}
	}
	if mixedScript(norm.NFKC.String(name)) {
		return apps.Problems{"the catalog's name mixes Latin letters with letters of another script (such as Cyrillic, Greek or Lisu), small capitals or flag letters"}
	}
	return nil
}
