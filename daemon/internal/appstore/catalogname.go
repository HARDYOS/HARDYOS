package appstore

import (
	"strings"
	"unicode"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"github.com/hardyos/hardyos/daemon/internal/apps"
)

// reservedCatalogNames are the built-in catalog's names, now and before the
// rename (decision 570), in their skeleton form (see catalogSkeleton).
var reservedCatalogNames = map[string]bool{"hardlineos": true, "hardyos": true}

// confusables maps Cyrillic and Greek letters that look like Latin ones
// (after case folding) to the Latin letter. It covers what can spell the
// reserved names and a little more; it isn't Unicode's full table.
var confusables = map[rune]rune{
	// Cyrillic
	'а': 'a', 'в': 'b', 'с': 'c', 'ԁ': 'd', 'е': 'e', 'ё': 'e', 'һ': 'h', 'н': 'h',
	'і': 'i', 'ї': 'i', 'ј': 'j', 'к': 'k', 'ӏ': 'l', 'м': 'm', 'п': 'n', 'о': 'o',
	'р': 'p', 'ԛ': 'q', 'г': 'r', 'ѕ': 's', 'т': 't', 'ц': 'u', 'ѵ': 'v', 'ԝ': 'w',
	'х': 'x', 'у': 'y', 'з': 'z',
	// Greek
	'α': 'a', 'β': 'b', 'ϲ': 'c', 'δ': 'd', 'ε': 'e', 'η': 'h', 'ι': 'i', 'ϳ': 'j',
	'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'γ': 'y',
	'ζ': 'z', 'μ': 'm', 'λ': 'l',
}

// invisibleRune reports characters that change how a name reads without
// showing: format characters (zero-width space and joiners, U+FEFF,
// direction overrides, soft hyphen) and the other default-ignorable ones
// (Hangul fillers, the combining grapheme joiner, variation selectors).
func invisibleRune(r rune) bool {
	return unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) ||
		unicode.Is(unicode.Variation_Selector, r)
}

// catalogSkeleton reduces a name to what it looks like: NFKC (full-width
// and other compatibility forms become plain letters), case-folded,
// look-alike Cyrillic and Greek letters mapped to Latin, and everything
// but letters and digits dropped ("Hardline OS" and "hardline-os" become
// "hardlineos").
func catalogSkeleton(name string) string {
	s := cases.Fold().String(norm.NFKC.String(name))
	var b strings.Builder
	for _, r := range norm.NFD.String(s) { // NFD splits accents off, which then drop out
		if c, ok := confusables[r]; ok {
			r = c
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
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
	return nil
}
