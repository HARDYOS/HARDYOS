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

// lookalikeScripts are the scripts with letters that pass for Latin ones.
var lookalikeScripts = []*unicode.RangeTable{unicode.Cyrillic, unicode.Greek, unicode.Armenian, unicode.Cherokee}

// mixedScript reports a name that mixes Latin letters with Cyrillic, Greek,
// Armenian or Cherokee ones, or with Latin small capitals or regional
// indicator letters. A name in one of those scripts alone (or in any other
// script, with or without Latin) is fine.
func mixedScript(name string) bool {
	latin, other, tricks := false, false, false
	for _, r := range name {
		if _, ok := regionalIndicator(r); ok || smallCapital(r) {
			tricks = true
			continue
		}
		if unicode.Is(unicode.Latin, r) {
			latin = true
			continue
		}
		for _, t := range lookalikeScripts {
			if unicode.Is(t, r) {
				other = true
			}
		}
	}
	return latin && (other || tricks)
}

// catalogSkeleton reduces a name to what it looks like (lookalike.Skeleton:
// "Hardline OS" and "hardline-os" both become "hardllneos").
func catalogSkeleton(name string) string { return lookalike.Skeleton(name) }

// regionalIndicator maps the regional indicator symbols (flag letters) to a-z.
func regionalIndicator(r rune) (rune, bool) { return lookalike.RegionalIndicator(r) }

// sameCatalogName reports two names that look the same: equal skeletons,
// or (for names without letters or digits) equal ignoring case.
func sameCatalogName(a, b string) bool {
	sa, sb := catalogSkeleton(a), catalogSkeleton(b)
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
		return apps.Problems{"the catalog's name mixes Latin letters with look-alike letters of another script (Cyrillic, Greek, Armenian, Cherokee, small capitals or flag letters)"}
	}
	return nil
}
