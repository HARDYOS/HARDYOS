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
var reservedCatalogNames = map[string]bool{catalogSkeleton("HardlineOS"): true, catalogSkeleton("HardyOS"): true}

// confusables maps characters that look like Latin letters (after case
// folding) to the letter: Cyrillic and Greek look-alikes, digits and the
// I/l family (0 o, 1 l, i l, ı l, ǀ l, Greek iota l, 5 s), Latin small
// capitals and regional indicator symbols. It covers what can spell the
// reserved names and a little more; it isn't Unicode's full table. Both
// sides of a comparison go through it, so "HardlineOS" itself becomes
// "hardllneos".
var confusables = map[rune]rune{
	// Cyrillic
	'а': 'a', 'в': 'b', 'с': 'c', 'ԁ': 'd', 'е': 'e', 'ё': 'e', 'һ': 'h', 'н': 'h',
	'і': 'l', 'ї': 'l', 'ј': 'j', 'к': 'k', 'ӏ': 'l', 'м': 'm', 'п': 'n', 'о': 'o',
	'р': 'p', 'ԛ': 'q', 'г': 'r', 'ѕ': 's', 'т': 't', 'ц': 'u', 'ѵ': 'v', 'ԝ': 'w',
	'х': 'x', 'у': 'y', 'з': 'z',
	// Greek
	'α': 'a', 'β': 'b', 'ϲ': 'c', 'δ': 'd', 'ε': 'e', 'η': 'h', 'ι': 'l', 'ϳ': 'j',
	'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'γ': 'y',
	'ζ': 'z', 'μ': 'm', 'λ': 'l',
	// Digits and the I/l family
	'0': 'o', '1': 'l', '5': 's', 'i': 'l', 'ı': 'l', 'ǀ': 'l', 'ɩ': 'l',
	// Latin small capitals (IPA extensions and phonetic extensions)
	'ʙ': 'b', 'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'l', 'ʟ': 'l', 'ɴ': 'n', 'ʀ': 'r', 'ʏ': 'y',
	'ᴀ': 'a', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e', 'ᴊ': 'j', 'ᴋ': 'k', 'ᴍ': 'm', 'ᴏ': 'o',
	'ᴘ': 'p', 'ꜱ': 's', 'ᴛ': 't', 'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ᴢ': 'z',
}

// regionalIndicator maps the regional indicator symbols (flag letters,
// U+1F1E6-U+1F1FF) to a-z.
func regionalIndicator(r rune) (rune, bool) {
	if r >= 0x1F1E6 && r <= 0x1F1FF {
		return 'a' + (r - 0x1F1E6), true
	}
	return r, false
}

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

// catalogSkeleton reduces a name to what it looks like: NFKC (full-width
// and other compatibility forms become plain letters), case-folded, accents
// dropped, look-alikes mapped (see confusables), and everything but letters
// and digits dropped ("Hardline OS" and "hardline-os" both become
// "hardllneos").
func catalogSkeleton(name string) string {
	s := cases.Fold().String(norm.NFKC.String(name))
	var b strings.Builder
	for _, r := range norm.NFD.String(s) { // NFD splits accents off, which then drop out
		if c, ok := regionalIndicator(r); ok {
			r = c
		}
		if c, ok := confusables[r]; ok {
			r = c
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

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
