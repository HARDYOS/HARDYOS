// Package lookalike reduces names to what they look like, so names that
// only differ by look-alike characters (Cyrillic or Greek letters, digits
// for letters, full-width forms, accents, punctuation) compare equal. The App
// Store uses it for catalog names (decision 571) and account requests for
// usernames (decision 591).
package lookalike

import (
	"strings"
	"unicode"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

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

// RegionalIndicator maps the regional indicator symbols (flag letters,
// U+1F1E6-U+1F1FF) to a-z.
func RegionalIndicator(r rune) (rune, bool) {
	if r >= 0x1F1E6 && r <= 0x1F1FF {
		return 'a' + (r - 0x1F1E6), true
	}
	return r, false
}

// Skeleton reduces a name to what it looks like: NFKC (full-width and other
// compatibility forms become plain letters), case-folded, accents dropped,
// look-alikes mapped (see confusables), and everything but letters and
// digits dropped ("Hardline OS" and "hardline-os" both become
// "hardllneos"; "Adm1n" and "admin" both "admln").
func Skeleton(name string) string {
	s := cases.Fold().String(norm.NFKC.String(name))
	var b strings.Builder
	for _, r := range norm.NFD.String(s) { // NFD splits accents off, which then drop out
		if c, ok := RegionalIndicator(r); ok {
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
