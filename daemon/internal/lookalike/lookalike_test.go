package lookalike

import "testing"

func TestSkeleton(t *testing.T) {
	for in, want := range map[string]string{
		"HardlineOS":  "hardllneos",
		"ꓧꓮꓣꓓꓡꓲꓠꓰꓳꓢ":  "hardllneos", // Lisu
		"ⲎⲀrdlineOS":  "hardllneos", // Coptic H and A
		"ᕼardyOS":     "hardyos",    // Canadian Syllabics H
		"Hard|ine OS": "hardllneos",
		"Hard｜ineOS":  "hardllneos",
		"Hard∣ineOS":  "hardllneos",
		"Hard│ineOS":  "hardllneos",
		"Adm1n":       "admln",
		"Café":        "cafe",
	} {
		if got := Skeleton(in); got != want {
			t.Errorf("Skeleton(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestConfusableKeepsDigitsAndIL(t *testing.T) {
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{"Mail", "Mall", false},
		{"MAIL", "mall", false},
		{"Lab10", "LabIO", false},
		{"Fr1ends", "Friends", false},
		{"Friends", "Friеnds", true}, // Cyrillic е
		{"Friends", "ꓝriends", true}, // Lisu F
		{"FRIENDS!", "friends", true},
		{"Ｍａｉｌ", "mail", true},
	} {
		if got := Confusable(c.a) == Confusable(c.b); got != c.same {
			t.Errorf("Confusable(%q) = %q, Confusable(%q) = %q", c.a, Confusable(c.a), c.b, Confusable(c.b))
		}
	}
}
