// Package signup keeps account requests made on the sign-in page (family
// sign-up with administrator approval, decisions 590-594): their checks,
// their records, and the provisioning an approval runs.
//
// Nothing here can sign anyone in. A request holds an Argon2id hash of the
// password asked for (the scheme of local accounts) until an approval hands
// it to the new local account, or to a claim the first sign-in of a new
// domain account uses (claims.go), and it is cleared the moment it isn't
// needed.
package signup

import (
	"errors"
	"net/mail"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/lookalike"
)

// Field limits.
const (
	MaxUsername    = 20 // a domain account's sAMAccountName holds 20
	MaxDisplayName = 64
	MaxEmail       = 254
	MaxNote        = 500
	MaxReason      = 500
)

// Errors a person may see. ErrNameUnavailable is deliberately the same for
// a reserved name, a look-alike of one, an existing account and another
// request (decision 591): it says no more than that the name can't be used.
var (
	ErrNameUnavailable = errors.New("that username can't be used; please choose another")
	ErrBadUsername     = errors.New("usernames are 2-20 characters: lower-case letters, digits, '.', '-' or '_', starting with a letter")
	ErrBadDisplayName  = errors.New("enter your name (at most 64 characters)")
	ErrBadEmail        = errors.New("that isn't an e-mail address")
	ErrNoteTooLong     = errors.New("the note is at most 500 characters")
	ErrPasswordClasses = errors.New("the password needs three of: lower-case letters, upper-case letters, digits, symbols")
	ErrPasswordName    = errors.New("the password can't contain the username")
	ErrPasswordLong    = errors.New("the password is at most 256 characters")
)

var usernameRE = regexp.MustCompile(`^[a-z][a-z0-9._-]{1,19}$`)

// NormalizeUsername lower-cases and checks a requested username. The
// rules are where local accounts' (auth.NormalizeUsername) and domain
// accounts' (sAMAccountName, 20 characters, no trailing dot) meet, so an
// approval can make either kind of account.
func NormalizeUsername(name string) (string, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	if !usernameRE.MatchString(n) || strings.HasSuffix(n, ".") || strings.Contains(n, "..") {
		return "", ErrBadUsername
	}
	if _, err := auth.NormalizeUsername(n); err != nil {
		return "", ErrNameUnavailable // auth's own reserved names
	}
	return n, nil
}

// leet maps the digits that pass for letters in a username (lookalike's
// table already has 0, 1 and 5).
var leet = strings.NewReplacer("4", "a", "3", "e", "7", "t", "8", "b", "9", "g", "6", "b", "2", "z")

// Skeleton is what a username looks like: lookalike.Skeleton after the
// digits that pass for letters are mapped, with "rn" read as "m", "cl" as
// "d" and "vv" as "w". "Adm1n", "4dmin", "aclmin" and "a.d.m.i.n" are all
// "admln".
func Skeleton(name string) string {
	s := lookalike.Skeleton(leet.Replace(strings.ToLower(name)))
	s = strings.ReplaceAll(s, "rn", "m")
	s = strings.ReplaceAll(s, "cl", "d")
	return strings.ReplaceAll(s, "vv", "w")
}

// reservedNames can't be asked for, nor anything that looks like them:
// system and service accounts, the domain's built-in accounts and groups,
// and HardlineOS's own names.
var reservedNames = []string{
	// People with power and HardlineOS itself.
	"admin", "administrator", "administrators", "root", "superuser", "sudo", "wheel", "operator",
	"guest", "guests", "krbtgt", "hardyd", "hardyos", "hardline", "hardlineos", "system", "service",
	"services", "support", "security", "owner", "sysadmin", "webmaster", "hostmaster", "postmaster",
	"abuse", "noreply", "no-reply", "mailer-daemon", "everyone", "nobody", "anonymous", "user", "users",
	// Debian and service accounts.
	"daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp", "proxy", "www-data",
	"backup", "list", "irc", "gnats", "sshd", "messagebus", "systemd-network", "systemd-resolve",
	"systemd-timesync", "systemd-journal", "polkitd", "postfix", "dovecot", "dovenull", "vmail",
	"radicale", "opendkim", "libvirt", "libvirt-qemu", "libvirt-dnsmasq", "qemu", "kvm", "docker",
	"dnsmasq", "statd", "avahi", "tss", "ntp", "chrony", "_chrony", "uuidd", "tcpdump", "netbird",
	"hardyos-files", "hardyos-dc", "samba", "winbind", "immich", "onlyoffice", "roundcube",
	// The domain's built-in accounts and groups (Samba's names).
	"domain admins", "domain users", "domain guests", "domain computers", "domain controllers",
	"schema admins", "enterprise admins", "group policy creator owners", "cert publishers",
	"dnsadmins", "dnsupdateproxy", "ras and ias servers", "allowed rodc password replication group",
	"denied rodc password replication group", "read-only domain controllers",
	"enterprise read-only domain controllers", "cloneable domain controllers", "protected users",
	"key admins", "enterprise key admins", "hardyos admins", "hardlineos admins",
	"account operators", "server operators", "print operators", "backup operators", "replicator",
	"remote desktop users", "network configuration operators", "performance monitor users",
	"performance log users", "distributed com users", "iis_iusrs", "cryptographic operators",
	"event log readers", "certificate service dcom access", "incoming forest trust builders",
	"pre-windows 2000 compatible access", "windows authorization access group",
	"terminal server license servers", "authenticated users", "dns",
	// Windows' well-known accounts.
	"localsystem", "networkservice", "localservice", "defaultaccount", "wdagutilityaccount",
	"trustedinstaller", "system32", "krbtgt_",
}

// reservedParts can't appear anywhere in a username's skeleton ("myadmin",
// "hardyos2"), and reservedPrefixes can't start one ("root2", "system-x").
var (
	reservedParts    = []string{"admln", "adm", "hardyos", "hardllne", "krbtgt", "postmaster", "superuser", "sysadmln"}
	reservedPrefixes = []string{"root", "system", "servlce", "guest", "hardyd", "domaln", "enterprlse", "schema"}
)

var reservedSkeletons = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range reservedNames {
		m[Skeleton(n)] = true
	}
	return m
}()

// Reserved reports whether a (normalized) username is a reserved name or
// looks like one.
func Reserved(name string) bool {
	sk := Skeleton(name)
	if sk == "" || reservedSkeletons[sk] {
		return true
	}
	for _, p := range reservedParts {
		if strings.Contains(sk, p) {
			return true
		}
	}
	for _, p := range reservedPrefixes {
		if strings.HasPrefix(sk, p) {
			return true
		}
	}
	return false
}

// SameName reports two names that look the same (equal skeletons).
func SameName(a, b string) bool {
	sa, sb := Skeleton(a), Skeleton(b)
	return sa != "" && sa == sb
}

// CheckPassword checks a requested password against both policies an
// approval may need: local accounts' (auth.ValidatePassword: at least 10
// characters) and the domain's default complexity (three character
// classes, at most 256 characters, not containing the username).
func CheckPassword(pw, username string) error {
	if err := auth.ValidatePassword(pw); err != nil {
		return err
	}
	if len(pw) > 256 {
		return ErrPasswordLong
	}
	var lower, upper, digit, other bool
	for _, r := range pw {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		default:
			other = true
		}
	}
	n := 0
	for _, b := range []bool{lower, upper, digit, other} {
		if b {
			n++
		}
	}
	if n < 3 {
		return ErrPasswordClasses
	}
	if len(username) >= 3 && strings.Contains(strings.ToLower(pw), strings.ToLower(username)) {
		return ErrPasswordName
	}
	return nil
}

// CleanDisplayName checks a person's name: 1-64 characters, no control or
// invisible characters.
func CleanDisplayName(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || utf8.RuneCountInString(s) > MaxDisplayName || !utf8.ValidString(s) || hasControl(s) {
		return "", ErrBadDisplayName
	}
	return s, nil
}

// CleanEmail checks an optional contact address: one plain address, no
// name part, no line breaks.
func CleanEmail(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if len(s) > MaxEmail || hasControl(s) || strings.ContainsAny(s, "<>,; \"") {
		return "", ErrBadEmail
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s || !strings.Contains(s[strings.LastIndexByte(s, '@')+1:], ".") {
		return "", ErrBadEmail
	}
	return s, nil
}

// CleanNote checks the optional note to the administrator: at most 500
// characters; line breaks and tabs are kept, other control characters
// aren't.
func CleanNote(s string) (string, error) {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > MaxNote || !utf8.ValidString(s) {
		return "", ErrNoteTooLong
	}
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s), nil
}

func hasControl(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) >= 0
}
