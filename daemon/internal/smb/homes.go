package smb

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/shares"
	"github.com/hardyos/hardyos/daemon/internal/zfs"
	"golang.org/x/sys/unix"
)

// Home folders: <pool>/homes holds one dataset per domain account,
// <pool>/homes/<netbios>.<user> (lower case), owned by the account with mode
// 0700. Samba's [homes] finds them through winbind's template homedir, so
// nothing runs as root when someone connects.

// HomesDataset is the parent of the home folders on a pool.
func HomesDataset(pool string) string { return pool + "/homes" }

var (
	samRE      = regexp.MustCompile(`(?m)^sAMAccountName:\s*(\S.*?)\s*$`)
	homeUserRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// noHome are accounts that never get a home folder.
var noHome = map[string]bool{"krbtgt": true, "guest": true}

// HomeName is a domain account's home dataset's last part: home.alice.
func HomeName(netbios, user string) string {
	return strings.ToLower(netbios) + "." + strings.ToLower(user)
}

// homesRoot makes <pool>/homes if needed and returns where it's mounted.
func (m *Manager) homesRoot(ctx context.Context, pool string) (string, error) {
	if err := zfs.ValidPoolName(pool); err != nil {
		return "", err
	}
	ds := HomesDataset(pool)
	if res, err := m.Runner.Run(ctx, nil, "zfs", "list", "-H", "-o", "name", ds); err != nil || res.ExitCode != 0 {
		if _, err := m.sysOutput(ctx, "zfs", "create", "-o", "acltype=posixacl", "-o", "xattr=sa", "-o", "aclinherit=passthrough",
			"-o", "devices=off", "-o", "setuid=off", "-o", "org.hardyos:role=homes", ds); err != nil {
			return "", fmt.Errorf("creating %s: %w", ds, err)
		}
	}
	out, err := m.sysOutput(ctx, "zfs", "get", "-H", "-o", "value", "mounted,mountpoint", ds)
	if err != nil {
		return "", err
	}
	f := strings.Fields(string(out))
	if len(f) != 2 || f[0] != "yes" || !filepath.IsAbs(f[1]) || filepath.Clean(f[1]) != f[1] || strings.ContainsAny(f[1], "%\\\" ") {
		return "", fmt.Errorf("%s isn't mounted", ds)
	}
	// The pool says where it's mounted; the kernel must agree before root
	// changes anything there.
	dev, err := m.verifyMount(f[1], ds)
	if err != nil {
		return "", fmt.Errorf("%s: %w", ds, err)
	}
	fd, err := shares.OpenRoot(f[1], dev, unix.O_RDONLY)
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	// People may pass through to their own folder, not list the others.
	if err := unix.Fchmod(fd, 0o711); err != nil {
		return "", err
	}
	return f[1], nil
}

// enabledUsers lists the domain's turned-on accounts, asked with this
// server's machine account.
func (m *Manager) enabledUsers(ctx context.Context) ([]string, error) {
	sctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, err := m.net(sctx, "ads", "search", "-P",
		"(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))", "sAMAccountName")
	if err != nil {
		return nil, err
	}
	var users []string
	for _, mm := range samRE.FindAllSubmatch(out, -1) {
		u := strings.ToLower(string(mm[1]))
		if homeUserRE.MatchString(u) && !strings.HasSuffix(u, "$") && !noHome[u] {
			users = append(users, u)
		}
	}
	return users, nil
}

// makeHomes creates the home folders that don't exist yet. Existing ones
// are never changed or removed (a turned-off account keeps its files).
func (m *Manager) makeHomes(ctx context.Context, d *Domain, h HomesSettings, mount string) error {
	users, err := m.enabledUsers(ctx)
	if err != nil {
		return err
	}
	parent := HomesDataset(h.Pool)
	out, err := m.sysOutput(ctx, "zfs", "list", "-H", "-o", "name", "-d", "1", "-r", parent)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		have[strings.TrimSpace(l)] = true
	}
	names := m.names(ctx)
	var first error
	for _, u := range users {
		ds := parent + "/" + HomeName(d.NetBIOS, u)
		if have[ds] || zfs.ValidDatasetName(ds) != nil {
			continue
		}
		if err := m.makeHome(ctx, d, mount, parent, u, names, h.QuotaBytes); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// makeHome creates one account's home folder: its dataset (with the
// quota, 0 for none), owned by the account and Domain Users, mode 0700.
func (m *Manager) makeHome(ctx context.Context, d *Domain, mount, parent, u string, names Resolver, quota uint64) error {
	ds := parent + "/" + HomeName(d.NetBIOS, u)
	account := strings.ToUpper(d.NetBIOS) + `\` + u
	uid, err := names.UserID(account)
	if err != nil {
		return err
	}
	gid, err := names.GroupID(strings.ToUpper(d.NetBIOS) + `\` + domainUsersGroup)
	if err != nil {
		return err
	}
	args := []string{"create", "-o", "org.hardyos:home=" + account}
	if quota > 0 {
		args = append(args, "-o", "quota="+strconv.FormatUint(quota, 10))
	}
	if _, err := m.sysOutput(ctx, "zfs", append(args, ds)...); err != nil {
		return err
	}
	// Root changes the new folder only once the kernel says it is that
	// dataset's mount, through a descriptor that doesn't follow links.
	p := filepath.Join(mount, HomeName(d.NetBIOS, u))
	dev, err := m.verifyMount(p, ds)
	if err != nil {
		return fmt.Errorf("%s: %w", ds, err)
	}
	fd, err := shares.OpenRoot(p, dev, unix.O_RDONLY)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Fchown(fd, int(uid), int(gid)); err != nil {
		return err
	}
	if err := unix.Fchmod(fd, 0o700); err != nil {
		return err
	}
	m.log().Info("home folder created", "account", account, "dataset", ds)
	return nil
}

// HomeArgs names one domain account's home folder for EnsureHome, with
// the quota it gets (nil: File Services' default; 0: none).
type HomeArgs struct {
	Username   string  `json:"username"`
	QuotaBytes *uint64 `json:"quotaBytes,omitempty"`
}

// HomeResult says what EnsureHome did.
type HomeResult struct {
	Dataset    string `json:"dataset"`
	Created    bool   `json:"created"`
	QuotaBytes uint64 `json:"quotaBytes"`
}

// MaxHomeQuota bounds a home folder's quota (1 PiB).
const MaxHomeQuota = 1 << 50

// EnsureHome makes one turned-on domain account's home folder now (an
// approved account request, decision 592) instead of at the next 10-minute
// pass, and sets its quota. A home folder that exists keeps its files; its
// quota changes only when it is the account's own (org.hardyos:home names
// it). It never removes anything.
func (m *Manager) EnsureHome(ctx context.Context, a HomeArgs) (*HomeResult, error) {
	u := strings.ToLower(strings.TrimSpace(a.Username))
	if !homeUserRE.MatchString(u) || noHome[u] || strings.HasSuffix(u, "$") || len(u) > 20 {
		return nil, invalid("%q isn't a domain account name", a.Username)
	}
	if a.QuotaBytes != nil && *a.QuotaBytes != 0 && (*a.QuotaBytes < 1<<20 || *a.QuotaBytes > MaxHomeQuota) {
		return nil, invalid("the home folder quota is at least 1 MB and at most 1 PB, or 0 for none")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.loadState()
	if !st.Joined || !m.installed() {
		return nil, invalid("this server's file sharing hasn't joined the domain (Control Panel › File Services)")
	}
	set := m.loadSettings()
	if !set.Homes.Enabled || set.Homes.Pool == "" {
		return nil, invalid("home folders are off (Control Panel › File Services)")
	}
	dom := m.domainNow(st)
	mount, err := m.homesRoot(ctx, set.Homes.Pool)
	if err != nil {
		return nil, err
	}
	users, err := m.enabledUsers(ctx)
	if err != nil {
		return nil, err
	}
	found := false
	for _, x := range users {
		found = found || x == u
	}
	if !found {
		return nil, invalid("the domain has no turned-on account %s", u)
	}
	quota := set.Homes.QuotaBytes
	if a.QuotaBytes != nil {
		quota = *a.QuotaBytes
	}
	parent := HomesDataset(set.Homes.Pool)
	ds := parent + "/" + HomeName(dom.NetBIOS, u)
	if err := zfs.ValidDatasetName(ds); err != nil {
		return nil, invalid("%s can't have a home folder", u)
	}
	account := strings.ToUpper(dom.NetBIOS) + `\` + u
	res := &HomeResult{Dataset: ds, QuotaBytes: quota}
	if r, err := m.Runner.Run(ctx, nil, "zfs", "list", "-H", "-o", "name", ds); err == nil && r.ExitCode == 0 {
		out, err := m.sysOutput(ctx, "zfs", "get", "-H", "-o", "value", "org.hardyos:home", ds)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(strings.TrimSpace(string(out)), account) {
			return nil, fmt.Errorf("%s exists but isn't %s's home folder; it was left alone", ds, account)
		}
		if a.QuotaBytes != nil {
			v := "none"
			if quota > 0 {
				v = strconv.FormatUint(quota, 10)
			}
			if _, err := m.sysOutput(ctx, "zfs", "set", "quota="+v, ds); err != nil {
				return nil, err
			}
		}
		return res, nil
	}
	if err := m.makeHome(ctx, dom, mount, parent, u, m.names(ctx), quota); err != nil {
		return nil, err
	}
	res.Created = true
	return res, nil
}
