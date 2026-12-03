#!/bin/bash
# shellcheck disable=SC2054 # commas are part of QEMU's options
# Upgrade test: install an older HardyOS release in QEMU, give it the state a
# family server has, update it to this tree's build through Control Panel ›
# Updates (an uploaded .hupd, the way a real server is updated), restart and
# check that everything carried over and still works.
#
#   1. install the old ISO (static address 10.0.2.15, router 10.0.2.3, so
#      this client at 10.0.2.2 is a computer at home, not the router)
#   2. old version: pool, settings backup, time zone, terminal, a domain
#      with alice and bob (group Family), the file server joined, a local
#      family account, a shared folder with files, access rules, SMB, NFS
#      and snapshots, a snapshot policy, an uploaded Docker app serving
#      that folder, a VM on the home network (started if KVM works inside)
#   3. the same services are tried from outside the VM (SMB with alice and
#      bob, an NFS mount, the app over HTTP, domain and family sign-ins) and
#      the guest's users, failed units and file owners are recorded through
#      the web terminal
#   4. upload the update, restart into it, wait for it to be confirmed
#   5. check: every migration applied, hardyd and hardyd-priv healthy, no
#      failed units, settings and data intact, the services above still
#      work (anything that worked before must work after), file owners
#      under /var/lib/hardyos unchanged, and two-factor sign-in's rollout
#      for an existing administrator: a grace period at home, no first-boot
#      setup code on the console
#
# Checks after the update don't stop at the first failure: every problem is
# listed at the end (exit 1 if any).
#
# Usage: os/upgrade-test.sh <old.iso> <new.hupd> <upgtest.hardyapp> <signer.pub>
#
# signer.pub is the public key new.hupd is signed with. It's put into the old
# server's /etc/hardyos/trusted-keys.d (as root, through the web terminal)
# just before the update, so neither build has to carry a test key.
# Needs qemu-system-x86_64, OVMF, bsdtar, curl, jq, python3 and smbclient;
# NFS checks need sudo and mount.nfs4. KVM makes it fast.
set -euo pipefail
export LC_ALL=C

ISO=$(realpath "$1")
UPDATE=$(realpath "$2")
APP_PKG=$(realpath "$3")
SIGNER_PUB=$(head -n1 "$4")
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
WORK=${UPGRADE_WORK:-$(mktemp -d)}
mkdir -p "$WORK"
PORT=${UPGRADE_PORT:-18543}
SMB_PORT=${UPGRADE_SMB_PORT:-14445}
NFS_PORT=${UPGRADE_NFS_PORT:-12049}
APP_PORT=${UPGRADE_APP_PORT:-18090}
BASE="https://127.0.0.1:$PORT"
API="$BASE/api/v1"
ADMIN_USER=owner
ADMIN_PASS=upgrade-test-password-1
KID_USER=kid
KID_PASS=kid-test-password-1
DOMAIN=home.hardyos-upgrade.net
NB=HOME
ALICE_PASS='Al1ce-Passw0rd!'
BOB_PASS='B0b-Passw0rd!x'
DC_ADMIN_PASS='Upgr-Adm1n-Pass'
HELLO="hello from HardyOS before the update"
OVMF_CODE=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}
OVMF_VARS=${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}
QEMU_PID=
FAILURES=()
WARNINGS=()

log() { printf '\n=== %s\n' "$*"; }
fail() {
  printf '\nFAILED: %s\n' "$*" >&2
  echo "--- last serial output:" >&2
  tail -n 60 "$WORK"/serial-*.log 2>/dev/null | tr -d '\r' | sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' >&2 || true
  exit 1
}
# problem: a failed check after the update; the test goes on and fails at the end.
problem() { printf 'PROBLEM: %s\n' "$*" >&2; FAILURES+=("$*"); }
warn() { printf 'WARNING: %s\n' "$*" >&2; WARNINGS+=("$*"); }
cleanup() {
  stop_vm
  [ -z "${NFS_MNT:-}" ] || sudo umount -l "$NFS_MNT" 2>/dev/null || true
}
trap cleanup EXIT

# --- the VM -------------------------------------------------------------------

accel=(-machine q35)
if [ -w /dev/kvm ]; then accel=(-machine q35,accel=kvm -cpu host); else echo "no KVM: this will be slow"; accel+=(-cpu max); fi

cp "$OVMF_VARS" "$WORK/vars.fd"
for d in boot1 boot2; do qemu-img create -q -f qcow2 "$WORK/$d.qcow2" 20G; done
for d in data1 data2 data3; do qemu-img create -q -f qcow2 "$WORK/$d.qcow2" 8G; done

start_vm() { # start_vm <name> [installer]
  local name=$1
  local fwd="hostfwd=tcp:127.0.0.1:$PORT-:443,hostfwd=tcp:127.0.0.1:$SMB_PORT-:445,hostfwd=tcp:127.0.0.1:$NFS_PORT-:2049,hostfwd=tcp:127.0.0.1:$APP_PORT-:8090"
  local args=(
    "${accel[@]}" -smp 4 -m 6144 -display none -no-reboot
    -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE"
    -drive if=pflash,format=raw,file="$WORK/vars.fd"
    -drive file="$WORK/boot1.qcow2",if=none,id=b1 -device nvme,drive=b1,serial=HARDYBOOT1
    -drive file="$WORK/boot2.qcow2",if=none,id=b2 -device nvme,drive=b2,serial=HARDYBOOT2
    -drive file="$WORK/data1.qcow2",if=none,id=d1 -device virtio-blk-pci,drive=d1,serial=DATA1
    -drive file="$WORK/data2.qcow2",if=none,id=d2 -device virtio-blk-pci,drive=d2,serial=DATA2
    -drive file="$WORK/data3.qcow2",if=none,id=d3 -device virtio-blk-pci,drive=d3,serial=DATA3
    -netdev "user,id=n0,$fwd" -device virtio-net-pci,netdev=n0
    -serial "file:$WORK/serial-$name.log"
  )
  if [ "${2:-}" = installer ]; then
    bsdtar -xf "$ISO" -C "$WORK" live/vmlinuz live/initrd.img
    args+=(-kernel "$WORK/live/vmlinuz" -initrd "$WORK/live/initrd.img"
      -append "boot=live components hostname=hardyos live-config.noautologin console=tty0 console=ttyS0,115200"
      -drive file="$ISO",media=cdrom,if=none,id=cd -device ide-cd,drive=cd)
  fi
  qemu-system-x86_64 "${args[@]}" > "$WORK/qemu-$name.log" 2>&1 &
  QEMU_PID=$!
}

stop_vm() {
  if [ -n "$QEMU_PID" ] && kill -0 "$QEMU_PID" 2>/dev/null; then
    kill "$QEMU_PID" 2>/dev/null || true
    wait "$QEMU_PID" 2>/dev/null || true
  fi
  QEMU_PID=
}

wait_vm_exit() {
  local deadline=$((SECONDS + ${1:-300}))
  while kill -0 "$QEMU_PID" 2>/dev/null; do
    [ $SECONDS -lt $deadline ] || fail "the VM didn't restart"
    sleep 2
  done
  QEMU_PID=
}

serial() { { tr -d '\r' < "$WORK/serial-$1.log"; } 2>/dev/null | sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g'; }

# --- the API ------------------------------------------------------------------

JAR="$WORK/cookies"
api_as() { # api_as JAR METHOD PATH [JSON] -> body; fails on HTTP errors
  local jar=$1 method=$2 path=$3 body=${4:-}
  local out status
  out=$(curl -sk -m 120 -w '\n%{http_code}' -b "$jar" -c "$jar" -X "$method" \
    -H 'X-HardyOS-Request: 1' -H 'Content-Type: application/json' ${body:+--data "$body"} "$API$path") || return 1
  status=${out##*$'\n'}
  out=${out%$'\n'*}
  if [ "$status" -ge 400 ]; then
    echo "$method $path -> $status: $out" >&2
    return 1
  fi
  printf '%s' "$out"
}
api() { api_as "$JAR" "$@"; }

wait_api() {
  local deadline=$((SECONDS + $2))
  until curl -skf -m 10 "$API$1" >/dev/null 2>&1; do
    [ $SECONDS -lt $deadline ] || fail "$API$1 didn't answer in $2 s"
    kill -0 "$QEMU_PID" 2>/dev/null || fail "the VM stopped"
    sleep 3
  done
}

wait_job() { # wait_job ID [SECONDS] -> the job JSON
  local id=$1 deadline=$((SECONDS + ${2:-1200})) j state
  while :; do
    j=$(api GET "/jobs/$id") || fail "reading job $id"
    state=$(jq -r .state <<<"$j")
    case $state in
      succeeded) printf '%s' "$j"; return 0 ;;
      failed | cancelled) fail "job $(jq -r .title <<<"$j") $state: $(jq -r .error <<<"$j")" ;;
    esac
    [ $SECONDS -lt $deadline ] || fail "job $id still $state"
    sleep 5
  done
}
job() { # job METHOD PATH JSON [SECONDS]: start a job and wait for it
  local res
  res=$(api "$1" "$2" "$3") || fail "$1 $2"
  wait_job "$(jq -r .job.id <<<"$res")" "${4:-900}" > /dev/null
}

# login JAR USER PASS -> the sign-in step ("" when signed in)
login() {
  local res
  rm -f "$1"
  res=$(api_as "$1" POST /auth/login "$(jq -nc --arg u "$2" --arg p "$3" '{username:$u, password:$p}')") || return 1
  jq -r '.step // empty' <<<"$res"
}

# gsh LABEL COMMAND: run COMMAND as root on the server through the web
# terminal; output in $WORK/<label>.txt (and on stdout), exit status kept.
gsh() {
  local label=$1 cmd=$2 ticket rc=0
  ticket=$(api POST /terminal/session "$(jq -nc --arg p "$ADMIN_PASS" '{password:$p}')" | jq -r .ticket) || return 1
  python3 -I "$HERE/upgrade/vm-shell.py" "$BASE" "$JAR" "$ticket" "$cmd" > "$WORK/$label.txt" || rc=$?
  cat "$WORK/$label.txt"
  return $rc
}

# --- services tried from outside the VM ------------------------------------------

NFS_MNT=
# probe NAME: run one service check; 0 = works
probe() {
  local out
  case $1 in
    smb-alice-read)
      out=$(smbclient "//127.0.0.1/Family" -p "$SMB_PORT" -U "$NB\\alice%$ALICE_PASS" -c 'get hello.txt -' 2>/dev/null) && grep -qF "$HELLO" <<<"$out" ;;
    smb-alice-write)
      printf 'written by alice\n' > "$WORK/alice.txt" &&
        smbclient "//127.0.0.1/Family" -p "$SMB_PORT" -U "$NB\\alice%$ALICE_PASS" -c "lcd $WORK; put alice.txt alice-$PHASE.txt" >/dev/null 2>&1 ;;
    smb-bob-read-only)
      # bob is in Family (read): he reads, but may not write.
      smbclient "//127.0.0.1/Family" -p "$SMB_PORT" -U "$NB\\bob%$BOB_PASS" -c 'get hello.txt -' 2>/dev/null | grep -qF "$HELLO" &&
        ! smbclient "//127.0.0.1/Family" -p "$SMB_PORT" -U "$NB\\bob%$BOB_PASS" -c "lcd $WORK; put alice.txt bob-$PHASE.txt" >/dev/null 2>&1 ;;
    smb-wrong-password-refused)
      ! smbclient "//127.0.0.1/Family" -p "$SMB_PORT" -U "$NB\\alice%not-her-password" -c 'ls' >/dev/null 2>&1 ;;
    nfs-read)
      local path
      path=$(api GET /shares/family/nfs | jq -r .path) || return 1
      NFS_MNT="$WORK/nfs"
      mkdir -p "$NFS_MNT"
      sudo timeout 60 mount -t nfs4 -o "port=$NFS_PORT,proto=tcp,soft,timeo=50,retrans=2" "127.0.0.1:$path" "$NFS_MNT" 2>"$WORK/nfs-$PHASE.err" || return 1
      local ok=0
      grep -qF "$HELLO" "$NFS_MNT/hello.txt" 2>/dev/null || ok=1
      sudo umount "$NFS_MNT" || sudo umount -l "$NFS_MNT" || true
      return $ok ;;
    app-http)
      out=$(curl -sf -m 20 "http://127.0.0.1:$APP_PORT/hello.txt") && grep -qF "$HELLO" <<<"$out" ;;
    signin-alice)
      [ "$(login "$WORK/alice.jar" "$NB\\alice" "$ALICE_PASS")" = "" ] &&
        api_as "$WORK/alice.jar" GET /auth/me | jq -e '.username | ascii_downcase | contains("alice")' >/dev/null ;;
    signin-kid)
      [ "$(login "$WORK/kid.jar" "$KID_USER" "$KID_PASS")" = "" ] &&
        api_as "$WORK/kid.jar" GET /auth/me | jq -e '.role == "user"' >/dev/null ;;
    vm-running)
      api GET /vms | jq -e '.vms[] | select(.id=="upgvm") | .state == "running"' >/dev/null ;;
    *) echo "unknown probe $1" >&2; return 2 ;;
  esac
}
PROBES=(smb-alice-read smb-alice-write smb-bob-read-only smb-wrong-password-refused nfs-read app-http signin-alice signin-kid vm-running)

# =============================================================================
# 1. Install the old version
# =============================================================================

log "Booting the old installer ($(basename "$ISO"))"
start_vm installer installer
deadline=$((SECONDS + 600))
code=
until [ -n "$code" ]; do
  code=$(serial installer | grep -oE 'enter this code:[[:space:]]+[A-Z0-9]{4}-[A-Z0-9]{4}' | tail -n1 | grep -oE '[A-Z0-9]{4}-[A-Z0-9]{4}' || true)
  [ $SECONDS -lt $deadline ] || fail "no install code on the serial console"
  kill -0 "$QEMU_PID" 2>/dev/null || fail "the installer VM stopped"
  [ -n "$code" ] || sleep 3
done
wait_api /installer 300
api POST /installer/unlock "$(jq -nc --arg c "$code" '{code:$c}')" > /dev/null || fail "unlock"
hw=$(api GET /installer/hardware) || fail "hardware"
mapfile -t boot < <(jq -r '.disks[] | select(.transport=="nvme") | .byId' <<<"$hw" | sort)
[ "${#boot[@]}" -eq 2 ] || fail "expected two NVMe disks, found: ${boot[*]}"
nic=$(jq -r '.nics[0].name' <<<"$hw")
# QEMU's user network answers for 10.0.2.3 too: with it as the router, this
# client (10.0.2.2) is another computer on the LAN, i.e. at home.
plan=$(jq -nc --arg a "${boot[0]}" --arg b "${boot[1]}" --arg n "$nic" \
  '{disks:[$a,$b], hostname:"upgrade", timezone:"Etc/UTC", network:{mode:"static", interface:$n, address:"10.0.2.15/24", gateway:"10.0.2.3", dns:["10.0.2.3"]}}')
api POST /installer/check "$(jq -nc --argjson p "$plan" '{plan:$p}')" > /dev/null || fail "install check"
log "Installing"
api POST /installer/install "$(jq -nc --argjson p "$plan" --arg u "$ADMIN_USER" --arg pw "$ADMIN_PASS" \
  '{plan:$p, admin:{username:$u, displayName:"Owner", password:$pw}, confirmWipe:true}')" > /dev/null || fail "start install"
deadline=$((SECONDS + 1800))
while :; do
  st=$(api GET /installer) || fail "installer status"
  state=$(jq -r '.job.state // "none"' <<<"$st")
  case $state in
    succeeded) break ;;
    failed | cancelled) fail "install $state: $(jq -r .job.error <<<"$st")" ;;
  esac
  [ $SECONDS -lt $deadline ] || fail "install still $state"
  sleep 10
done
api POST /installer/reboot > /dev/null || true
wait_vm_exit 300

# =============================================================================
# 2. The old version, set up like a family server
# =============================================================================

log "Starting the old version"
rm -f "$JAR"
start_vm old
wait_api /health 600
OLD_VERSION=$(curl -sk "$API/version" | jq -r .version)
echo "running $OLD_VERSION"
step=$(login "$JAR" "$ADMIN_USER" "$ADMIN_PASS") || fail "sign-in on the old version"
[ -z "$step" ] || fail "the old version asked for a second step ($step)"

log "Settings: time zone, terminal"
api PUT /system/time '{"timezone":"America/Denver","ntp":true,"ntpServers":[]}' > /dev/null || fail "time zone"
api PUT /terminal/settings '{"enabled":true}' > /dev/null || fail "turn the terminal on"

log "Storage pool, settings backup, snapshot policy"
rec=$(api GET "/storage/recommendation?name=tank") || fail "pool recommendation"
job POST /storage/pools "$(jq -c '{spec:.spec, confirmWipe:true}' <<<"$rec")" 600
job POST /system/backups/run '{}' 300
api POST /storage/snapshot-policies '{"dataset":"tank","frequency":"daily","keep":7,"recursive":false,"enabled":true}' > /dev/null || fail "snapshot policy"

log "Domain, domain accounts, file server"
addr=$(api GET /domain/suggest | jq -r .address) || fail "domain suggestion"
job POST /domain "$(jq -nc --arg d "$DOMAIN" --arg p "$DC_ADMIN_PASS" --arg a "$addr" '{domain:$d, adminPassword:$p, address:$a}')" 900
deadline=$((SECONDS + 180))
until api GET /domain | jq -e '.running and .responding' > /dev/null; do
  [ $SECONDS -lt $deadline ] || fail "the domain controller isn't answering"
  sleep 5
done
api POST /domain/users "$(jq -nc --arg p "$ALICE_PASS" '{username:"alice", givenName:"Alice", surname:"Hardy", password:$p}')" > /dev/null || fail "domain user alice"
api POST /domain/users "$(jq -nc --arg p "$BOB_PASS" '{username:"bob", givenName:"Bob", surname:"Hardy", password:$p}')" > /dev/null || fail "domain user bob"
api POST /domain/groups '{"name":"Family","members":["alice","bob"]}' > /dev/null || fail "domain group Family"
# Creating the domain joins the file server to it; join by hand only if
# that step didn't.
if ! api GET /files | jq -e '.joined' > /dev/null; then
  job POST /files/join "$(jq -nc --arg p "$DC_ADMIN_PASS" '{adminPassword:$p}')" 600
fi
job PATCH /files/settings '{"smbEnabled":true}' 300

log "Local family account"
api POST /users "$(jq -nc --arg u "$KID_USER" --arg p "$KID_PASS" '{username:$u, password:$p, displayName:"Kid", role:"user"}')" > /dev/null || fail "local account"

log "Shared folder with access rules, SMB, NFS and snapshots"
share=$(jq -nc --arg a "$NB\\alice" --arg f "$NB\\Family" --arg k "$KID_USER" '{
  pool:"tank", name:"Family", id:"family", description:"Upgrade test folder", recycle:true, guest:false,
  access:[{kind:"user", name:$a, level:"write"}, {kind:"group", name:$f, level:"read"}, {kind:"user", name:$k, level:"read"}],
  subfolders:["Photos"],
  services:{smb:{enabled:true, timeMachine:false, timeMachineMaxBytes:0, previousVersions:true},
            nfs:{enabled:true, clients:[{client:"10.0.2.2", access:"write"}]},
            snapshots:{hourly:0, daily:7, weekly:0, monthly:0}, sftp:false, webdav:false}}')
job POST /shares "$share" 600
# Files are written by alice (File Manager, as a domain account with write
# access); v0.4.0 refused the administrator here (no_access).
step=$(login "$WORK/alice.jar" "$NB\\alice" "$ALICE_PASS") || fail "alice's sign-in on the old version"
[ -z "$step" ] || fail "alice was asked for a second step ($step) on the old version"
up=$(api_as "$WORK/alice.jar" POST /files/upload "$(jq -nc --arg s "$HELLO" '{share:"family", path:"hello.txt", size:($s | length + 1)}')") || fail "start upload"
curl -sk -m 60 -b "$WORK/alice.jar" -X PUT -H 'X-HardyOS-Request: 1' -H 'Content-Type: application/octet-stream' \
  --data-binary "$HELLO"$'\n' "$API/files/upload/$(jq -r .id <<<"$up")?offset=0" | jq -e '.entry' > /dev/null || fail "upload hello.txt"

log "Docker app (uploaded package) serving the shared folder"
pkg=$(curl -sk -m 120 -b "$JAR" -X POST -H 'X-HardyOS-Request: 1' -H 'Content-Type: application/octet-stream' \
  --data-binary "@$APP_PKG" "$API/apps/packages") || fail "upload the app package"
ref=$(jq -r .ref <<<"$pkg")
if [ -z "$ref" ] || [ "$ref" = null ]; then fail "app package: $pkg"; fi
api POST /apps/plan "$(jq -nc --arg r "$ref" '{source:"upload", ref:$r}')" > /dev/null || fail "app plan"
job POST /apps/install "$(jq -nc --arg r "$ref" '{source:"upload", ref:$r, pool:"tank", ports:{WEB:8090}, settings:{},
  shares:{WWW:{share:"family", path:"", access:"read"}}}')" 1200

log "A VM on the home network"
caps=$(api GET /vms/capabilities) || fail "VM capabilities"
KVM=$(jq -r '.supported // false' <<<"$caps")
echo "VMs can run here: $KVM"
vm=$(jq -nc --argjson run "$KVM" '{spec:{id:"upgvm", name:"Upgrade test VM", template:"other", os:"other", pool:"tank",
  cpu:{cores:1, threads:1}, memory:{mb:256, balloon:false}, firmware:{type:"uefi", secureBoot:false, tpm:true},
  disks:[{name:"disk0", sizeGB:1, bus:"virtio-blk"}], media:[{kind:"empty"}],
  nics:[{mode:"bridge", model:"virtio", allowSpoofing:false}], video:"virtio", guestAgent:false,
  boot:["disk","cdrom"], autostart:{enabled:$run, order:0, delaySec:0}, devices:[]}, start:$run}')
job POST /vms "$vm" 900
api GET /vms | jq -e '.vms | map(select(.id=="upgvm")) | length == 1' > /dev/null || fail "the VM isn't listed"

# =============================================================================
# 3. What works before the update, and the guest's state
# =============================================================================

log "Services before the update"
PHASE=before
declare -A BEFORE
for p in "${PROBES[@]}"; do
  if probe "$p"; then BEFORE[$p]=ok; else BEFORE[$p]=no; fi
  echo "  $p: ${BEFORE[$p]}"
done
[ "${BEFORE[app-http]}" = ok ] || fail "the app doesn't serve the shared folder on the old version"
[ "${BEFORE[smb-alice-read]}" = ok ] || fail "SMB doesn't work on the old version"

log "The old version's users, failed units and file owners"
# Owners by name under the shared state (the database, TLS, root's state),
# to compare after the update: an image whose system users got other IDs
# would leave these files to someone else.
OWNERS_CMD='find /var/lib/hardyos -xdev -maxdepth 3 -not -path "*/uploads/*" -printf "%u:%g %p\n" | sort -k2'
gsh before-passwd 'getent passwd | sort -t: -k3 -n' > /dev/null || fail "the web terminal doesn't work on the old version"
gsh before-owners "$OWNERS_CMD" > /dev/null || true
gsh before-failed 'systemctl --failed --no-legend --plain --no-pager' || true
gsh before-nft 'nft list tables' > /dev/null || true
cp "$JAR" "$WORK/old-session.jar"

# =============================================================================
# 4. The update
# =============================================================================

log "Trusting this run's update key on the old server"
[[ $SIGNER_PUB =~ ^hardyos-ed25519\ [A-Za-z0-9+/=]+\ [A-Za-z0-9._-]+$ ]] || fail "unexpected public key format: $SIGNER_PUB"
gsh trust-key "install -d -m 0755 /etc/hardyos/trusted-keys.d && printf '%s\\n' '$SIGNER_PUB' > /etc/hardyos/trusted-keys.d/ci-upgrade.pub && chmod 0644 /etc/hardyos/trusted-keys.d/ci-upgrade.pub" ||
  fail "couldn't add the update key to the old server"

log "Updating to $(basename "$UPDATE")"
out=$(curl -sk -m 1800 -b "$JAR" -X POST -H 'X-HardyOS-Request: 1' -H 'Content-Type: application/octet-stream' \
  --data-binary "@$UPDATE" "$API/system/updates/upload") || fail "upload the update"
wait_job "$(jq -r .job.id <<<"$out")" 1800 > /dev/null
NEW_VERSION=$(api GET /system/updates | jq -r .pending.version) || fail "update status"
if [ -z "$NEW_VERSION" ] || [ "$NEW_VERSION" = null ]; then fail "the update isn't waiting for a restart"; fi
api POST /system/reboot > /dev/null || fail "restart"
wait_vm_exit 300
start_vm new
wait_api /health 900

# =============================================================================
# 5. Checks
# =============================================================================

log "Signing in after the update (an existing administrator, at home)"
step=$(login "$JAR" "$ADMIN_USER" "$ADMIN_PASS") || fail "sign-in after the update"
[ -z "$step" ] || fail "the existing administrator was asked for '$step' at home (expected the grace period)"
me=$(api GET /auth/me) || fail "who am I after the update"
jq -e '.role == "admin"' > /dev/null <<<"$me" || problem "not an administrator after the update: $me"
jq -e '.twoFactor.required == true and .twoFactor.enabled == false and .twoFactor.mustEnroll == false and (.twoFactor.active // false) == false and (.twoFactor.passkeys // 0) == 0' > /dev/null <<<"$me" ||
  problem "two-factor status for an existing administrator: $(jq -c .twoFactor <<<"$me")"
grace=$(jq -r '.twoFactor.graceUntil // empty' <<<"$me")
if [ -z "$grace" ] || [ "$(date -d "$grace" +%s 2>/dev/null || echo 0)" -le "$(date +%s)" ]; then
  problem "no grace period running for the existing administrator: $(jq -c .twoFactor <<<"$me")"
else
  echo "grace period until $grace"
fi
# The setup-code unit can still be running (it waits for hardyd): look at
# the console only once it has finished and redrawn the login screen.
deadline=$((SECONDS + 300))
while gsh setup-code-state 'systemctl show -P ActiveState hardyos-setup-code.service' 2>/dev/null | grep -qx 'activating'; do
  [ $SECONDS -lt $deadline ] || { problem "hardyos-setup-code.service still running after 5 minutes"; break; }
  sleep 5
done
sleep 5
if serial new | grep -q 'Two-factor setup code for'; then
  problem "the console showed a first-boot two-factor setup code on an updated server"
fi
api_as "$WORK/old-session.jar" GET /auth/me > /dev/null || warn "the desktop session from before the update didn't survive it"

log "The update is confirmed"
deadline=$((SECONDS + 300))
until api GET /system/updates | jq -e '.pending == null and .last.ok == true' > /dev/null; do
  [ $SECONDS -lt $deadline ] || fail "the update wasn't confirmed: $(api GET /system/updates)"
  sleep 10
done
upd=$(api GET /system/updates)
running=$(jq -r '.versions[] | select(.running) | .version' <<<"$upd")
[ "$running" = "$NEW_VERSION" ] || problem "running $running, expected $NEW_VERSION"
jq -e --arg o "$OLD_VERSION" '.versions | map(select(.version == $o)) | length == 1' > /dev/null <<<"$upd" ||
  problem "the old version isn't kept to go back to: $(jq -c .versions <<<"$upd")"
curl -sk "$API/version" | jq -e --arg v "$NEW_VERSION" '.version == $v' > /dev/null || problem "/version doesn't report $NEW_VERSION"

log "hardyd, hardyd-priv and the database"
gsh after-units 'systemctl is-active hardyd.service hardyd-priv.service' || problem "hardyd or hardyd-priv isn't active"
mapfile -t want < <(find "$ROOT/daemon/internal/store/migrations" -name '*.sql' -printf '%f\n' | cut -d_ -f1 | sed 's/^0*//' | sort -n)
gsh after-migrations "python3 -I -c 'import sqlite3; c = sqlite3.connect(\"file:/var/lib/hardyos/hardyd.db?mode=ro\", uri=True); print(\" \".join(str(r[0]) for r in c.execute(\"SELECT version FROM schema_migrations ORDER BY version\")))'" ||
  problem "can't read the applied migrations"
have=" $(tail -n1 "$WORK/after-migrations.txt") "
missing=()
for v in "${want[@]}"; do [[ $have == *" $v "* ]] || missing+=("$v"); done
if [ "${#missing[@]}" -gt 0 ]; then problem "migrations not applied: ${missing[*]} (applied:$have)"; else echo "all ${#want[@]} migrations applied"; fi

log "Failed units"
gsh after-failed 'systemctl --failed --no-legend --plain --no-pager' || true
if grep -q '[a-z]' "$WORK/after-failed.txt"; then
  problem "failed units after the update: $(tr '\n' ' ' < "$WORK/after-failed.txt")"
  # shellcheck disable=SC2016 # runs on the server
  gsh after-failed-logs 'for u in $(systemctl --failed --no-legend --plain | cut -d" " -f1); do echo "--- $u"; systemctl status --no-pager -n 30 "$u"; done' > /dev/null || true
fi

log "Users and file owners"
gsh after-passwd 'getent passwd | sort -t: -k3 -n' > /dev/null || true
join -t: -j1 <(awk -F: '{print $1":"$3":"$4}' "$WORK/before-passwd.txt" | sort) <(awk -F: '{print $1":"$3":"$4}' "$WORK/after-passwd.txt" | sort) |
  awk -F: '$2 != $4 || $3 != $5 {print $1" "$2":"$3" -> "$4":"$5}' > "$WORK/uid-changes.txt" || true
if [ -s "$WORK/uid-changes.txt" ]; then
  warn "system users with new IDs in the new image: $(tr '\n' ',' < "$WORK/uid-changes.txt")"
fi
gsh after-owners "$OWNERS_CMD" > /dev/null || true
join -1 2 -2 2 <(sort -k2 "$WORK/before-owners.txt") <(sort -k2 "$WORK/after-owners.txt") | awk '$2 != $3 {print $1" "$2" -> "$3}' > "$WORK/owner-changes.txt" || true
if [ -s "$WORK/owner-changes.txt" ]; then
  problem "files under /var/lib/hardyos changed owner: $(head -n 20 "$WORK/owner-changes.txt" | tr '\n' ',')"
fi
gsh after-nft 'nft list tables' > /dev/null || true

log "Settings and data"
api GET /system/time | jq -e '.timezone == "America/Denver"' > /dev/null || problem "the time zone didn't carry over"
api GET /terminal/settings | jq -e '.enabled == true' > /dev/null || problem "the terminal setting didn't carry over"
api GET /storage/snapshot-policies | jq -e 'map(select(.dataset == "tank" and .frequency == "daily" and .keep == 7)) | length == 1' > /dev/null ||
  problem "the snapshot policy didn't carry over"
api GET /storage/pools | jq -e 'map(select(.name == "tank" and .health == "ONLINE")) | length == 1' > /dev/null || problem "pool tank isn't ONLINE"
api GET /system/backups | jq -e '.backups | length >= 1' > /dev/null || problem "the settings backup on the pool is gone"
api GET /users | jq -e --arg k "$KID_USER" 'map(select(.username == $k and .role == "user")) | length == 1' > /dev/null || problem "the local account $KID_USER is gone"
deadline=$((SECONDS + 180))
until api GET /domain | jq -e '.running and .responding' > /dev/null; do
  [ $SECONDS -lt $deadline ] || { problem "the domain controller isn't answering after the update"; break; }
  sleep 5
done
api GET /domain/users | jq -e '.users | map(select(.username == "alice" and (.groups | index("Family")))) | length == 1' > /dev/null ||
  problem "alice or her group is missing after the update"
deadline=$((SECONDS + 180))
until api GET /files | jq -e '.joined and .running and .winbind' > /dev/null; do
  [ $SECONDS -lt $deadline ] || { problem "the file server isn't joined and running: $(api GET /files | jq -c '{joined, running, winbind, problem}')"; break; }
  sleep 5
done
shares=$(api GET /shares) || problem "listing shared folders"
jq -e --arg a "$NB\\alice" --arg f "$NB\\Family" '.shares[] | select(.id == "family") |
  .services.smb.enabled and .services.nfs.enabled and .services.snapshots.daily == 7 and .recycle and
  (.access | map(select(.name == $a and .level == "write")) | length == 1) and
  (.access | map(select(.name == $f and .level == "read")) | length == 1)' > /dev/null <<<"$shares" ||
  problem "the shared folder's settings or access rules changed: $(jq -c '.shares[] | select(.id == "family") | {access, services, recycle}' <<<"$shares")"
api GET /shares/family/nfs | jq -e '.enabled and .running' > /dev/null || problem "NFS isn't running for the shared folder"
if [ "$(login "$WORK/alice.jar" "$NB\\alice" "$ALICE_PASS" 2>/dev/null)" = "" ]; then
  api_as "$WORK/alice.jar" GET "/files/list?share=family&path=" | grep -q hello.txt || problem "alice doesn't see hello.txt in the File Manager"
fi
apps=$(api GET /apps) || problem "listing apps"
jq -e '.engineRunning and (.apps | map(select(.id == "upgtest" and .state == "running")) | length == 1)' > /dev/null <<<"$apps" ||
  problem "the app isn't running after the update: $(jq -c '{engineRunning, problem, apps: [.apps[] | {id, state}]}' <<<"$apps")"
api GET /vms | jq -e '.vms | map(select(.id == "upgvm")) | length == 1' > /dev/null || problem "the VM isn't listed after the update"

log "Services after the update"
PHASE=after
# Apps and the file server may still be starting; give them a little time.
for p in "${PROBES[@]}"; do
  res=no
  for _ in 1 2 3 4 5 6; do
    if probe "$p"; then res=ok; break; fi
    sleep 10
  done
  echo "  $p: before ${BEFORE[$p]}, after $res"
  if [ "${BEFORE[$p]}" = ok ] && [ "$res" != ok ]; then
    problem "$p worked before the update and doesn't after it"
  elif [ "${BEFORE[$p]}" != ok ] && [ "$res" != ok ]; then
    warn "$p didn't work before the update either (not checked)"
  fi
done
if [ "${BEFORE[vm-running]}" = ok ]; then
  if ! probe vm-running; then
    # Why it didn't start with the server, and whether it starts by hand.
    gsh after-vm-diag 'virsh list --all; journalctl -b --no-pager -u hardyd-priv | grep -iE "vms|guard|qemu|nwfilter" | tail -n 60;
      virsh dumpxml upgvm | grep -iE -A3 "<interface|filterref"; tail -n 30 /var/log/libvirt/qemu/*.log' || true
    if res=$(api POST /vms/upgvm/start '{}'); then
      jid=$(jq -r '.job.id // empty' <<<"$res")
      for _ in $(seq 60); do
        j=$(api GET "/jobs/$jid") || break
        case $(jq -r .state <<<"$j") in succeeded | failed | cancelled) break ;; esac
        sleep 5
      done
      echo "starting it by hand: $(jq -c '{state, error}' <<<"$j")"
      probe vm-running && echo "the VM starts by hand after the update"
    fi
  fi
  gsh after-vmguard 'nft list table bridge hardyos_vmguard6 | head -n 20' > /dev/null || problem "no IPv6 filter table for the running VM's card"
fi

log "Logs for the record"
gsh after-journal 'journalctl -b --no-pager -p warning -u hardyd -u hardyd-priv | tail -n 80; journalctl -b --no-pager -u hardyd-priv | grep -E "level=(WARN|ERROR)" | tail -n 80' > /dev/null || true

echo
if [ "${#WARNINGS[@]}" -gt 0 ]; then
  echo "Warnings:"
  printf '  - %s\n' "${WARNINGS[@]}"
fi
if [ "${#FAILURES[@]}" -gt 0 ]; then
  echo "Upgrade problems:"
  printf '  - %s\n' "${FAILURES[@]}"
  exit 1
fi
log "Upgrade from $OLD_VERSION to $NEW_VERSION passed"
