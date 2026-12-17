# Users

Accounts are made in **Control Panel › Users & Groups** (local HardlineOS
accounts) and **Control Panel › Domain › Users** (domain accounts, once the
server runs a domain). This page covers letting people ask for an account
themselves.

## Account requests (family sign-up)

With account requests on, the sign-in page shows **Request an account**.
Someone fills in their name, the username and password they'd like, and
optionally an e-mail address and a note for you. Nothing can sign in with a
request: you approve or reject it first.

### Turning it on

**Control Panel › Account requests › Settings**

- **Let people request an account**: off until you turn it on.
- **Also from the internet**: off means the form shows only on your home
  network and over NetBird. On, it also shows on the sign-in page published
  through Remote Access.

You get a notification when a request arrives (at most one every 15
minutes; the next one counts the rest). Route "Account requests" to e-mail
or chat in **Control Panel › Notifications** if you like.

### Approving

**Approve…** lets you change the username, and on a server with a domain,
choose groups and the home folder size. Groups with power over the domain
or this server (administrators' and operators' groups, Group Policy Creator
Owners, Cert Publishers, HardyOS Admins) need you to tick a confirmation. Then a job sets up:

| What | When |
| --- | --- |
| A domain account (with a domain controller on this server) or a local account | always |
| Its groups | domain accounts, the ones you ticked |
| A home folder with the size you chose | domain accounts, File Services › Home folders on |
| A mailbox on the family mail domain | domain accounts, mail server on |
| Photos and Office | when installed and limited to chosen people |
| Two-factor sign-in at the first sign-in | always |
| An e-mail saying it's ready (without the name they typed) | they left an address and an e-mail channel is set up |

The person signs in with the password they chose and sets up an
authenticator app or a passkey before anything else; they can't remove
their last one afterwards (as administrators can't). If they'll first sign
in from outside your home network, give them a setup code (Users & Groups
› the account › Two-factor setup code).

A domain account stays **turned off** in the domain until that first
second factor is set up, so it can't be used for Windows sign-in or
shared folders over SMB before then. After that, Windows and SMB check the
password only, as for every domain account: two-factor sign-in covers
HardlineOS and the apps that sign in through it.

If you set the account's password in Domain › Users before they first sign
in, or someone changes it elsewhere, the password they asked for no longer
works; turn the account on yourself and give them the new password.
Resetting the password of a turned-off account leaves it off (its flags
stay exactly as they were); turn it on separately.

To stop an approved account before its first sign-in, delete it or turn it
off in Domain › Users; turning it off with samba-tool has no effect at that
point. (The account is already off, so Domain › Users shows **Keep off** for
it.) Setting its password, turning it on or off, or deleting it there ends
the waiting request before the change is made. If you do that while the
account is still being set up, its step says it was made and is as you set
it, rather than "off until two-factor sign-in is set up".

If a step fails (for example the mail server was busy), the request shows
which and why. **Run again** finishes what's left; nothing done is done
twice. If the username was taken in the meantime, run it again with
another name.

### Rejecting

**Reject** with an optional reason. The password is forgotten at once. You
choose whether to e-mail them (with your reason): on by default for
requests from home, off for requests from the internet, where anyone could
have typed someone else's address.

### Limits

- Usernames: 2-20 lower-case letters, digits, `.`, `-` or `_`, starting with
  a letter. Names like admin, root or the domain's groups, names that look
  like them (`adm1n`), and names of existing accounts can't be asked for.
- Passwords: at least 10 characters with three of lower case, upper case,
  digits and symbols, not containing the username.
- 5 tries an hour per network; 3 waiting requests per network and 50 in all,
  at most 30 of them from the internet so there's always room for home.
- Requests nobody decides on expire after 30 days.
