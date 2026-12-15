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
choose groups and the home folder size. Then a job sets up:

| What | When |
| --- | --- |
| A domain account (with a domain controller on this server) or a local account | always |
| Its groups | domain accounts, the ones you ticked |
| A home folder with the size you chose | domain accounts, File Services › Home folders on |
| A mailbox on the family mail domain | domain accounts, mail server on |
| Photos and Office | when installed and limited to chosen people |
| Two-factor sign-in at the first sign-in | always |
| An e-mail saying it's ready | they left an address and an e-mail channel is set up |

The person signs in with the password they chose. For a domain account
that works from their first sign-in to HardlineOS (the desktop or the
sign-in page of an app); before that, Windows and mail apps don't know it.
They set up an authenticator app or a passkey before anything else. If
they'll first sign in from outside your home network, give them a setup
code (Users & Groups › the account › Two-factor setup code).

If a step fails (for example the mail server was busy), the request shows
which and why. **Run again** finishes what's left; nothing done is done
twice. If the username was taken in the meantime, run it again with
another name.

### Rejecting

**Reject** with an optional reason. The password is forgotten at once. If
they left an address and e-mail is set up, they're told (with your reason).

### Limits

- Usernames: 2-20 lower-case letters, digits, `.`, `-` or `_`, starting with
  a letter. Names like admin, root or the domain's groups, names that look
  like them (`adm1n`), and names of existing accounts can't be asked for.
- Passwords: at least 10 characters with three of lower case, upper case,
  digits and symbols, not containing the username.
- 5 tries an hour per network, 3 waiting requests per network and 50 in all.
- Requests nobody decides on expire after 30 days.
