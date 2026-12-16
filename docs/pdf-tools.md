# PDF editor and signer

The File Manager opens any PDF you can read in a **PDF editor** window
(right-click › **Open with PDF editor**; double-click still opens the quick
preview). Decisions 595-599.

## What it does

| Area | What you can do |
| --- | --- |
| View | Zoom, page thumbnails, search the text (results list, jump to the page) |
| Markup | Highlight and underline (drag a box over the text), text boxes, comments (real PDF notes), images (PNG or JPEG) |
| Forms | Fill in AcroForm text fields, check boxes, radio buttons and lists of the PDF |
| Pages | Reorder (drag thumbnails, or move up and down), turn, delete, add pages from another PDF you can read (merge), save selected pages as a new file (split) |
| History | Undo and redo every change (Ctrl+Z, Ctrl+Shift+Z or Ctrl+Y), 100 steps |
| Signing | Place your drawn, typed or uploaded signature and seal the file with your server certificate |
| Checking | A banner on every signed PDF says who signed, when, whether the file changed since, and whether this server made the signature |

## Saving never overwrites silently

**Save…** offers two choices:

1. **Save as a new version beside the original** (the default):
   `Contract.pdf` becomes `Contract (edited).pdf` (then `(edited 2)`, and on).
   The original isn't touched. The name must be one name ending in `.pdf`,
   in the same folder; the server checks it again.
2. **Overwrite the original**: only with write access to the file, and only
   after ticking "Yes, replace the original". It goes through the normal
   upload path (a temporary file renamed over the old one), so ZFS
   snapshots and **Previous versions** keep the old copy.

Splitting saves `Contract (pages 1-3).pdf` beside the original. Saving a
signed PDF with changes warns that its signatures won't match the new file.

## How it works

Editing runs in the browser:

- **pdf.js** (`pdfjs-dist` 6.5.438, Apache-2.0) shows the pages. It opens
  the file by HTTP range requests, so a 200-page or 50 MB PDF shows its
  first pages at once; pages are drawn only near the view and released
  when far away; text extraction and rendering run in pdf.js's worker.
- **pdf-lib** (1.17.1, MIT) writes the result: the original is loaded, its
  form filled, pages put in the new order (other PDFs' pages copied in),
  turned, and the markup drawn on them (comments become `/Text`
  annotations). Saving runs in a Web Worker, so the desktop stays
  responsive.

Both are pinned to exact versions and bundled with the desktop; nothing is
loaded from the internet.

Every read goes through the files API as you (`/files/download`), so your
permissions apply to the file you opened and to every PDF you add pages
from; saving goes through `/files/upload`. Folders shared with you work the
same way as Home.

### Safety with untrusted PDFs

- pdf.js 6 has no eval-based code paths at all (the old `isEvalSupported`
  switch is gone; a web test checks the bundle has no `eval(` or
  `new Function(`). The desktop's CSP allows no `unsafe-eval` either.
- PDF JavaScript never runs: the editor doesn't load pdf.js's scripting
  sandbox or viewer, and XFA is off. WebAssembly is off (the CSP has no
  `wasm-unsafe-eval`; pdf.js uses its JavaScript decoders).
- Images over 40 megapixels aren't decoded.
- On the server, PDFs are parsed only for signing and checking, up to 64 MB,
  and always in a **short-lived worker process**: hardyd's own running
  binary (`/proc/self/exe`) started with `__hardlineos-pdf-worker`, which
  limits its own address space (2 GiB), CPU time (20 s, a hard limit),
  stack (64 MB) and open files, drops every capability from its effective, permitted,
  inheritable and ambient sets (hardyd keeps CAP_NET_BIND_SERVICE for its
  ports; the bounding set stays, which no-new-privileges makes moot) and
  sets no-new-privileges on every thread, checks that both took and refuses to parse anything otherwise
  (hardyd is built without cgo, so the runtime reaches every thread at
  once; the single-thread fallback a cgo build needs is refused there),
  and asks for the highest out-of-memory score (if that fails it's a
  logged warning: the other limits still hold); then it reads the PDF. It's
  killed after 30 seconds. It answers on a private pipe
  (fd 3); its stdout and stderr go nowhere, so nothing a PDF library prints
  can pass for an answer. It may send one warning, first; more is treated
  as a crash. When signing, hardyd takes exactly one 32-byte
  digest from it, requires it for a signed result, and takes only a result
  that starts with the original bytes and adds at most 8 MB, whose one new
  byte range and CMS signature (by the person's certificate) it checks
  again itself, parsing only the CMS. CI checks the worker's capabilities
  and no_new_privs on every thread, and its OOM score, in a build like
  hardyd's (no cgo, no race detector) started with CAP_NET_BIND_SERVICE as
  an unprivileged user, so there is a real capability to drop. Denying the worker network and file access with
  seccomp or Landlock is a follow-up. A crafted file that
  overflows the parser's stack (which Go can't recover from), loops or eats
  memory only ends that worker; the answer is "this file can't be read as a
  PDF". At most 3 workers run at once and 2 for one person (429 `busy`
  otherwise), and the slot is taken before the file is read. The signed
  bytes are hashed in place, never copied per signature.

## Signatures

A signature has two parts, made **in one step** on the server so the
visible stamp is covered by the cryptographic seal:

1. **The stamp.** Your signature image (drawn, typed or uploaded, or one of
   your saved signatures) with a caption the server draws: "Digitally
   signed by *name*", *username* on *server*, and the time.
2. **The seal.** A detached PKCS#7/CMS signature (`adbe.pkcs7.detached`,
   SHA-256, with the ESS signing-certificate-v2 attribute) in an
   incremental update. Adobe Reader and poppler (`pdfsig`) recognise it;
   CI checks every build with `pdfsig`, `qpdf --check` and
   `openssl cms -verify`.

The signed copy is saved beside the original as `name (signed).pdf`
unless you choose to sign the file in place (write access needed; snapshots
keep the unsigned copy).

**This is a tamper-evident signature from your own server, not a
government-recognised qualified electronic signature.** It proves which
account on which HardlineOS server signed, and that the file hasn't changed
since. Other people's PDF readers show it as "signer unknown" unless they
add this server's CA certificate (Control Panel › Document signing ›
Download certificate) to their trusted certificates.

### Certificates and keys

- Each server has its own **HardlineOS document signing** CA (RSA-3072, 20
  years), made the first time anyone signs (or an administrator reissues a
  certificate), never by opening or checking a PDF; its creation is
  audited (`pdf.ca.create`). There was no internal CA to reuse: the TLS
  certificate, cluster and replication identities are self-signed leaf
  certificates for other jobs. It can vouch only for documents: its
  extended key usage is document signing, Adobe Authentic Documents and
  e-mail protection, and critical name constraints exclude every DNS name,
  IP range, e-mail address and URI, so it can't issue a working TLS
  certificate or vouch for anyone's mail.
- Each person gets a certificate from it on their first signing: RSA-3072,
  valid for 2 years, naming their display name (CN), username (UID) and the
  server (OU), key usage digital signature and non-repudiation, extended key
  usage document signing (RFC 9336), Adobe Authentic Documents and e-mail
  protection. It's renewed 30 days before it expires, and replaced when the
  display name changes or its key isn't there (after a restore). E-mail
  protection is there for readers built on NSS (poppler's `pdfsig`,
  Evince, Okular): they call a document signer trusted only with it in
  both the CA's and the person's certificate. CI imports the CA into an NSS
  database as trusted and expects pdfsig to say "Certificate is Trusted".
- **The CA key and every person's key live only in hardyd-priv**, in root's
  own 0700 folder `/var/lib/hardyos/keys/docsign`. hardyd builds the PDF
  and the CMS structure and asks hardyd-priv (`docsign.sign`) to sign one
  SHA-256 digest with *that person's current* certificate; no operation can
  read a key or sign with another person's. hardyd-priv writes an `AUDIT`
  journal line for every signature (user, serial, digest, file, file hash).
- Administrators revoke or reissue a person's certificate in **Control
  Panel › Document signing** (the username typed to confirm); both run as
  jobs and are audited, also when there's nothing to revoke. Revoking
  deletes the key at once; the next signing gets a new certificate. A
  deleted account's certificates are revoked (and can still be found and
  revoked by its id), and so are those of a domain account that's given to
  another person with the same name, whose saved signatures are removed
  too. The job names the certificates by serial when it's submitted, so a
  certificate the account's next owner gets is never touched; if they
  can't be listed then, it revokes the ones issued up to that moment,
  including ones a newer certificate had already replaced.
- There's no CRL or OCSP: revocations are this server's own list, and a
  signature made with a certificate revoked since is flagged whatever
  signing time it claims (the time comes from the signer, without a
  timestamp authority).

### Backups and restores

**No document signing key is ever backed up.** Settings and cloud backups
with keys keep the CA certificate, the earlier CA certificates and the list
of issued certificates (with revocations): public data only. A restore puts
them in the authority's `restored` folder, which hardyd-priv merges the
next time it's used:

- the restored CA certificates join the **earlier CAs**: signatures they
  issued still show as "signed with a certificate from this server". Only
  certificates with the document signing CA profile are taken
  (self-signed, certificate signing, document signing, path length zero,
  every name excluded); each one taken or refused is journalled by
  hardyd-priv with its SHA-256 when it's merged and kept in its state until
  hardyd has audited it (`pdf.ca.restore`), so a restart in between can't
  lose it. Each waits once, at most 100 taken and 100 refused (more are
  only in the journal), and hardyd acknowledges them 100 at a time. The ones taken are listed with their fingerprints in Control
  Panel › Document signing, and earlier CAs are checked against the
  profile again whenever they're read;
- a fresh CA key is made by root at the next signing (or reissue);
- the certificate lists are joined, revocations kept as the union (a
  restore never undoes a later revocation), and restored certificates
  whose keys aren't here can't sign: their owners get a new certificate at
  their next signing.

Replication copies shared folders and datasets, not the server's keys, so a
replica server has its own CA.

### Re-authentication

Signing needs your password within the last **5 minutes**, or, if you use
an authenticator app, a code from it (or a recovery code): then the
password alone isn't enough. The confirmation is
kept in hardyd's memory for that desktop session only (a hash of its
session token and your account); another person's or another browser's
confirmation never counts. Wrong passwords count toward the account's
re-auth limit, wrong codes toward the two-factor limits, and from outside
both also toward the public sign-in buckets. Passkeys for this step are a
follow-up.

Signing (and the certificate issue it may need) is a synchronous, audited
request rather than a job (decision 597): it's one person's quick action
that answers with the signed file, behind their fresh re-authentication,
and the root side checks and journals every call. Revoking and reissuing,
which change someone else's state, are jobs.

### Saved signatures

Up to 20 per person, stored in hardyd's database (`pdf_signatures`, one row
per image, PNG up to 512 KB and 2000×2000, decoded and re-encoded so nothing
but pixels is kept). Every query is by your account: another person's
signature id answers "not found".

### Checking

When a signed PDF is opened, the editor asks `/pdf/verify`, which checks
**every** signature (up to 20, oldest first) in a worker:

- **intact**: the CMS signature matches the bytes its byte range covers,
  and the range excludes exactly the signature;
- **whole file**: it covers the file to its end (nothing added after);
- **trust**: `this_server` (issued directly by this server's CA, or one from
  before a restore, valid at the signing time, and a signing certificate of
  the profile: not a CA, digital signature, document signing; SHA-1
  signatures are refused), `revoked` (this server's certificate,
  revoked since), `other` ("signed by a certificate not from this server")
  or `invalid`.

The banner is green only when every signature is intact and this server's,
none is revoked, and the newest covers the whole file. Each signature is
listed: one that covers only an earlier version says so, and whether the
later changes are covered by a later signature or by no one. A certificate
not from this server is never the headline: the banner leads with "Signed
by a certificate not from this server" and shows the name it claims as
secondary text.

## API

| Endpoint | Who | What |
| --- | --- | --- |
| `POST /pdf/reauth` | signed in | password or code; signing allowed for 5 minutes |
| `GET/POST /pdf/signatures`, `GET /pdf/signatures/{id}/image`, `DELETE /pdf/signatures/{id}` | signed in | your saved signatures |
| `POST /pdf/sign` | signed in, re-authenticated | sign a PDF you can read |
| `GET /pdf/verify?share&path` | signed in | check a PDF's signatures |
| `GET /pdf/certificate` | signed in | your certificate and the CA |
| `GET /pdf/certificates`, `POST /pdf/certificates/{id}/revoke`, `POST /pdf/certificates/{id}/reissue` | administrators | everyone's certificates (revoke and reissue are jobs) |

Audit actions: `pdf.reauth`, `pdf.sign` (file, SHA-256 before and after,
serial), `pdf.ca.create`, `pdf.ca.restore`, `pdf.signature.save`, `pdf.signature.delete`,
`pdf.certificate.issue`, `pdf.certificate.revoke`,
`pdf.certificate.reissue`.

## Limits

- Server-side signing and checking: PDFs up to 64 MB. Encrypted PDFs can be
  viewed but not changed or signed.
- Highlight and underline are drawn into the page (they don't follow text
  reflow); comments are real annotations.
- Text boxes use Helvetica; characters it can't show become "?". CJK text
  in PDFs without embedded fonts may not render (pdf.js's CMaps aren't
  bundled).
- Form fields of pages added from other PDFs aren't filled (only the
  opened PDF's form is).
- Signatures are PAdES-style CMS but use the `adbe.pkcs7.detached`
  subfilter, without a timestamp authority: the signing time comes from
  this server's clock. No CRL or OCSP is published.
- Follow-ups: passkeys for the signing re-authentication, a timestamp
  authority, bundled CMaps for CJK text.
