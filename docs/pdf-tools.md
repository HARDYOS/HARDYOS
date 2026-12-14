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
  and a parser panic is a "not a PDF" answer, not a crash.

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
  years), made the first time anyone signs. There was no internal CA to
  reuse: the TLS certificate, cluster and replication identities are
  self-signed leaf certificates for other jobs.
- Each person gets a certificate from it on their first signing: RSA-3072,
  valid for 2 years, naming their display name (CN), username (UID) and the
  server (OU), key usage digital signature and non-repudiation, extended key
  usage document signing (RFC 9336), Adobe Authentic Documents and e-mail
  protection. It's renewed 30 days before it expires, and replaced when the
  display name changes.
- **The CA key and every person's key live only in hardyd-priv**, in root's
  own 0700 folder `/var/lib/hardyos/keys/docsign`. hardyd builds the PDF
  and the CMS structure and asks hardyd-priv (`docsign.sign`) to sign one
  SHA-256 digest with *that person's current* certificate; no operation can
  read a key or sign with another person's. hardyd-priv writes an `AUDIT`
  journal line for every signature (user, serial, digest, file, file hash).
- Administrators revoke or reissue a person's certificate in **Control
  Panel › Document signing** (the username typed to confirm). Revoking
  deletes the key at once; the next signing gets a new certificate.

### Backups and restores

The CA (`ca.key`, `ca.crt`) and the list of issued certificates
(`state.json`, with revocations) go into **settings backups with keys** and
cloud backups (which use the same file set), encrypted with the backup
password. After a restore, files signed before are "signed by this server"
again. People's own signing keys are not backed up: after a restore their
next signing issues a new certificate from the same CA (simpler, and a
backup never holds a key that could sign as someone). Replication copies
shared folders and datasets, not the server's keys, so a replica server
has its own CA.

### Re-authentication

Signing needs your password, or an authenticator or recovery code if you
use two-factor sign-in, within the last **5 minutes**. The confirmation is
kept in hardyd's memory for that desktop session only (a hash of its
session token and your account); another person's or another browser's
confirmation never counts. Wrong passwords count toward the account's
re-auth limit. Passkeys for this step are a follow-up.

### Saved signatures

Up to 20 per person, stored in hardyd's database (`pdf_signatures`, one row
per image, PNG up to 512 KB and 2000×2000, decoded and re-encoded so nothing
but pixels is kept). Every query is by your account: another person's
signature id answers "not found".

### Checking

When a signed PDF is opened, the editor asks `/pdf/verify`. Each signature
is checked for:

- **intact**: the CMS signature matches the bytes its byte range covers,
  and the range excludes exactly the signature;
- **whole file**: it covers the file to its end (nothing added after);
- **trust**: `this_server` (chains to this server's CA at the signing
  time), `revoked` (this server's, revoked before the signing),
  `other` ("signed, but not by this server") or `invalid`.

## API

| Endpoint | Who | What |
| --- | --- | --- |
| `POST /pdf/reauth` | signed in | password or code; signing allowed for 5 minutes |
| `GET/POST /pdf/signatures`, `GET /pdf/signatures/{id}/image`, `DELETE /pdf/signatures/{id}` | signed in | your saved signatures |
| `POST /pdf/sign` | signed in, re-authenticated | sign a PDF you can read |
| `GET /pdf/verify?share&path` | signed in | check a PDF's signatures |
| `GET /pdf/certificate` | signed in | your certificate and the CA |
| `GET /pdf/certificates`, `POST /pdf/certificates/{id}/revoke`, `POST /pdf/certificates/{id}/reissue` | administrators | everyone's certificates |

Audit actions: `pdf.reauth`, `pdf.sign` (file, SHA-256 before and after,
serial), `pdf.signature.save`, `pdf.signature.delete`,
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
  this server's clock.
