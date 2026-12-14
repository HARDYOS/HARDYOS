# Plan: PDF editor and signer (decisions 595-599)

Phase 11. The full description is in [docs/pdf-tools.md](../pdf-tools.md).

1. Server: `internal/docsign` (CA and keys for hardyd-priv; signing with a
   remote signer; verification; the stamp), `priv/docsign_ops.go`
   (`docsign.cert/sign/list/revoke`), `api/handlers_pdf.go` (`/pdf/*`),
   migration 0230 (saved signatures), OpenAPI and `make gen`.
2. Backups: the CA files join settings and cloud backups with keys.
3. Web: `apps/pdf` (model with undo/redo, pdf-lib build in a worker, pdf.js
   viewer, signature picker, save and sign dialogs, verification banner),
   "Open with PDF editor" in the File Manager, Control Panel › Document
   signing.
4. Tests: Go (sign and verify, tamper, re-auth, cross-user, issue and
   revoke, restore), web (page operations, form fill, save-as-new, dialogs,
   banner, pdf.js bundle has no eval), CI step with pdfsig, qpdf, openssl.

Follow-ups: passkeys for the signing re-authentication; a timestamp
authority; PAdES `ETSI.CAdES.detached`; bundled CMaps for CJK text.
