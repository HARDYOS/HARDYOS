# HardlineOS

A self-hosted NAS and server OS for family and friends: ZFS storage, a
macOS-style web desktop, Docker apps, VMs, and one login for everything.
It was called HardyOS before 0.5.0; internal names (`hardyd`, `hardyctl`,
`/etc/hardyos`, the packages) keep the old name (decision 570).

**Status:** Phase 0–1 (foundations and core OS) in progress. Not ready for real data.

## Features

- ZFS storage with snapshots, previous versions, replication and cloud backups
- A macOS-style web desktop with a File Manager, shared folders, share links, WebDAV, SMB, NFS and SFTP
- Docker apps from the App Center, VMs with PCIe and GPU passthrough
- Office documents, Photos, Mail, Notes
- One sign-in: local and domain accounts, two-factor and passkeys, OIDC for apps
- Clustering, Remote Access through NetBird, app hostnames with certificates
- **S3 storage** (RustFS): everyone's own buckets and access keys, sharing, limits, the S3 Buckets app ([docs/s3.md](docs/s3.md))
- **PDF editor and signer** in the File Manager: view, search, mark up, fill forms, merge, split, reorder and turn pages, with undo; sign with your own server certificate and see who signed and whether the file changed ([docs/pdf-tools.md](docs/pdf-tools.md))

## Repository layout

| Path | What lives there |
| --- | --- |
| `daemon/` | Go control plane: `hardyd` (API server), `hardyd-priv` (root helper), `hardyctl` (CLI) |
| `web/` | React + TypeScript web desktop (`apps/shell`), the app SDK (`packages/sdk`), and the generated API client |
| `api/` | OpenAPI spec, the single source of truth for the HTTP API |
| `os/` | Live ISO and installed-system image build (Debian 13 + OpenZFS) |
| `packaging/` | Debian packages (built with nfpm) and systemd units |
| `apps/` | `.hardyapp` files: one-click Docker apps for the App Center (see `docs/apps.md`) |
| `docs/` | Architecture, decisions, and developer setup |
| `scripts/` | Developer helper scripts |

## Quick start (development)

Requirements: Go 1.26+ (fetched automatically by newer Go toolchains), Node 22+, pnpm 9+.

```sh
make dev-priv     # root helper on .dev/priv.sock (privileged ops need root)
make dev-daemon   # hardyd on http://localhost:8080 (plain HTTP in dev only)
make dev-web      # web desktop on http://localhost:5173, proxied to hardyd
make test         # Go and web tests
```

Building the ISO (WSL2 or any Linux machine with Docker): see
[docs/dev-setup.md](docs/dev-setup.md).

```sh
make iso          # writes dist/hardyos-<version>-amd64.iso
```

## Features

- **Family sign-up with approval**: people can ask for an account on the
  sign-in page (off by default); an administrator approves and the account,
  home folder, mailbox, app access and two-factor set-up follow
  ([docs/users.md](docs/users.md)).

## Docs

- [Architecture](docs/architecture.md)
- [Decisions](docs/decisions.md)
- [S3 storage](docs/s3.md)
- [Users and account requests](docs/users.md)
- [Developer setup (WSL2 + VMware Workstation)](docs/dev-setup.md)
- [PDF editor and signer](docs/pdf-tools.md)

## License

Proprietary, all rights reserved. See [LICENSE](LICENSE).
