import type { S3Bucket } from "@hardy/api-client";
import { useQueryClient } from "@tanstack/react-query";
import { type ChangeEvent, type DragEvent, useRef, useState } from "react";
import { api, unwrap } from "../../api";
import { bytes, dateTime } from "../../format";
import { DownloadIcon, FolderIcon, PlusIcon, RefreshIcon, ShareIcon, TrashIcon, UploadIcon } from "../../icons";
import { Alert, Button, EmptyState, Field, Loading, Select, TextInput } from "../../ui";
import { ConfirmDialog, Dialog } from "../../ui/Dialog";
import { toast } from "../../ui/toasts";
import { downloadUrl, keyProblem, leaf, prefixCrumbs, s3ErrorMessage, s3Keys, uploadObject, useObjects, useS3Info } from "./s3Api";
import "./s3.css";

interface Upload {
  name: string;
  sent: number;
  total: number;
  error?: string;
}

/**
 * One bucket's objects as folders (prefixes ending in "/"): browse,
 * upload (multipart through HardlineOS), download, delete, share links.
 * Everything goes through HardlineOS as the person's own S3 user, so the
 * bucket's sharing applies (docs/s3.md). Used by the S3 Buckets app and
 * the File Manager.
 */
export function BucketBrowser({ bucket }: { bucket: Pick<S3Bucket, "name" | "access"> }) {
  const [prefix, setPrefix] = useState("");
  const q = useObjects(bucket.name, prefix);
  const info = useS3Info();
  const qc = useQueryClient();
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [uploads, setUploads] = useState<Upload[]>([]);
  const [dialog, setDialog] = useState<null | { kind: "folder" } | { kind: "delete" } | { kind: "link"; key: string }>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const writable = bucket.access !== "read";
  const refresh = () => qc.invalidateQueries({ queryKey: ["s3", "objects", bucket.name] });

  const go = (p: string) => {
    setPrefix(p);
    setSelected(new Set());
  };

  async function upload(files: FileList | File[]) {
    for (const f of Array.from(files)) {
      const key = prefix + f.name;
      const problem = keyProblem(key);
      if (problem) {
        toast("error", `Can't upload ${f.name}`, problem);
        continue;
      }
      setUploads((u) => [...u, { name: f.name, sent: 0, total: f.size }]);
      try {
        await uploadObject(bucket.name, key, f, (p) =>
          setUploads((u) => u.map((x) => (x.name === f.name ? { ...x, sent: p.sent, total: p.total } : x))),
        );
        setUploads((u) => u.filter((x) => x.name !== f.name));
      } catch (err) {
        setUploads((u) => u.map((x) => (x.name === f.name ? { ...x, error: s3ErrorMessage(err) } : x)));
      }
    }
    void refresh();
    void qc.invalidateQueries({ queryKey: s3Keys.info });
  }

  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    if (writable && e.dataTransfer.files.length > 0) void upload(e.dataTransfer.files);
  };

  const toggle = (key: string) =>
    setSelected((s) => {
      const n = new Set(s);
      if (n.has(key)) n.delete(key);
      else n.add(key);
      return n;
    });

  return (
    <div className="s3b" onDragOver={(e) => writable && e.preventDefault()} onDrop={onDrop}>
      <div className="s3b__bar">
        <nav className="s3b__crumbs" aria-label="Folder">
          <button type="button" className="s3b__crumb" onClick={() => go("")}>
            {bucket.name}
          </button>
          {prefixCrumbs(prefix).map(([p, name]) => (
            <span key={p}>
              <span className="s3b__sep">/</span>
              <button type="button" className="s3b__crumb" onClick={() => go(p)}>
                {name}
              </button>
            </span>
          ))}
        </nav>
        <div className="row">
          <Button size="sm" variant="ghost" onClick={() => void refresh()} aria-label="Refresh">
            <RefreshIcon size={14} />
          </Button>
          {writable && (
            <>
              <Button size="sm" onClick={() => setDialog({ kind: "folder" })}>
                <PlusIcon size={14} /> New folder
              </Button>
              <Button size="sm" variant="primary" onClick={() => fileInput.current?.click()}>
                <UploadIcon size={14} /> Upload
              </Button>
              <input
                ref={fileInput}
                type="file"
                multiple
                hidden
                onChange={(e: ChangeEvent<HTMLInputElement>) => {
                  if (e.target.files) void upload(e.target.files);
                  e.target.value = "";
                }}
              />
              <Button size="sm" variant="danger" disabled={selected.size === 0} onClick={() => setDialog({ kind: "delete" })}>
                <TrashIcon size={14} /> Delete{selected.size > 0 ? ` (${selected.size})` : ""}
              </Button>
            </>
          )}
        </div>
      </div>
      {uploads.length > 0 && (
        <div className="s3b__uploads" aria-live="polite">
          {uploads.map((u) => (
            <div key={u.name} className="s3b__upload">
              <span className="fm-ellipsis">{u.name}</span>
              {u.error ? (
                <span className="s3b__err">
                  {u.error}{" "}
                  <button type="button" className="s3-link-btn" onClick={() => setUploads((l) => l.filter((x) => x.name !== u.name))}>
                    dismiss
                  </button>
                </span>
              ) : (
                <span className="mono">
                  {bytes(u.sent)} / {bytes(u.total)}
                </span>
              )}
            </div>
          ))}
        </div>
      )}
      {q.isPending ? (
        <Loading />
      ) : q.isError ? (
        <div className="pad">
          <Alert tone="bad" title="Couldn't open this folder">
            {s3ErrorMessage(q.error)}
          </Alert>
        </div>
      ) : q.data.objects.length === 0 && q.data.prefixes.length === 0 ? (
        <EmptyState icon={<FolderIcon size={28} />} title={prefix ? "This folder is empty" : "This bucket is empty"}>
          {writable ? "Upload files here, or drop them on this window." : "Nothing has been put here yet."}
        </EmptyState>
      ) : (
        <div className="s3b__scroll">
          <table className="s3b__table">
            <thead>
              <tr>
                <th aria-label="Select" />
                <th>Name</th>
                <th className="num">Size</th>
                <th>Modified</th>
                <th aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {q.data.prefixes.map((p) => (
                <tr key={p} className="s3b__row" onDoubleClick={() => go(p)}>
                  <td />
                  <td>
                    <button type="button" className="s3b__name" onClick={() => go(p)}>
                      <FolderIcon size={16} /> {leaf(p)}
                    </button>
                  </td>
                  <td className="num mono">—</td>
                  <td />
                  <td />
                </tr>
              ))}
              {q.data.objects.map((o) => (
                <tr key={o.key} className={`s3b__row ${selected.has(o.key) ? "is-selected" : ""}`}>
                  <td>
                    {writable && <input type="checkbox" aria-label={`Select ${leaf(o.key)}`} checked={selected.has(o.key)} onChange={() => toggle(o.key)} />}
                  </td>
                  <td className="fm-ellipsis">{leaf(o.key)}</td>
                  <td className="num mono">{bytes(o.size)}</td>
                  <td className="small muted">{dateTime(o.lastModified)}</td>
                  <td className="s3b__acts">
                    <a className="btn btn--ghost btn--sm" href={downloadUrl(bucket.name, o.key)} download aria-label={`Download ${leaf(o.key)}`}>
                      <DownloadIcon size={14} />
                    </a>
                    {bucket.access !== "admin" && (
                      <Button size="sm" variant="ghost" aria-label={`Share link to ${leaf(o.key)}`} onClick={() => setDialog({ kind: "link", key: o.key })}>
                        <ShareIcon size={14} />
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {q.data.hidden > 0 && (
            <p className="small muted pad">
              {q.data.hidden} names here aren't plain paths and aren't shown; an S3 client can still reach them.
            </p>
          )}
        </div>
      )}
      {dialog?.kind === "folder" && <NewFolder bucket={bucket.name} prefix={prefix} onDone={() => void refresh()} onClose={() => setDialog(null)} />}
      {dialog?.kind === "delete" && (
        <ConfirmDialog
          title={`Delete ${selected.size} ${selected.size === 1 ? "object" : "objects"}?`}
          confirmLabel="Delete"
          onClose={() => setDialog(null)}
          onConfirm={async () => {
            await unwrap(api.POST("/s3/buckets/{bucket}/objects/delete", { params: { path: { bucket: bucket.name } }, body: { keys: [...selected] } }));
            setSelected(new Set());
            void refresh();
          }}
        >
          {[...selected].slice(0, 5).map(leaf).join(", ")}
          {selected.size > 5 ? ` and ${selected.size - 5} more` : ""}. With versioning on, older versions stay until they're deleted with an S3 client.
        </ConfirmDialog>
      )}
      {dialog?.kind === "link" && (
        <LinkDialog bucket={bucket.name} objectKey={dialog.key} canPublic={!!info.data?.publicEndpoint} onClose={() => setDialog(null)} />
      )}
    </div>
  );
}

function NewFolder({ bucket, prefix, onDone, onClose }: { bucket: string; prefix: string; onDone: () => void; onClose: () => void }) {
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const key = `${prefix}${name}/`;
  const problem = name ? (name.includes("/") ? "One folder at a time (no /)" : keyProblem(key)) : null;
  return (
    <Dialog
      title="New folder"
      onClose={onClose}
      onSubmit={async () => {
        if (!name || problem) return;
        setBusy(true);
        try {
          await unwrap(api.POST("/s3/buckets/{bucket}/folder", { params: { path: { bucket } }, body: { key } }));
          onDone();
          onClose();
        } catch (e) {
          setErr(s3ErrorMessage(e));
          setBusy(false);
        }
      }}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" busy={busy} disabled={!name || !!problem}>
            Make folder
          </Button>
        </>
      }
    >
      <Field label="Name" error={problem ?? undefined}>
        {(id) => <TextInput id={id} value={name} onChange={(e) => setName(e.target.value)} autoComplete="off" />}
      </Field>
      {err && <Alert tone="bad">{err}</Alert>}
    </Dialog>
  );
}

const expiries: [number, string][] = [
  [3600, "1 hour"],
  [86400, "1 day"],
  [3 * 86400, "3 days"],
  [7 * 86400, "7 days (the most)"],
];

function LinkDialog({ bucket, objectKey, canPublic, onClose }: { bucket: string; objectKey: string; canPublic: boolean; onClose: () => void }) {
  const [expires, setExpires] = useState(86400);
  const [pub, setPub] = useState(false);
  const [link, setLink] = useState<{ url: string; expires: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  return (
    <Dialog
      title={`Share link to ${leaf(objectKey)}`}
      description="Anyone with the link can download this file until it expires. Revoke all your links at once in S3 Buckets › Access keys."
      onClose={onClose}
      footer={
        link ? (
          <Button variant="primary" onClick={onClose}>
            Done
          </Button>
        ) : (
          <>
            <Button onClick={onClose}>Cancel</Button>
            <Button
              variant="primary"
              busy={busy}
              onClick={async () => {
                setBusy(true);
                setErr(null);
                try {
                  const r = await unwrap(
                    api.POST("/s3/buckets/{bucket}/link", { params: { path: { bucket } }, body: { key: objectKey, expiresIn: expires, public: pub } }),
                  );
                  setLink(r);
                } catch (e) {
                  setErr(s3ErrorMessage(e));
                }
                setBusy(false);
              }}
            >
              Make link
            </Button>
          </>
        )
      }
    >
      {!link ? (
        <div className="stack">
          <Field label="Lasts">
            {(id) => (
              <Select id={id} value={expires} onChange={(e) => setExpires(Number(e.target.value))}>
                {expiries.map(([s, l]) => (
                  <option key={s} value={s}>
                    {l}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          {canPublic && (
            <label className="row small">
              <input type="checkbox" checked={pub} onChange={(e) => setPub(e.target.checked)} /> Use the published address (works from the internet)
            </label>
          )}
          {err && <Alert tone="bad">{err}</Alert>}
        </div>
      ) : (
        <div className="stack">
          <TextInput readOnly value={link.url} aria-label="Link" onFocus={(e) => e.target.select()} />
          <div className="row">
            <Button
              size="sm"
              onClick={() => {
                void navigator.clipboard?.writeText(link.url);
                toast("success", "Link copied");
              }}
            >
              Copy
            </Button>
            <span className="small muted">Expires {dateTime(link.expires)}</span>
          </div>
        </div>
      )}
    </Dialog>
  );
}
