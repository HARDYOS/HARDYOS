import type { S3Bucket, S3Key, S3NewKey, S3Share } from "@hardy/api-client";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, unwrap } from "../../api";
import { bytes, dateTime } from "../../format";
import { BucketIcon, KeyIcon, PlusIcon, TrashIcon, UsersIcon } from "../../icons";
import { type AppProps, useShell } from "../../shell";
import { Alert, AppLayout, Badge, Button, Card, EmptyState, ErrorBox, Field, Loading, PageHeader, Progress, Select, SideNav, TextInput, Toggle } from "../../ui";
import { ConfirmDialog, Dialog } from "../../ui/Dialog";
import { toast } from "../../ui/toasts";
import { BucketBrowser } from "./BucketBrowser";
import { bucketNameProblem, s3Error, s3ErrorMessage, s3Keys, useAccessKeys, useBuckets, useS3Info } from "./s3Api";
import "./s3.css";

const KEYS = "__keys";

/** S3 Buckets: a person's buckets, what's shared with them, and their access keys (docs/s3.md). */
export default function S3Buckets({ args }: AppProps) {
  const shell = useShell();
  const admin = shell.user.role === "admin";
  const info = useS3Info();
  const [all, setAll] = useState(false);
  const buckets = useBuckets(all, !!info.data?.enabled);
  const [active, setActive] = useState<string>(args?.bucket ?? "");
  const [creating, setCreating] = useState(false);

  if (info.isPending) return <Loading label="Opening S3 Buckets…" />;
  if (info.isError) return <ErrorBox error={s3Error(info.error)} onRetry={() => info.refetch()} />;
  if (!info.data.enabled)
    return (
      <div className="pad">
        <EmptyState
          icon={<BucketIcon size={28} />}
          title="S3 storage isn't turned on"
          action={
            admin ? (
              <Button variant="primary" onClick={() => shell.openApp("os.hardy.control", { section: "s3" })}>
                Turn it on in Control Panel
              </Button>
            ) : undefined
          }
        >
          {admin ? "Turn S3 storage on in Control Panel › S3 Storage, on the pool it should use." : "Ask an administrator to turn S3 storage on."}
        </EmptyState>
      </div>
    );
  const list = buckets.data ?? [];
  const own = list.filter((b) => b.access === "owner");
  const shared = list.filter((b) => b.access === "read" || b.access === "write");
  const others = list.filter((b) => b.access === "admin");
  const current = list.find((b) => b.name === active);
  const page = active === KEYS ? "keys" : current ? "bucket" : "home";

  return (
    <AppLayout
      nav={
        <SideNav
          label="Buckets"
          active={active || "__home"}
          onSelect={(id) => setActive(id === "__home" ? "" : id)}
          items={[
            { id: "__home", label: "Overview", icon: <BucketIcon size={16} /> },
            ...own.map((b) => ({ id: b.name, label: b.name, icon: <BucketIcon size={16} />, group: "My buckets" })),
            ...shared.map((b) => ({ id: b.name, label: b.name, icon: <UsersIcon size={16} />, group: "Shared with me" })),
            ...others.map((b) => ({ id: b.name, label: b.name, icon: <BucketIcon size={16} />, group: "Everyone's (administrator)" })),
            { id: KEYS, label: "Access keys", icon: <KeyIcon size={16} />, group: "Access" },
          ]}
          footer={
            <div className="stack s3-nav-foot">
              <Button size="sm" variant="primary" onClick={() => setCreating(true)}>
                <PlusIcon size={14} /> New bucket
              </Button>
              {admin && <Toggle label="Everyone's buckets" checked={all} onChange={setAll} />}
            </div>
          }
        />
      }
    >
      {page === "home" && <Overview list={own} onOpen={setActive} onCreate={() => setCreating(true)} loading={buckets.isPending} />}
      {page === "keys" && <AccessKeys />}
      {page === "bucket" && current && <BucketPage key={current.name} bucket={current} admin={admin} onGone={() => setActive("")} />}
      {creating && <CreateBucket onClose={() => setCreating(false)} onMade={(n) => setActive(n)} />}
    </AppLayout>
  );
}

function Usage() {
  const info = useS3Info();
  if (!info.data) return null;
  const { used, limit } = info.data;
  return (
    <Card title="Your storage">
      {limit > 0 ? (
        <Progress value={Math.min(100, (used / limit) * 100)} tone={used / limit > 0.9 ? "warn" : "accent"} label={`${bytes(used)} of ${bytes(limit)}`} />
      ) : (
        <p className="mono">{bytes(used)} used (no limit)</p>
      )}
      <p className="small muted">Usage is counted every minute or so; your buckets share your limit.</p>
    </Card>
  );
}

function Overview({ list, onOpen, onCreate, loading }: { list: S3Bucket[]; onOpen: (n: string) => void; onCreate: () => void; loading: boolean }) {
  const info = useS3Info();
  return (
    <>
      <PageHeader title="S3 Buckets" subtitle="Object storage for backups, apps and tools that speak S3. Buckets are yours unless you share them." />
      <Usage />
      <Card title="Connect an S3 client">
        <dl className="s3-kv">
          <dt>Endpoint (home and NetBird)</dt>
          <dd className="mono">{info.data?.endpoint}</dd>
          {info.data?.publicEndpoint && (
            <>
              <dt>Endpoint (internet)</dt>
              <dd className="mono">{info.data.publicEndpoint}</dd>
            </>
          )}
          <dt>Region</dt>
          <dd className="mono">{info.data?.region}</dd>
          <dt>Addressing</dt>
          <dd>Path style (force_path_style / s3ForcePathStyle)</dd>
        </dl>
        <p className="small muted">Make an access key under Access keys. Buckets are made here, not with the S3 client.</p>
      </Card>
      <Card title="My buckets">
        {loading ? (
          <Loading />
        ) : list.length === 0 ? (
          <EmptyState icon={<BucketIcon size={26} />} title="No buckets yet" action={<Button onClick={onCreate}>New bucket</Button>} />
        ) : (
          <table className="s3b__table">
            <thead>
              <tr>
                <th>Bucket</th>
                <th className="num">Used</th>
                <th>Shared with</th>
              </tr>
            </thead>
            <tbody>
              {list.map((b) => (
                <tr key={b.name} className="s3b__row" onClick={() => onOpen(b.name)}>
                  <td>
                    <button type="button" className="s3b__name" onClick={() => onOpen(b.name)}>
                      <BucketIcon size={16} /> {b.name}
                    </button>
                  </td>
                  <td className="num mono">{bytes(b.used)}</td>
                  <td className="small muted">{b.shares.length === 0 ? "—" : b.shares.map((s) => s.principal.name).join(", ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </>
  );
}

function CreateBucket({ onClose, onMade }: { onClose: () => void; onMade: (n: string) => void }) {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const problem = name ? bucketNameProblem(name) : null;
  return (
    <Dialog
      title="New bucket"
      description="Bucket names are shared by everyone on this server, so pick one that's yours, like alice-photos."
      onClose={onClose}
      onSubmit={async () => {
        if (!name || problem) return;
        setBusy(true);
        setErr(null);
        try {
          await unwrap(api.POST("/s3/buckets", { body: { name } }));
          await qc.invalidateQueries({ queryKey: ["s3"] });
          onMade(name);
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
            Create bucket
          </Button>
        </>
      }
    >
      <Field label="Name" error={problem}>
        {(id) => <TextInput id={id} value={name} onChange={(e) => setName(e.target.value.toLowerCase())} autoComplete="off" spellCheck={false} />}
      </Field>
      {err && <Alert tone="bad">{err}</Alert>}
    </Dialog>
  );
}

function BucketPage({ bucket, admin, onGone }: { bucket: S3Bucket; admin: boolean; onGone: () => void }) {
  const [tab, setTab] = useState<"objects" | "sharing" | "settings">("objects");
  const manage = bucket.access === "owner" || bucket.access === "admin";
  return (
    <div className="s3-page">
      <PageHeader
        title={bucket.name}
        subtitle={
          bucket.access === "owner"
            ? "Your bucket"
            : bucket.ownerId === 0
              ? "Its owner was removed; an administrator can give it to someone"
              : `${bucket.owner}'s bucket`
        }
        badge={<Badge tone={bucket.access === "read" ? "neutral" : "accent"}>{({ owner: "Owner", write: "Read and write", read: "Read only", admin: "Administrator" } as Record<string, string>)[bucket.access]}</Badge>}
      />
      <div className="s3-tabs" role="tablist">
        {(["objects", ...(manage ? ["sharing", "settings"] : [])] as const).map((t) => (
          <button key={t} type="button" role="tab" aria-selected={tab === t} className={`s3-tab ${tab === t ? "is-active" : ""}`} onClick={() => setTab(t as typeof tab)}>
            {{ objects: "Objects", sharing: "Sharing", settings: "Settings" }[t]}
          </button>
        ))}
      </div>
      {tab === "objects" && <BucketBrowser bucket={bucket} />}
      {tab === "sharing" && manage && <Sharing bucket={bucket} />}
      {tab === "settings" && manage && <BucketSettings bucket={bucket} admin={admin} onGone={onGone} />}
    </div>
  );
}

function Sharing({ bucket }: { bucket: S3Bucket }) {
  const qc = useQueryClient();
  const [shares, setShares] = useState<S3Share[]>(bucket.shares);
  const [kind, setKind] = useState<"user" | "group">("user");
  const [name, setName] = useState("");
  const [access, setAccess] = useState<"read" | "write">("read");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const save = async (next: S3Share[]) => {
    setBusy(true);
    setErr(null);
    try {
      await unwrap(api.PUT("/s3/buckets/{bucket}/shares", { params: { path: { bucket: bucket.name } }, body: { shares: next } }));
      setShares(next);
      await qc.invalidateQueries({ queryKey: ["s3", "buckets"] });
      toast("success", "Sharing saved");
    } catch (e) {
      setErr(s3ErrorMessage(e));
    }
    setBusy(false);
  };
  return (
    <Card title="Who else may use this bucket">
      <p className="small muted">
        People use a shared bucket with their own access keys. Read only lets them list and download; read and write lets them upload and delete too.
        Taking a share away works at once.
      </p>
      {shares.length === 0 ? (
        <p className="small">Only you{bucket.access === "admin" ? " (the owner)" : ""}.</p>
      ) : (
        <table className="s3b__table">
          <tbody>
            {shares.map((s) => (
              <tr key={`${s.principal.kind}:${s.principal.name}`}>
                <td>
                  {s.principal.kind === "group" ? <UsersIcon size={14} /> : null} {s.principal.name}
                </td>
                <td className="small">{s.access === "write" ? "Read and write" : "Read only"}</td>
                <td className="s3b__acts">
                  <Button size="sm" variant="ghost" aria-label={`Stop sharing with ${s.principal.name}`} disabled={busy} onClick={() => void save(shares.filter((x) => x !== s))}>
                    <TrashIcon size={14} />
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <div className="s3-share-add">
        <Select aria-label="User or group" value={kind} onChange={(e) => setKind(e.target.value as "user" | "group")}>
          <option value="user">Person</option>
          <option value="group">Domain group</option>
        </Select>
        <TextInput
          aria-label="Name"
          placeholder={kind === "user" ? "alice or HOME\\alice" : "HOME\\Family"}
          value={name}
          onChange={(e) => setName(e.target.value)}
          autoComplete="off"
        />
        <Select aria-label="Access" value={access} onChange={(e) => setAccess(e.target.value as "read" | "write")}>
          <option value="read">Read only</option>
          <option value="write">Read and write</option>
        </Select>
        <Button
          variant="primary"
          busy={busy}
          disabled={!name.trim()}
          onClick={() => {
            void save([...shares, { principal: { kind, name: name.trim() }, access }]);
            setName("");
          }}
        >
          Share
        </Button>
      </div>
      {err && <Alert tone="bad">{err}</Alert>}
    </Card>
  );
}

function BucketSettings({ bucket, admin, onGone }: { bucket: S3Bucket; admin: boolean; onGone: () => void }) {
  const qc = useQueryClient();
  const versioning = useQuery({
    queryKey: ["s3", "versioning", bucket.name],
    queryFn: () => unwrap(api.GET("/s3/buckets/{bucket}/versioning", { params: { path: { bucket: bucket.name } } })),
  });
  const [deleting, setDeleting] = useState(false);
  const [force, setForce] = useState(false);
  const [owner, setOwner] = useState("");
  return (
    <>
      <Card title="Versioning">
        {versioning.isPending ? (
          <Loading />
        ) : versioning.isError ? (
          <ErrorBox error={s3Error(versioning.error)} />
        ) : (
          <Toggle
            label="Keep older versions"
            description="Overwritten and deleted objects keep their older versions (they count towards the limit). Turning it off suspends it; versions already kept stay."
            checked={versioning.data.enabled}
            onChange={async (on) => {
              try {
                await unwrap(api.PUT("/s3/buckets/{bucket}/versioning", { params: { path: { bucket: bucket.name } }, body: { enabled: on } }));
                await versioning.refetch();
              } catch (e) {
                toast("error", "Couldn't change versioning", s3ErrorMessage(e));
              }
            }}
          />
        )}
      </Card>
      {admin && (
        <Card title="Owner">
          <p className="small muted">Give this bucket to another account (by its id in Control Panel › S3 Storage › People).</p>
          <div className="row">
            <TextInput aria-label="Account id" inputMode="numeric" value={owner} onChange={(e) => setOwner(e.target.value.replace(/\D/g, ""))} />
            <Button
              disabled={!owner}
              onClick={async () => {
                try {
                  await unwrap(api.PUT("/s3/buckets/{bucket}/owner", { params: { path: { bucket: bucket.name } }, body: { userId: Number(owner) } }));
                  await qc.invalidateQueries({ queryKey: ["s3", "buckets"] });
                  toast("success", "Owner changed");
                } catch (e) {
                  toast("error", "Couldn't change the owner", s3ErrorMessage(e));
                }
              }}
            >
              Give
            </Button>
          </div>
        </Card>
      )}
      <Card title="Delete this bucket">
        <label className="row small">
          <input type="checkbox" checked={force} onChange={(e) => setForce(e.target.checked)} /> Delete everything in it too (and its older versions)
        </label>
        <div className="row">
          <Button variant="danger" onClick={() => setDeleting(true)}>
            <TrashIcon size={14} /> Delete bucket
          </Button>
        </div>
      </Card>
      {deleting && (
        <ConfirmDialog
          title={`Delete ${bucket.name}?`}
          confirmLabel="Delete bucket"
          typeToConfirm={bucket.name}
          onClose={() => setDeleting(false)}
          onConfirm={async () => {
            await unwrap(
              api.POST("/s3/buckets/{bucket}/delete", { params: { path: { bucket: bucket.name } }, body: { confirm: bucket.name, force } }),
            );
            await qc.invalidateQueries({ queryKey: ["s3"] });
            onGone();
          }}
        >
          {force
            ? "The bucket and everything in it are deleted. Snapshots of S3 storage still hold them until they expire."
            : "Only an empty bucket can be deleted this way; tick “Delete everything in it too” for one with objects."}
        </ConfirmDialog>
      )}
    </>
  );
}

function AccessKeys() {
  const qc = useQueryClient();
  const keys = useAccessKeys();
  const [creating, setCreating] = useState(false);
  const [made, setMade] = useState<S3NewKey | null>(null);
  const [revoking, setRevoking] = useState<S3Key | null>(null);
  const [revokeLinks, setRevokeLinks] = useState(false);
  return (
    <>
      <PageHeader
        title="Access keys"
        subtitle="An S3 client signs in with an access key and its secret. A key can do what you can: your buckets and the ones shared with you."
        actions={
          <Button variant="primary" onClick={() => setCreating(true)}>
            <PlusIcon size={14} /> New access key
          </Button>
        }
      />
      <Card>
        {keys.isPending ? (
          <Loading />
        ) : keys.isError ? (
          <ErrorBox error={s3Error(keys.error)} />
        ) : keys.data.length === 0 ? (
          <EmptyState icon={<KeyIcon size={26} />} title="No access keys yet" />
        ) : (
          <table className="s3b__table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Access key</th>
                <th>Made</th>
                <th>Expires</th>
                <th aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {keys.data.map((k) => (
                <tr key={k.accessKey}>
                  <td>{k.name}</td>
                  <td className="mono">{k.accessKey}</td>
                  <td className="small muted">{dateTime(k.created)}</td>
                  <td className="small muted">{k.expires ? dateTime(k.expires) : "Never"}</td>
                  <td className="s3b__acts">
                    <Button size="sm" variant="danger" onClick={() => setRevoking(k)}>
                      Revoke
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      <Card title="Share links">
        <p className="small muted">Share links you made stop working when they expire. To stop all of them now, revoke them; new links work as before.</p>
        <Button variant="danger" onClick={() => setRevokeLinks(true)}>
          Revoke all my share links
        </Button>
      </Card>
      {creating && <CreateKey onClose={() => setCreating(false)} onMade={(k) => setMade(k)} />}
      {made && (
        <Dialog
          title="Your new access key"
          description="Copy the secret now: HardlineOS doesn't keep it and can't show it again."
          onClose={() => {
            setMade(null);
            void qc.invalidateQueries({ queryKey: s3Keys.keys(false) });
          }}
          footer={
            <Button variant="primary" onClick={() => setMade(null)}>
              I've copied it
            </Button>
          }
        >
          <dl className="s3-kv">
            <dt>Access key</dt>
            <dd className="mono">{made.accessKey}</dd>
            <dt>Secret key</dt>
            <dd className="mono s3-secret">{made.secretKey}</dd>
          </dl>
          <Button
            size="sm"
            onClick={() => {
              void navigator.clipboard?.writeText(`${made.accessKey}\n${made.secretKey}`);
              toast("success", "Copied");
            }}
          >
            Copy both
          </Button>
        </Dialog>
      )}
      {revoking && (
        <ConfirmDialog
          title={`Revoke ${revoking.name}?`}
          confirmLabel="Revoke"
          onClose={() => setRevoking(null)}
          onConfirm={async () => {
            await unwrap(api.DELETE("/s3/keys/{key}", { params: { path: { key: revoking.accessKey } } }));
            await qc.invalidateQueries({ queryKey: ["s3", "keys"] });
          }}
        >
          Anything using {revoking.accessKey} stops working at once.
        </ConfirmDialog>
      )}
      {revokeLinks && (
        <ConfirmDialog
          title="Revoke all your share links?"
          confirmLabel="Revoke links"
          onClose={() => setRevokeLinks(false)}
          onConfirm={async () => {
            await unwrap(api.POST("/s3/links/revoke"));
            toast("success", "Your share links stopped working");
          }}
        >
          Every link you've made to a file in S3 storage stops working at once.
        </ConfirmDialog>
      )}
    </>
  );
}

function CreateKey({ onClose, onMade }: { onClose: () => void; onMade: (k: S3NewKey) => void }) {
  const [name, setName] = useState("");
  const [expiry, setExpiry] = useState("never");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const days = { never: 0, "30": 30, "90": 90, "365": 365 }[expiry] ?? 0;
  return (
    <Dialog
      title="New access key"
      onClose={onClose}
      onSubmit={async () => {
        if (!name.trim()) return;
        setBusy(true);
        setErr(null);
        try {
          const body = { name: name.trim(), ...(days > 0 ? { expires: new Date(Date.now() + days * 86_400_000).toISOString() } : {}) };
          const k = await unwrap(api.POST("/s3/keys", { body }));
          onMade(k);
          onClose();
        } catch (e) {
          setErr(s3ErrorMessage(e));
          setBusy(false);
        }
      }}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" busy={busy} disabled={!name.trim()}>
            Make key
          </Button>
        </>
      }
    >
      <Field label="Name" hint="What uses it, like “laptop backups”.">
        {(id) => <TextInput id={id} value={name} maxLength={48} onChange={(e) => setName(e.target.value)} autoComplete="off" />}
      </Field>
      <Field label="Expires">
        {(id) => (
          <Select id={id} value={expiry} onChange={(e) => setExpiry(e.target.value)}>
            <option value="never">Never</option>
            <option value="30">In 30 days</option>
            <option value="90">In 90 days</option>
            <option value="365">In a year</option>
          </Select>
        )}
      </Field>
      {err && <Alert tone="bad">{err}</Alert>}
    </Dialog>
  );
}
