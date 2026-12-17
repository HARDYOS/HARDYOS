import type { S3SettingsView } from "@hardy/api-client";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, errorMessage, unwrap } from "../../api";
import { bytes, dateTime } from "../../format";
import { useDataPools } from "../../hooks/queries";
import { Alert, Badge, Button, Card, ErrorBox, Field, Loading, PageHeader, Select, Stat, TextInput, Toggle } from "../../ui";
import { ConfirmDialog } from "../../ui/Dialog";
import { toast } from "../../ui/toasts";
import { s3Keys } from "../s3/s3Api";

const GiB = 1024 ** 3;

/** "", a number of GiB → bytes (0: none). */
export function gibToBytes(v: string): number {
  const n = Number(v.trim());
  return v.trim() === "" || !Number.isFinite(n) || n <= 0 ? 0 : Math.round(n * GiB);
}

const toGiB = (b: number) => (b > 0 ? String(Math.round((b / GiB) * 100) / 100) : "");

/** Control Panel › S3 Storage: RustFS on one dataset, limits, publishing, snapshots (docs/s3.md). */
export function S3Storage() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: s3Keys.settings, queryFn: () => unwrap(api.GET("/s3/settings")), refetchInterval: 15_000 });
  if (q.isPending) return <Loading />;
  if (q.isError) return <ErrorBox error={q.error} onRetry={() => q.refetch()} />;
  const st = q.data;
  const refresh = () => qc.invalidateQueries({ queryKey: ["s3"] });
  return (
    <>
      <PageHeader
        title="S3 Storage"
        subtitle="Buckets for backups, apps and S3 tools: everyone gets their own, and can share them with people or groups."
        badge={st.enabled ? <Badge tone={st.status?.active === "active" ? "good" : "warn"}>{st.status?.active === "active" ? "On" : "Not running"}</Badge> : <Badge>Off</Badge>}
      />
      {!st.enabled ? <TurnOn st={st} onDone={refresh} /> : <Running st={st} onDone={refresh} />}
      <Card title="How it works">
        <ul className="small muted" style={{ margin: 0, paddingLeft: 18, display: "grid", gap: 6 }}>
          <li>RustFS {st.version} keeps every bucket in one dataset, &lt;pool&gt;/s3, so snapshots, cloud backups and replication include all buckets with their users and keys.</li>
          <li>Everyone signs in to S3 with their own access keys (S3 Buckets › Access keys). A key only reaches its owner's buckets and the ones shared with them.</li>
          <li>The endpoint is https://&lt;server&gt;:{st.port} on the home network and over NetBird; publishing adds https://{st.publicName || "s3.<base domain>"} on the internet. Only signed requests get through; path-style addressing.</li>
          <li>The limits: each person's buckets share their limit; the storage limit caps all of S3 storage.</li>
        </ul>
      </Card>
    </>
  );
}

function TurnOn({ st, onDone }: { st: S3SettingsView; onDone: () => void }) {
  const pools = useDataPools();
  const names = (pools.data ?? []).map((p) => p.name);
  const [pool, setPool] = useState(st.pool || "");
  const [quota, setQuota] = useState("");
  const [limit, setLimit] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const chosen = pool || names[0] || "";
  return (
    <Card title="Turn on">
      <p className="small muted">Makes the dataset &lt;pool&gt;/s3 and starts RustFS. Nothing else changes; you can turn it off again (the data stays).</p>
      <div className="grid-3">
        <Field label="Pool">
          {(id) => (
            <Select id={id} value={chosen} onChange={(e) => setPool(e.target.value)}>
              {names.map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label="Storage limit (GiB)" hint="All of S3 storage; empty: none (at least 1 GiB).">
          {(id) => <TextInput id={id} inputMode="decimal" value={quota} onChange={(e) => setQuota(e.target.value)} />}
        </Field>
        <Field label="Each person's limit (GiB)" hint="Empty: none. Can be set per person later.">
          {(id) => <TextInput id={id} inputMode="decimal" value={limit} onChange={(e) => setLimit(e.target.value)} />}
        </Field>
      </div>
      {names.length === 0 && !pools.isPending && <Alert tone="warn">Make a storage pool first (Storage Manager).</Alert>}
      {err && <Alert tone="bad">{err}</Alert>}
      <div className="row">
        <Button
          variant="primary"
          busy={busy}
          disabled={!chosen}
          onClick={async () => {
            setBusy(true);
            setErr(null);
            try {
              await unwrap(api.POST("/s3/enable", { body: { pool: chosen, quotaBytes: gibToBytes(quota), defaultLimit: gibToBytes(limit) } }));
              toast("success", "S3 storage is on");
              onDone();
            } catch (e) {
              setErr(errorMessage(e));
            }
            setBusy(false);
          }}
        >
          Turn on S3 storage
        </Button>
      </div>
    </Card>
  );
}

function Running({ st, onDone }: { st: S3SettingsView; onDone: () => void }) {
  const [quota, setQuota] = useState(toGiB(st.quotaBytes));
  const [limit, setLimit] = useState(toGiB(st.defaultLimit));
  const [published, setPublished] = useState(st.published);
  const [snapshots, setSnapshots] = useState(st.snapshots);
  const [maxBuckets, setMaxBuckets] = useState(String(st.maxBuckets));
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [off, setOff] = useState(false);
  const s = st.status;
  return (
    <>
      <AccountsAttention />
      <Card title="RustFS">
        <div className="grid-3">
          <Stat label="Dataset" value={<span className="mono">{s?.dataset ?? `${st.pool}/s3`}</span>} sub={s?.mounted ? "mounted" : "not mounted"} />
          <Stat label="Used" value={<span className="mono">{bytes(s?.used ?? 0)}</span>} sub={s && s.quota > 0 ? `of ${bytes(s.quota)}` : "no storage limit"} />
          <Stat label="Snapshots hold" value={<span className="mono">{bytes(s?.snapshotBytes ?? 0)}</span>} />
        </div>
        {s && s.active !== "active" && <Alert tone="warn">RustFS is {s.active}. HardlineOS starts it again by itself; see the system log if it stays down.</Alert>}
      </Card>
      <Card title="Settings">
        <div className="grid-3">
          <Field label="Storage limit (GiB)" hint="All of S3 storage (the dataset's quota); empty: none.">
            {(id) => <TextInput id={id} inputMode="decimal" value={quota} onChange={(e) => setQuota(e.target.value)} />}
          </Field>
          <Field label="Each person's limit (GiB)" hint="Unless set for them below; empty: none.">
            {(id) => <TextInput id={id} inputMode="decimal" value={limit} onChange={(e) => setLimit(e.target.value)} />}
          </Field>
          <Field label="Buckets per person">
            {(id) => <TextInput id={id} inputMode="numeric" value={maxBuckets} onChange={(e) => setMaxBuckets(e.target.value.replace(/\D/g, ""))} />}
          </Field>
        </div>
        <Toggle
          label={`Publish on the internet${st.publicName ? ` (https://${st.publicName})` : ""}`}
          description="Through Remote Access, with a trusted certificate. There's no HardlineOS sign-in in front: S3 clients sign every request, and only signed requests get through, rate limited."
          checked={published}
          disabled={!st.publicName}
          onChange={setPublished}
        />
        {!st.publicName && <p className="small muted">Set up Remote Access with a base domain to publish it.</p>}
        <Toggle label="Scheduled snapshots" description="Daily (kept 14) and weekly (kept 8) snapshots of all of S3 storage." checked={snapshots} onChange={setSnapshots} />
        {err && <Alert tone="bad">{err}</Alert>}
        <div className="row">
          <Button
            variant="primary"
            busy={busy}
            onClick={async () => {
              setBusy(true);
              setErr(null);
              try {
                await unwrap(
                  api.PUT("/s3/settings", {
                    body: { quotaBytes: gibToBytes(quota), defaultLimit: gibToBytes(limit), published, snapshots, maxBuckets: Number(maxBuckets) || 100 },
                  }),
                );
                toast("success", "S3 storage settings saved");
                onDone();
              } catch (e) {
                setErr(errorMessage(e));
              }
              setBusy(false);
            }}
          >
            Save
          </Button>
          <Button variant="danger" onClick={() => setOff(true)}>
            Turn off
          </Button>
        </div>
      </Card>
      <People defaultLimit={st.defaultLimit} />
      <Snapshots />
      {off && (
        <ConfirmDialog
          title="Turn off S3 storage?"
          confirmLabel="Turn off"
          typeToConfirm="s3"
          onClose={() => setOff(false)}
          onConfirm={async () => {
            await unwrap(api.POST("/s3/disable", { body: { confirm: "s3" } }));
            onDone();
          }}
        >
          RustFS stops and every S3 client loses access. Buckets, keys and the dataset stay; turning it on again brings them back.
        </ConfirmDialog>
      )}
    </>
  );
}

function People({ defaultLimit }: { defaultLimit: number }) {
  const q = useQuery({ queryKey: s3Keys.people, queryFn: () => unwrap(api.GET("/s3/people")) });
  const [edit, setEdit] = useState<{ id: number; value: string } | null>(null);
  return (
    <Card title="People">
      {q.isPending ? (
        <Loading />
      ) : q.isError ? (
        <ErrorBox error={q.error} />
      ) : (
        <table className="s3b__table">
          <thead>
            <tr>
              <th>Account</th>
              <th className="num">Id</th>
              <th className="num">Buckets</th>
              <th className="num">Keys</th>
              <th className="num">Used</th>
              <th>Limit</th>
            </tr>
          </thead>
          <tbody>
            {q.data.map((p) => (
              <tr key={p.userId}>
                <td>{p.username}</td>
                <td className="num mono">{p.userId}</td>
                <td className="num mono">{p.buckets}</td>
                <td className="num mono">{p.keys}</td>
                <td className="num mono">{bytes(p.used)}</td>
                <td>
                  {edit?.id === p.userId ? (
                    <span className="row">
                      <TextInput aria-label={`${p.username}'s limit in GiB`} value={edit.value} onChange={(e) => setEdit({ id: p.userId, value: e.target.value })} />
                      <Button
                        size="sm"
                        variant="primary"
                        onClick={async () => {
                          const v = edit.value.trim();
                          const lim = v === "" ? -1 : v === "0" ? 0 : gibToBytes(v);
                          try {
                            await unwrap(api.PUT("/s3/people/{id}/limit", { params: { path: { id: p.userId } }, body: { limit: lim } }));
                            setEdit(null);
                            await q.refetch();
                          } catch (e) {
                            toast("error", "Couldn't set the limit", errorMessage(e));
                          }
                        }}
                      >
                        Set
                      </Button>
                    </span>
                  ) : (
                    <button type="button" className="s3-link-btn" onClick={() => setEdit({ id: p.userId, value: p.custom ? toGiB(p.limit) || "0" : "" })}>
                      {p.limit > 0 ? bytes(p.limit) : "none"}
                      {p.custom ? "" : defaultLimit > 0 ? " (default)" : ""}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p className="small muted">A limit in GiB; empty uses the default, 0 means none.</p>
    </Card>
  );
}

/** Accounts and keys RustFS has that HardlineOS has no records of: turned off until an administrator decides (restore or remove). */
function AccountsAttention() {
  const qc = useQueryClient();
  // Polled only while a decision waits (the server answers from its last pass).
  const q = useQuery({
    queryKey: ["s3", "attention"],
    queryFn: () => unwrap(api.GET("/s3/attention")),
    refetchInterval: (query) => (query.state.data?.waiting ? 30_000 : false),
  });
  const [ask, setAsk] = useState<"restore" | "cleanup" | "dismiss" | null>(null);
  if (!q.data || (!q.data.waiting && q.data.unknown.length === 0 && q.data.strayKeys === 0)) return null;
  const a = q.data;
  const done = () => qc.invalidateQueries({ queryKey: ["s3"] });
  return (
    <Card title="Accounts waiting for you">
      <Alert tone="warn">
        {a.reason || "RustFS has accounts or access keys HardlineOS has no records of."} They're turned off, and S3 storage's endpoint stays closed until
        you decide.
      </Alert>
      <p className="small">
        <span className="mono">{a.unknown.length}</span> accounts and <span className="mono">{a.strayKeys}</span> access keys HardlineOS has no records of.
      </p>
      {a.canRestore && (
        <>
          <p className="small">These accounts and access keys can be restored from the storage's own record (same account id and name here):</p>
          <table className="s3b__table">
            <tbody>
              {a.restorable.map((r) => (
                <tr key={r.userId}>
                  <td>{r.username}</td>
                  <td className="small muted">{r.keys.length ? r.keys.join(", ") : "no access keys"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      <div className="row">
        {a.waiting && a.unknown.length === 0 && a.strayKeys === 0 && (
          <Button variant="primary" onClick={() => setAsk("dismiss")}>
            Nothing left: dismiss
          </Button>
        )}
        {a.canRestore && (
          <Button variant="primary" onClick={() => setAsk("restore")}>
            Restore these accounts and keys
          </Button>
        )}
        {(a.unknown.length > 0 || a.strayKeys > 0) && (
          <Button variant="danger" onClick={() => setAsk("cleanup")}>
            Remove the unknown accounts and keys
          </Button>
        )}
      </div>
      {ask === "restore" && (
        <ConfirmDialog
          title="Restore S3 accounts and keys from the storage?"
          confirmLabel="Restore"
          typeToConfirm="restore S3 accounts and keys from this storage"
          onClose={() => setAsk(null)}
          onConfirm={async () => {
            await unwrap(
              api.POST("/s3/accounts/restore", { body: { confirm: "restore S3 accounts and keys from this storage", planDigest: a.planDigest } }),
            );
            toast("success", "S3 accounts restored");
            await done();
          }}
        >
          The accounts listed get their S3 access back with the access keys listed. Anyone who knows one of those keys' secrets can use it again, so only do
          this for storage you restored yourself.
        </ConfirmDialog>
      )}
      {ask === "dismiss" && (
        <ConfirmDialog
          title="Dismiss the wait?"
          confirmLabel="Dismiss"
          typeToConfirm="dismiss the S3 wait"
          onClose={() => setAsk(null)}
          onConfirm={async () => {
            await unwrap(api.POST("/s3/attention/dismiss", { body: { confirm: "dismiss the S3 wait" } }));
            toast("success", "S3 storage is no longer waiting");
            await done();
          }}
        >
          Nothing is removed. If RustFS has gained accounts or access keys HardlineOS doesn't know since this was shown, the wait stays and you're told
          so. S3 storage opens again after its next check.
        </ConfirmDialog>
      )}
      {ask === "cleanup" && (
        <ConfirmDialog
          title="Remove the accounts and keys HardlineOS doesn't know?"
          confirmLabel="Remove"
          typeToConfirm="clean up S3 accounts"
          onClose={() => setAsk(null)}
          onConfirm={async () => {
            await unwrap(api.POST("/s3/accounts/cleanup", { body: { confirm: "clean up S3 accounts" } }));
            toast("success", "Unknown S3 accounts removed");
            await done();
          }}
        >
          Every account and access key in RustFS that HardlineOS has no record of is deleted. Buckets and objects stay.
          {a.canRestore && (
            <Alert tone="warn">
              This includes accounts that could be restored ({a.restorable.map((r) => r.username).join(", ")}). Their access keys are deleted for good.
            </Alert>
          )}
        </ConfirmDialog>
      )}
    </Card>
  );
}

function Snapshots() {
  const q = useQuery({ queryKey: s3Keys.snapshots, queryFn: () => unwrap(api.GET("/s3/snapshots")) });
  const [rollback, setRollback] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  return (
    <Card
      title="Snapshots"
      actions={
        <Button
          size="sm"
          busy={busy}
          onClick={async () => {
            setBusy(true);
            try {
              await unwrap(api.POST("/s3/snapshots"));
              await q.refetch();
            } catch (e) {
              toast("error", "Couldn't take a snapshot", errorMessage(e));
            }
            setBusy(false);
          }}
        >
          Snapshot now
        </Button>
      }
    >
      <p className="small muted">
        Snapshots hold all of S3 storage (every bucket, user and key). Putting one back replaces everything; the current state is kept aside as its own
        dataset. Putting back one bucket alone isn't possible yet.
      </p>
      {q.isPending ? (
        <Loading />
      ) : q.isError ? (
        <ErrorBox error={q.error} />
      ) : q.data.length === 0 ? (
        <p className="small">No snapshots yet.</p>
      ) : (
        <table className="s3b__table">
          <tbody>
            {[...q.data].reverse().map((sn) => (
              <tr key={sn.name}>
                <td className="mono">{sn.name}</td>
                <td className="small muted">{dateTime(sn.created)}</td>
                <td className="num mono">{bytes(sn.used)}</td>
                <td className="s3b__acts">
                  <Button size="sm" variant="danger" onClick={() => setRollback(sn.name)}>
                    Put back
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {rollback && (
        <ConfirmDialog
          title="Put all of S3 storage back to this snapshot?"
          confirmLabel="Put back"
          typeToConfirm={rollback}
          onClose={() => setRollback(null)}
          onConfirm={async () => {
            const r = await unwrap(api.POST("/s3/snapshots/{name}/rollback", { params: { path: { name: rollback } }, body: { confirm: rollback } }));
            toast("success", "S3 storage was put back", `The previous state is kept as ${r.kept}.`);
            await q.refetch();
          }}
        >
          Buckets, objects, users and access keys go back to how they were then; keys and buckets made since stop working. RustFS restarts, so S3 clients
          pause for a moment.
        </ConfirmDialog>
      )}
    </Card>
  );
}
