import type { SignupRequestRecord, SignupSettingsView, SignupStep } from "@hardy/api-client";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ApiFailure, api, errorMessage, unwrap } from "../../api";
import { bytes, dateTime, relativeTime } from "../../format";
import { Alert, Badge, Button, Card, EmptyState, ErrorBox, Field, Loading, PageHeader, TextInput, Toggle } from "../../ui";
import { Dialog } from "../../ui/Dialog";
import { JobProgress } from "../shared";
import { approvalSummary, isPrivilegedGroup, parseQuotaGB, stepLabel, stepTone } from "./accountRequestRules";

const useSettings = () => useQuery({ queryKey: ["signup", "settings"], queryFn: () => unwrap(api.GET("/signup/settings")) });
const useRequests = () => useQuery({ queryKey: ["signup", "requests"], queryFn: () => unwrap(api.GET("/signup/requests")), refetchInterval: 30_000 });

/** Control Panel › Account requests (decisions 590-594). */
export function AccountRequests() {
  const settings = useSettings();
  const requests = useRequests();
  const [approving, setApproving] = useState<SignupRequestRecord | null>(null);
  const [rejecting, setRejecting] = useState<SignupRequestRecord | null>(null);
  const [job, setJob] = useState<string | null>(null);
  const qc = useQueryClient();
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["signup"] });
    void qc.invalidateQueries({ queryKey: ["users"] });
  };
  const retry = useMutation({
    mutationFn: (r: SignupRequestRecord) => unwrap(api.POST("/signup/requests/{id}/retry", { params: { path: { id: r.id } }, body: {} })),
    onSuccess: (r) => setJob(r.job.id),
  });

  const list = requests.data ?? [];
  const pending = list.filter((r) => r.state === "pending");
  const decided = list.filter((r) => r.state !== "pending");

  return (
    <>
      <PageHeader
        title="Account requests"
        subtitle="People can ask for an account on the sign-in page. Nothing can sign in until you approve; you choose the username, groups and home folder size."
      />
      {settings.data && <SettingsCard view={settings.data} />}
      {job && (
        <Card title="Setting up">
          <JobProgress id={job} onDone={refresh} />
        </Card>
      )}
      {retry.error != null && <Alert tone="bad">{errorMessage(retry.error)}</Alert>}
      <Card title={`Waiting${pending.length ? ` (${pending.length})` : ""}`}>
        {requests.isPending ? (
          <Loading />
        ) : requests.isError ? (
          <ErrorBox error={requests.error} onRetry={() => requests.refetch()} />
        ) : pending.length === 0 ? (
          <EmptyState title="No requests waiting">{settings.data?.enabled ? "New requests show up here, and you get a notification." : "Account requests are off."}</EmptyState>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Person</th>
                  <th>Note</th>
                  <th>From</th>
                  <th>Asked</th>
                  <th className="actions">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {pending.map((r) => (
                  <tr key={r.id}>
                    <td>
                      <strong>{r.displayName}</strong>
                      <span className="cell-sub">
                        {r.username}
                        {r.email ? ` · ${r.email}` : ""}
                      </span>
                    </td>
                    <td className="small" style={{ whiteSpace: "pre-wrap", maxWidth: 260 }}>
                      {r.note || <span className="muted">—</span>}
                    </td>
                    <td className="small">
                      {r.from}
                      {r.origin === "public" && (
                        <>
                          {" "}
                          <Badge tone="warn">Internet</Badge>
                        </>
                      )}
                    </td>
                    <td className="small" title={dateTime(r.createdAt)}>
                      {relativeTime(r.createdAt)}
                      <span className="cell-sub">expires {relativeTime(r.expiresAt)}</span>
                    </td>
                    <td className="actions">
                      <div className="row" style={{ justifyContent: "flex-end", flexWrap: "nowrap" }}>
                        <Button size="sm" onClick={() => setRejecting(r)}>
                          Reject
                        </Button>
                        <Button size="sm" variant="primary" onClick={() => setApproving(r)}>
                          Approve…
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {decided.length > 0 && (
        <Card title="Decided">
          <div className="stack">
            {decided.map((r) => (
              <DecidedRow key={r.id} r={r} onRetry={() => retry.mutate(r)} retrying={retry.isPending} />
            ))}
          </div>
        </Card>
      )}
      {approving && settings.data && (
        <ApproveDialog
          r={approving}
          view={settings.data}
          onClose={() => setApproving(null)}
          onStarted={(id) => {
            setApproving(null);
            setJob(id);
            refresh();
          }}
        />
      )}
      {rejecting && (
        <RejectDialog
          r={rejecting}
          onClose={() => setRejecting(null)}
          onStarted={(id) => {
            setRejecting(null);
            setJob(id);
            refresh();
          }}
        />
      )}
    </>
  );
}

function SettingsCard({ view }: { view: SignupSettingsView }) {
  const qc = useQueryClient();
  const save = useMutation({
    mutationFn: (body: { enabled: boolean; allowPublic: boolean }) => unwrap(api.PUT("/signup/settings", { body })),
    onSuccess: (r) => qc.setQueryData(["signup", "settings"], r),
  });
  return (
    <Card title="Settings">
      <div className="stack">
        {view.domainError && (
          <Alert tone="warn" title="The domain can't be read right now">
            Approvals wait until it can, so nobody gets a local account instead of a domain one. {view.domainError}
          </Alert>
        )}
        <Toggle
          label="Let people request an account"
          description='Shows "Request an account" on the sign-in page. Off by default.'
          checked={view.enabled}
          disabled={save.isPending}
          onChange={(v) => save.mutate({ enabled: v, allowPublic: view.allowPublic })}
        />
        <Toggle
          label="Also from the internet"
          description="Off: only on the home network and over NetBird. On: also on the sign-in page published through Remote Access."
          checked={view.allowPublic}
          disabled={save.isPending || !view.enabled}
          onChange={(v) => save.mutate({ enabled: view.enabled, allowPublic: v })}
        />
        <ul className="small muted" style={{ margin: 0, paddingLeft: 18 }}>
          {approvalSummary(view).map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
        {save.error != null && <Alert tone="bad">{errorMessage(save.error)}</Alert>}
      </div>
    </Card>
  );
}

function DecidedRow({ r, onRetry, retrying }: { r: SignupRequestRecord; onRetry: () => void; retrying: boolean }) {
  const tone = r.state === "approved" ? (r.provisioned ? "good" : "warn") : "neutral";
  const label = r.state === "approved" ? (r.provisioned ? "Approved" : "Approved — set-up unfinished") : r.state === "rejected" ? "Rejected" : "Expired";
  return (
    <div className="stack" style={{ gap: 6, paddingBottom: 10, borderBottom: "1px solid var(--hos-border)" }}>
      <div className="row row--between">
        <div>
          <strong>{r.displayName}</strong>{" "}
          <span className="small muted">
            {r.principal || r.username} · {r.decidedBy ? `by ${r.decidedBy} ` : ""}
            {relativeTime(r.decidedAt)}
          </span>
        </div>
        <div className="row">
          <Badge tone={tone}>{label}</Badge>
          {r.state === "approved" && !r.provisioned && (
            <Button size="sm" busy={retrying} onClick={onRetry}>
              Run again
            </Button>
          )}
        </div>
      </div>
      {r.rejectReason && <span className="small muted">Reason: {r.rejectReason}</span>}
      {r.steps.length > 0 && (
        <div className="row" style={{ gap: 6 }}>
          {r.steps.map((s: SignupStep) => (
            <span key={s.name} title={s.detail}>
              <Badge tone={stepTone(s.status)}>
                {stepLabel(s.name)}: {s.status}
              </Badge>
            </span>
          ))}
        </div>
      )}
      {r.steps
        .filter((s) => s.status === "failed")
        .map((s) => (
          <Alert key={s.name} tone="bad" title={stepLabel(s.name)}>
            {s.detail}
          </Alert>
        ))}
    </div>
  );
}

export function ApproveDialog({ r, view, onClose, onStarted }: { r: SignupRequestRecord; view: SignupSettingsView; onClose: () => void; onStarted: (job: string) => void }) {
  const [username, setUsername] = useState(r.username);
  const [groups, setGroups] = useState<string[]>([]);
  const [quota, setQuota] = useState(view.defaultQuotaBytes ? String(Math.round(view.defaultQuotaBytes / 2 ** 30)) : "");
  const [confirmPrivileged, setConfirmPrivileged] = useState(false);
  const domainGroups = useQuery({
    enabled: view.domain,
    queryKey: ["domain", "groups"],
    queryFn: () => unwrap(api.GET("/domain/groups")).then((g) => g.groups),
  });
  const q = parseQuotaGB(quota);
  const approve = useMutation({
    mutationFn: () =>
      unwrap(
        api.POST("/signup/requests/{id}/approve", {
          params: { path: { id: r.id } },
          body: view.domain ? { username, groups, quotaBytes: q.bytes, confirmPrivileged } : { username },
        }),
      ),
    onSuccess: (res) => onStarted(res.job.id),
  });
  // A confirmation is for the groups it was given with: changing them asks
  // again, and an earlier confirm_required answer no longer applies.
  const changeGroups = (next: string[]) => {
    setGroups(next);
    setConfirmPrivileged(false);
    approve.reset();
  };
  // hardyd also finds groups powerful by SID or nesting: its
  // confirm_required answer shows the confirmation too.
  const serverAsks = approve.error instanceof ApiFailure && approve.error.code === "confirm_required";
  const adminPicked = groups.some(isPrivilegedGroup) || serverAsks;
  return (
    <Dialog
      title={`Approve ${r.displayName}`}
      description={view.domain ? `Makes the domain account ${view.netbios}\\${username}.` : "Makes a local HardlineOS account."}
      onClose={onClose}
      onSubmit={() => approve.mutate()}
      width={520}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" busy={approve.isPending} disabled={!username || (view.domain && q.error != null) || (adminPicked && !confirmPrivileged)}>
            Approve and set up
          </Button>
        </>
      }
    >
      <div className="stack">
        <Field label="Username" hint="You can change what they asked for.">
          {(id) => <TextInput id={id} value={username} onChange={(e) => setUsername(e.target.value.toLowerCase())} maxLength={20} autoCapitalize="none" spellCheck={false} />}
        </Field>
        {view.domain && (
          <>
            <Field label="Groups" hint="Domain Users always. Only you choose groups; a request never can.">
              {() =>
                domainGroups.isPending ? (
                  <Loading />
                ) : (
                  <div className="check-list">
                    {(domainGroups.data ?? []).map((g) => (
                      <label key={g.name}>
                        <input
                          type="checkbox"
                          checked={groups.includes(g.name)}
                          onChange={(e) => changeGroups(e.target.checked ? [...groups, g.name] : groups.filter((x) => x !== g.name))}
                        />
                        <span>{g.name}</span>
                      </label>
                    ))}
                  </div>
                )
              }
            </Field>
            {adminPicked && (
              <Alert tone="warn" title="A powerful group">
                <p style={{ margin: "0 0 8px" }}>
                  {serverAsks && approve.error ? errorMessage(approve.error) : `${groups.filter(isPrivilegedGroup).join(", ")} give power over the domain or this server.`}{" "}
                  An administrators' group makes this person an administrator of HardlineOS and the domain.
                </p>
                <label className="row" style={{ gap: 8 }}>
                  <input type="checkbox" checked={confirmPrivileged} onChange={(e) => setConfirmPrivileged(e.target.checked)} />
                  <span>I want to give {username} this power</span>
                </label>
              </Alert>
            )}
            <Field
              label="Home folder size (GB)"
              error={q.error}
              hint={view.homes ? view.homes : `Empty for File Services' default${view.defaultQuotaBytes ? ` (${bytes(view.defaultQuotaBytes)})` : ""}; 0 for no limit.`}
            >
              {(id) => <TextInput id={id} value={quota} onChange={(e) => setQuota(e.target.value)} inputMode="decimal" disabled={!!view.homes} />}
            </Field>
          </>
        )}
        <p className="small muted" style={{ margin: 0 }}>
          They sign in with the password they chose and set up two-factor sign-in first.
          {r.email && view.email === "" ? ` ${r.email} is told when it's ready.` : ""}
        </p>
        {approve.error != null && !serverAsks && <Alert tone="bad">{errorMessage(approve.error)}</Alert>}
      </div>
    </Dialog>
  );
}

function RejectDialog({ r, onClose, onStarted }: { r: SignupRequestRecord; onClose: () => void; onStarted: (job: string) => void }) {
  const [reason, setReason] = useState("");
  // Requests from the internet: their address is only the sender's say-so.
  const [notify, setNotify] = useState(r.origin === "home");
  const reject = useMutation({
    mutationFn: () => unwrap(api.POST("/signup/requests/{id}/reject", { params: { path: { id: r.id } }, body: { reason, notify } })),
    onSuccess: (res) => onStarted(res.job.id),
  });
  return (
    <Dialog
      title={`Reject ${r.displayName}'s request`}
      onClose={onClose}
      onSubmit={() => reject.mutate()}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="danger" busy={reject.isPending}>
            Reject
          </Button>
        </>
      }
    >
      <div className="stack">
        <Field label="Reason (optional)" hint={r.email && notify ? `Sent to ${r.email} when e-mail is set up.` : "Only kept here."}>
          {(id) => <textarea id={id} className="input" rows={3} maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} />}
        </Field>
        {r.email && (
          <Toggle
            label={`E-mail ${r.email}`}
            description={r.origin === "public" ? "This request came from the internet: anyone could have typed this address." : "Tell them the request wasn't approved."}
            checked={notify}
            onChange={setNotify}
          />
        )}
        {reject.error != null && <Alert tone="bad">{errorMessage(reject.error)}</Alert>}
      </div>
    </Dialog>
  );
}
