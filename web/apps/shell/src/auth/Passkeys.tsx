import type { Passkey, PasskeyAdded, User } from "@hardy/api-client";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ApiFailure, api, errorMessage, unwrap } from "../api";
import { dateTime, relativeTime } from "../format";
import { EditIcon, KeyIcon, PlusIcon, TrashIcon } from "../icons";
import { Alert, Badge, Button, Field, IconButton, Loading, TextInput } from "../ui";
import { Dialog } from "../ui/Dialog";
import { toast } from "../ui/toasts";
import { passkeyKind, passkeyScopeText, passkeyUsedText } from "./twoFactorRules";
import { createPasskey, getPasskey, passkeyErrorText, passkeysSupported } from "./webauthn";

type Json = Record<string, unknown>;

/** A browser ceremony or API failure, in words. */
function failText(e: unknown): string {
  return e instanceof ApiFailure ? e.message : passkeyErrorText(e);
}

/** Name and "sign in without my password" for a new passkey, then the browser's prompt. */
export function NewPasskeyForm({
  start,
  finish,
  submitLabel = "Add passkey",
  needPassword = false,
  onCancel,
}: {
  start: (password: string) => Promise<Json>;
  finish: (name: string, passwordless: boolean, credential: Json) => Promise<void>;
  submitLabel?: string;
  needPassword?: boolean;
  onCancel?: () => void;
}) {
  const [name, setName] = useState(defaultPasskeyName());
  const [passwordless, setPasswordless] = useState(false);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const ready = name.trim().length > 0 && (!needPassword || password.length > 0);
  async function go() {
    if (!ready || busy) return;
    setBusy(true);
    setError(null);
    try {
      const options = await start(password);
      setPassword("");
      const credential = await createPasskey(options);
      await finish(name.trim(), passwordless, credential);
    } catch (e) {
      setError(failText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form
      className="stack"
      aria-label="Add a passkey"
      onSubmit={(e) => {
        e.preventDefault();
        void go();
      }}
    >
      <Field label="Name" hint="So you can tell your passkeys apart, e.g. “Phone” or “YubiKey”">
        {(id) => <TextInput id={id} value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />}
      </Field>
      <label className="row small">
        <input type="checkbox" checked={passwordless} onChange={(e) => setPasswordless(e.target.checked)} /> Also sign in with this passkey alone, without my
        password
      </label>
      {passwordless && (
        <p className="small muted" style={{ margin: 0 }}>
          It then has to check your PIN, fingerprint or face every time. A security key without a PIN can't do this.
        </p>
      )}
      {needPassword && (
        <Field label="Your password">
          {(id) => <TextInput id={id} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />}
        </Field>
      )}
      {error && <Alert tone="bad">{error}</Alert>}
      <div className="row" style={{ justifyContent: "flex-end" }}>
        {onCancel && <Button onClick={onCancel}>Back</Button>}
        <Button type="submit" variant="primary" busy={busy} disabled={!ready}>
          {submitLabel}
        </Button>
      </div>
    </form>
  );
}

function defaultPasskeyName(): string {
  const ua = typeof navigator !== "undefined" ? navigator.userAgent : "";
  if (/iPhone|iPad/.test(ua)) return "iPhone";
  if (/Android/.test(ua)) return "Android phone";
  if (/Mac OS X/.test(ua)) return "Mac";
  if (/Windows/.test(ua)) return "Windows PC";
  return "Passkey";
}

/** Whether a passkey works on every cluster server or this one only, and why (decision 553). */
export function PasskeyScope({ p }: { p: Pick<Passkey, "scope" | "scopeReason" | "rpId"> }) {
  const s = passkeyScopeText(p);
  return (
    <>
      {" "}
      <Badge tone={s.cluster ? "accent" : "neutral"}>{s.label}</Badge>
      {s.why && <span className="cell-sub">{s.why}</span>}
    </>
  );
}

/** Account menu › Security › Passkeys. */
export function PasskeysSection({ user, onCodes }: { user: User; onCodes: (codes: string[]) => void }) {
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ["passkeys"], queryFn: () => unwrap(api.GET("/auth/passkeys")) });
  const [adding, setAdding] = useState(false);
  const [renaming, setRenaming] = useState<Passkey | null>(null);
  const [removing, setRemoving] = useState<Passkey | null>(null);
  const [making, setMaking] = useState<Passkey | null>(null);
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["passkeys"] });
    void qc.invalidateQueries({ queryKey: ["2fa"] });
    void qc.invalidateQueries({ queryKey: ["me"] });
  };
  const toggle = useMutation({
    mutationFn: (p: Passkey) => unwrap(api.PATCH("/auth/passkeys/{id}", { params: { path: { id: p.id } }, body: { passwordless: false } })),
    onSuccess: refresh,
  });
  const supported = passkeysSupported();
  const lastOne = !!user.twoFactor?.required && !user.twoFactor?.enabled && (list.data?.passkeys.length ?? 0) <= 1;
  return (
    <section className="stack tfa-apps" aria-label="Passkeys">
      <div className="row" style={{ justifyContent: "space-between" }}>
        <strong>Passkeys</strong>
        <Button size="sm" onClick={() => setAdding(true)} disabled={!list.data?.available || !supported}>
          <PlusIcon size={14} /> Add
        </Button>
      </div>
      <p className="small muted" style={{ margin: 0 }}>
        A passkey on your phone, computer or a security key works instead of a code from your authenticator app.
        {list.data?.rpId ? ` They work at addresses under ${list.data.rpId}.` : ""}
      </p>
      {list.data && !list.data.available && list.data.note && <Alert tone="info">{list.data.note}</Alert>}
      {list.data?.available && !supported && <Alert tone="info">This browser can't use passkeys.</Alert>}
      {list.isPending ? (
        <Loading />
      ) : list.isError ? (
        <Alert tone="bad">{errorMessage(list.error)}</Alert>
      ) : list.data.passkeys.length === 0 ? (
        <p className="small muted" style={{ margin: 0 }}>
          None yet.
        </p>
      ) : (
        <ul className="tfa-applist">
          {list.data.passkeys.map((p) => (
            <li key={p.id}>
              <KeyIcon size={16} />
              <div>
                <strong>{p.name}</strong>{" "}
                {p.passwordless && <Badge tone="good">Signs in without password</Badge>}
                {p.cloneWarningAt && <Badge tone="bad">Turned off: may have been copied</Badge>}
                <PasskeyScope p={p} />
                <span className="cell-sub">
                  {passkeyKind(p)} · <span title={dateTime(p.createdAt)}>added {relativeTime(p.createdAt)}</span> · {passkeyUsedText(p)}
                </span>
                {p.userVerified && !p.cloneWarningAt && (
                  <span className="cell-sub">
                    {p.passwordless ? (
                      <button type="button" className="link-button" onClick={() => toggle.mutate(p)}>
                        Require my password too
                      </button>
                    ) : (
                      <button type="button" className="link-button" onClick={() => setMaking(p)}>
                        Let it sign in without my password
                      </button>
                    )}
                  </span>
                )}
              </div>
              <IconButton label={`Rename ${p.name}`} onClick={() => setRenaming(p)}>
                <EditIcon size={16} />
              </IconButton>
              <IconButton label={`Remove ${p.name}`} onClick={() => setRemoving(p)} disabled={lastOne}>
                <TrashIcon size={16} />
              </IconButton>
            </li>
          ))}
        </ul>
      )}
      {lastOne && list.data && list.data.passkeys.length === 1 && (
        <p className="small muted" style={{ margin: 0 }}>
          Administrators must keep a second factor: add another passkey or an authenticator app before removing this one.
        </p>
      )}
      {adding && (
        <Dialog title="Add a passkey" onClose={() => setAdding(false)} width={480}>
          <NewPasskeyForm
            needPassword
            onCancel={() => setAdding(false)}
            start={async (password) => (await unwrap(api.POST("/auth/passkeys/register", { body: { password } }))).options as Json}
            finish={async (name, passwordless, credential) => {
              const r: PasskeyAdded = await unwrap(api.POST("/auth/passkeys/register/confirm", { body: { name, passwordless, credential } }));
              setAdding(false);
              refresh();
              if (r.recoveryCodes?.length) {
                toast("success", "Two-factor sign-in is on", "Your other devices were signed out.");
                onCodes(r.recoveryCodes);
              } else {
                toast("success", `Added ${r.passkey.name}`);
              }
            }}
          />
        </Dialog>
      )}
      {renaming && <RenamePasskeyDialog passkey={renaming} onClose={() => setRenaming(null)} onDone={refresh} />}
      {making && <PasswordlessDialog passkey={making} onClose={() => setMaking(null)} onDone={refresh} />}
      {removing && <RemovePasskeyDialog passkey={removing} onClose={() => setRemoving(null)} onDone={refresh} />}
    </section>
  );
}

function RenamePasskeyDialog({ passkey, onClose, onDone }: { passkey: Passkey; onClose: () => void; onDone: () => void }) {
  const [name, setName] = useState(passkey.name);
  const save = useMutation({
    mutationFn: () => unwrap(api.PATCH("/auth/passkeys/{id}", { params: { path: { id: passkey.id } }, body: { name: name.trim() } })),
    onSuccess: () => {
      onDone();
      onClose();
    },
  });
  return (
    <Dialog
      title={`Rename ${passkey.name}`}
      onClose={onClose}
      onSubmit={() => name.trim() && save.mutate()}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" busy={save.isPending} disabled={!name.trim()}>
            Save
          </Button>
        </>
      }
    >
      <Field label="Name">{(id) => <TextInput id={id} value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required autoFocus />}</Field>
      {save.error && <Alert tone="bad">{errorMessage(save.error)}</Alert>}
    </Dialog>
  );
}

function PasswordlessDialog({ passkey, onClose, onDone }: { passkey: Passkey; onClose: () => void; onDone: () => void }) {
  const [password, setPassword] = useState("");
  const save = useMutation({
    mutationFn: () => unwrap(api.PATCH("/auth/passkeys/{id}", { params: { path: { id: passkey.id } }, body: { passwordless: true, password } })),
    onSuccess: () => {
      toast("success", `${passkey.name} can sign in on its own`);
      onDone();
      onClose();
    },
  });
  return (
    <Dialog
      title="Sign in without your password?"
      onClose={onClose}
      onSubmit={() => password && save.mutate()}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" busy={save.isPending} disabled={!password}>
            Turn on
          </Button>
        </>
      }
    >
      <div className="stack">
        <p className="small muted" style={{ margin: 0 }}>
          <strong>{passkey.name}</strong> will sign you in on its own, after checking your PIN, fingerprint or face. Anyone who can unlock it can sign in as
          you.
        </p>
        <Field label="Your password">
          {(id) => <TextInput id={id} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />}
        </Field>
        {save.error && <Alert tone="bad">{errorMessage(save.error)}</Alert>}
      </div>
    </Dialog>
  );
}

function RemovePasskeyDialog({ passkey, onClose, onDone }: { passkey: Passkey; onClose: () => void; onDone: () => void }) {
  const [password, setPassword] = useState("");
  const remove = useMutation({
    mutationFn: () => unwrap(api.POST("/auth/passkeys/{id}/remove", { params: { path: { id: passkey.id } }, body: { password } })),
    onSuccess: () => {
      toast("success", `Removed ${passkey.name}`, "Your other devices were signed out.");
      onDone();
      onClose();
    },
  });
  return (
    <Dialog
      title={`Remove ${passkey.name}?`}
      onClose={onClose}
      onSubmit={() => password && remove.mutate()}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="danger" busy={remove.isPending} disabled={!password}>
            Remove
          </Button>
        </>
      }
    >
      <div className="stack">
        <p className="small muted" style={{ margin: 0 }}>
          {passkey.scope === "cluster"
            ? "It stops working at once on every server of the cluster, and everything else signed in to your account is signed out."
            : "It stops working at once, and everything else signed in to your account is signed out."}
        </p>
        <Field label="Your password">
          {(id) => <TextInput id={id} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />}
        </Field>
        {remove.error && <Alert tone="bad">{errorMessage(remove.error)}</Alert>}
      </div>
    </Dialog>
  );
}

/** "Sign in with a passkey" on the sign-in screen (no username needed). */
export function PasskeySignIn({ onSignedIn }: { onSignedIn: (u: User) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (!passkeysSupported()) return null;
  async function go() {
    setBusy(true);
    setError(null);
    try {
      const { options, token } = await unwrap(api.POST("/auth/passkey/options"));
      const credential = await getPasskey(options as Json);
      onSignedIn(await unwrap(api.POST("/auth/passkey/login", { body: { token: token ?? "", credential } })));
    } catch (e) {
      setError(failText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="stack">
      <Button className="btn--block" busy={busy} onClick={() => void go()}>
        <KeyIcon size={16} /> Sign in with a passkey
      </Button>
      {error && <Alert tone="bad">{error}</Alert>}
    </div>
  );
}

/** The passkey half of the second step: one button, with the options the challenge brought. */
export function PasskeyStep({ challenge, options, onSignedIn }: { challenge: string; options: Json; onSignedIn: (u: User) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [opts, setOpts] = useState<Json>(options);
  async function go() {
    setBusy(true);
    setError(null);
    try {
      // A cancelled prompt leaves the server's ceremony waiting: try again
      // with the same options.
      const credential = await getPasskey(opts);
      onSignedIn(await unwrap(api.POST("/auth/login/passkey", { body: { challenge, credential } })));
    } catch (e) {
      if (e instanceof ApiFailure && (e.code === "passkey_expired" || e.code === "passkey_refused")) {
        // The server used its ceremony up: fresh options for the next try.
        const next = await unwrap(api.POST("/auth/login/passkey/options", { body: { challenge } })).catch(() => null);
        if (next) setOpts(next.options as Json);
      }
      setError(failText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="stack">
      <Button variant="primary" className="btn--block btn--lg" busy={busy} onClick={() => void go()} autoFocus>
        <KeyIcon size={16} /> Use a passkey
      </Button>
      {error && <Alert tone="bad">{error}</Alert>}
    </div>
  );
}
