import type { FileEntry } from "@hardy/api-client";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { ApiFailure, api, errorMessage, unwrap } from "../../api";
import { Alert, Button, Field, Loading, Select, TextInput } from "../../ui";
import { Dialog } from "../../ui/Dialog";
import { useFileShares } from "../files/fileApi";
import { KindIcon } from "../files/icons";
import { HOME, crumbs, hidden, kindOf, parent } from "../files/paths";
import { pdfNameProblem } from "./model";
import { reauth, useMyCertificate } from "./pdfApi";

export type SaveChoice = { mode: "new"; name: string } | { mode: "overwrite" };

/**
 * Saving: a new version beside the original is the default; overwriting
 * is a deliberate second choice, offered only with write access.
 */
export function SaveDialog({
  name,
  suggested,
  taken,
  writable,
  signed,
  onSave,
  onClose,
}: {
  name: string;
  suggested: string;
  taken: string[];
  writable: boolean;
  signed: boolean;
  onSave: (c: SaveChoice) => Promise<unknown>;
  onClose: () => void;
}) {
  const [mode, setMode] = useState<"new" | "overwrite">("new");
  const [newName, setNewName] = useState(suggested);
  const [sure, setSure] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const problem = mode === "new" ? pdfNameProblem(newName, taken) : null;
  const ready = mode === "new" ? !problem : writable && sure;

  async function go() {
    if (!ready) return;
    setBusy(true);
    setError(null);
    try {
      await onSave(mode === "new" ? { mode: "new", name: newName.trim() } : { mode: "overwrite" });
      onClose();
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  }

  return (
    <Dialog
      title="Save changes"
      onClose={onClose}
      width={520}
      onSubmit={go}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" busy={busy} disabled={!ready}>
            Save
          </Button>
        </>
      }
    >
      <div className="stack">
        {signed && (
          <Alert tone="warn" title="This PDF is signed">
            Saving changes makes a new file whose signatures no longer match it; they'll show as broken. The signed original isn't touched unless you overwrite it.
          </Alert>
        )}
        <label className="pdf-choice">
          <input type="radio" name="save-mode" checked={mode === "new"} onChange={() => setMode("new")} />
          <span>
            <strong>Save as a new version beside the original</strong>
            <span className="small muted">“{name}” stays as it is.</span>
          </span>
        </label>
        {mode === "new" && (
          <Field label="New file's name" error={newName ? problem : null}>
            {(id) => <TextInput id={id} value={newName} onChange={(e) => setNewName(e.target.value)} autoComplete="off" />}
          </Field>
        )}
        <label className={`pdf-choice ${writable ? "" : "is-disabled"}`}>
          <input type="radio" name="save-mode" checked={mode === "overwrite"} disabled={!writable} onChange={() => setMode("overwrite")} />
          <span>
            <strong>Overwrite “{name}”</strong>
            <span className="small muted">
              {writable ? "The current copy stays in Previous versions while snapshots keep it." : "You can only read this file, so it can't be overwritten."}
            </span>
          </span>
        </label>
        {mode === "overwrite" && (
          <label className="row small">
            <input type="checkbox" checked={sure} onChange={(e) => setSure(e.target.checked)} /> Yes, replace the original with my changes
          </label>
        )}
        {error && <Alert tone="bad">{error}</Alert>}
      </div>
    </Dialog>
  );
}

/** Picks another PDF the person can read, to add its pages. */
export function PdfPicker({ title, onPick, onClose }: { title: string; onPick: (share: string, entry: FileEntry) => Promise<unknown>; onClose: () => void }) {
  const shares = useFileShares();
  const [share, setShare] = useState(HOME);
  const [dir, setDir] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const list = useQuery({
    queryKey: ["files", "list", share, dir],
    queryFn: () => unwrap(api.GET("/files/list", { params: { query: { share, path: dir } } })).then((r) => r.entries),
    enabled: !!share,
  });
  const items = (list.data ?? []).filter((e) => !hidden(e.name) && (e.dir || kindOf(e) === "pdf"));
  const all = shares.data ?? [];

  async function pick(e: FileEntry) {
    setBusy(e.path);
    setError(null);
    try {
      await onPick(share, e);
      onClose();
    } catch (err) {
      setError(errorMessage(err));
      setBusy(null);
    }
  }

  return (
    <Dialog title={title} onClose={onClose} width={560} footer={<Button onClick={onClose}>Cancel</Button>}>
      <div className="stack">
        <Field label="Folder">
          {(id) => (
            <Select
              id={id}
              value={share}
              onChange={(e) => {
                setShare(e.target.value);
                setDir("");
              }}
            >
              {all.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.id === HOME ? "Home" : s.name}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <nav className="fm-crumbs fm-crumbs--small" aria-label="Where">
          <button type="button" className="fm-crumb" onClick={() => setDir("")}>
            {share === HOME ? "Home" : (all.find((s) => s.id === share)?.name ?? share)}
          </button>
          {crumbs(dir).map((c) => (
            <span key={c.path} className="fm-crumbs__part">
              <span className="fm-crumbs__sep" aria-hidden>
                /
              </span>
              <button type="button" className="fm-crumb" onClick={() => setDir(c.path)}>
                {c.name}
              </button>
            </span>
          ))}
        </nav>
        <div className="fm-picker" role="listbox" aria-label="PDFs and folders">
          {list.isPending ? (
            <Loading />
          ) : list.isError ? (
            <Alert tone="bad">{errorMessage(list.error)}</Alert>
          ) : items.length === 0 ? (
            <p className="small muted fm-picker__empty">No PDFs or folders in here.</p>
          ) : (
            items.map((e) => (
              <button
                type="button"
                role="option"
                aria-selected={false}
                key={e.path}
                className="fm-picker__item"
                disabled={busy !== null}
                onClick={() => (e.dir ? setDir(e.path) : void pick(e))}
              >
                <KindIcon kind={kindOf(e)} size={16} /> {e.name}
                {busy === e.path && <span className="small muted"> — opening…</span>}
              </button>
            ))
          )}
        </div>
        {dir && (
          <button type="button" className="link-button small" onClick={() => setDir(parent(dir))}>
            Up one folder
          </button>
        )}
        {error && <Alert tone="bad">{error}</Alert>}
      </div>
    </Dialog>
  );
}

export type SignChoice = { saveAs: "new"; name: string } | { saveAs: "overwrite" };

/**
 * The last step of signing: what the signature is (and isn't), where the
 * signed copy goes, and confirming it's you.
 */
export function SignDialog({
  name,
  suggested,
  taken,
  writable,
  reauthFresh,
  onSign,
  onClose,
}: {
  name: string;
  suggested: string;
  taken: string[];
  writable: boolean;
  reauthFresh: boolean;
  onSign: (c: SignChoice, reason: string) => Promise<unknown>;
  onClose: () => void;
}) {
  const cert = useMyCertificate();
  const [mode, setMode] = useState<"new" | "overwrite">("new");
  const [newName, setNewName] = useState(suggested);
  const [reason, setReason] = useState("");
  const [how, setHow] = useState<"password" | "code">("password");
  const [secret, setSecret] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fresh, setFresh] = useState(reauthFresh);
  const problem = mode === "new" ? pdfNameProblem(newName, taken) : null;
  const ready = !problem && (mode === "new" || writable) && (fresh || secret.length > 0);

  async function go() {
    if (!ready) return;
    setBusy(true);
    setError(null);
    try {
      if (!fresh) {
        await reauth(how === "password" ? { password: secret } : { code: secret });
        setFresh(true);
        setSecret("");
      }
      await onSign(mode === "new" ? { saveAs: "new", name: newName.trim() } : { saveAs: "overwrite" }, reason.trim());
      onClose();
    } catch (err) {
      if (err instanceof ApiFailure && err.code === "reauth_required") setFresh(false);
      if (err instanceof ApiFailure && err.code === "code_required") {
        setHow("code");
        setSecret("");
      }
      setError(errorMessage(err));
      setBusy(false);
    }
  }

  const c = cert.data?.certificate;
  return (
    <Dialog
      title="Sign this PDF"
      onClose={onClose}
      width={560}
      onSubmit={go}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" busy={busy} disabled={!ready}>
            Sign
          </Button>
        </>
      }
    >
      <div className="stack">
        <Alert tone="info" title="A tamper-evident signature from your own server">
          Your signature is stamped on the page and the file is sealed with a certificate this server issued to you. Anyone can see who signed and when, and whether the
          file changed afterwards. It is not a government-recognised qualified electronic signature, and other people's PDF readers won't trust this server unless they're
          told to.
        </Alert>
        <p className="small muted">
          {c && c.state === "active" ? (
            <>
              Your certificate <span className="mono">{c.serial.slice(0, 16)}</span> is valid until {new Date(c.notAfter).toLocaleDateString()}.
            </>
          ) : (
            "A certificate is made for you when you first sign."
          )}
        </p>
        <Field label="Reason (optional)">{(id) => <TextInput id={id} value={reason} maxLength={200} placeholder="I approve this document" onChange={(e) => setReason(e.target.value)} />}</Field>
        <label className="pdf-choice">
          <input type="radio" name="sign-mode" checked={mode === "new"} onChange={() => setMode("new")} />
          <span>
            <strong>Save the signed copy beside the original</strong>
          </span>
        </label>
        {mode === "new" && (
          <Field label="Signed copy's name" error={newName ? problem : null}>
            {(id) => <TextInput id={id} value={newName} onChange={(e) => setNewName(e.target.value)} autoComplete="off" />}
          </Field>
        )}
        <label className={`pdf-choice ${writable ? "" : "is-disabled"}`}>
          <input type="radio" name="sign-mode" checked={mode === "overwrite"} disabled={!writable} onChange={() => setMode("overwrite")} />
          <span>
            <strong>Sign “{name}” in place</strong>
            <span className="small muted">{writable ? "The unsigned copy stays in Previous versions while snapshots keep it." : "You can only read this file."}</span>
          </span>
        </label>
        {!fresh && (
          <>
            <div className="pdf-tabs" role="tablist" aria-label="Confirm it's you with">
              <button type="button" role="tab" aria-selected={how === "password"} className={`pdf-tab ${how === "password" ? "is-active" : ""}`} onClick={() => setHow("password")}>
                Password
              </button>
              <button type="button" role="tab" aria-selected={how === "code"} className={`pdf-tab ${how === "code" ? "is-active" : ""}`} onClick={() => setHow("code")}>
                Authenticator code
              </button>
            </div>
            <Field label={how === "password" ? "Your password" : "Authenticator or recovery code"} hint="Asked again before signing; it counts for 5 minutes.">
              {(id) => (
                <TextInput
                  id={id}
                  type={how === "password" ? "password" : "text"}
                  inputMode={how === "code" ? "numeric" : undefined}
                  autoComplete={how === "password" ? "current-password" : "one-time-code"}
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                />
              )}
            </Field>
          </>
        )}
        {error && <Alert tone="bad">{error}</Alert>}
      </div>
    </Dialog>
  );
}
