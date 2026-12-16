import type { FileEntry } from "@hardy/api-client";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import type { PDFDocumentProxy, PDFPageProxy, PageViewport, RenderTask } from "pdfjs-dist";
import { type PointerEvent as RPointerEvent, type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, errorMessage, unwrap } from "../../api";
import type { AppProps } from "../../shell";
import { useShell } from "../../shell";
import { Alert, Badge, Button, IconButton, Loading, TextInput } from "../../ui";
import { Dialog } from "../../ui/Dialog";
import { toast } from "../../ui/toasts";
import { basename, parent } from "../files/paths";
import { type ChosenSignature, SignaturePicker } from "./SignaturePicker";
import { PdfPicker, SaveDialog, type SaveChoice, type SignChoice, SignDialog } from "./dialogs";
import {
  ArrowDownIcon,
  ArrowUpIcon,
  CursorIcon,
  HighlightIcon,
  ImageIcon,
  InsertIcon,
  NoteIcon,
  PagesIcon,
  PenIcon,
  RedoIcon,
  RotateLeftIcon,
  RotateRightIcon,
  SaveIcon,
  SearchIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  SplitIcon,
  TextBoxIcon,
  UnderlineIcon,
  UndoIcon,
  ZoomInIcon,
  ZoomOutIcon,
} from "./icons";
import { type Action, type Annotation, type History, type PageRef, type Rect, apply, initialHistory, isEdited, newId, redo, sourcePages, splitName, undo, versionName } from "./model";
import { SERVER_PDF_LIMIT, fetchBytes, fileUrl, namesIn, type PdfSignatureInfo, type PdfVerification, saveBytes, signPdf, useVerification, verifyKey } from "./pdfApi";
import { openPdf } from "./pdfjs";
import { runBuild } from "./runBuild";
import "./pdf.css";

// The PDF editor (docs/pdf-tools.md, decision 595). pdf.js shows the pages
// (lazily, only those near the view, with its own worker); edits are kept
// as data (model.ts) and written by pdf-lib in a worker when saved.

/** A PDF the pages come from: [0] is the opened file, the rest were merged in. */
interface Source {
  share: string;
  path: string;
  doc: PDFDocumentProxy;
  pages: number;
}

type Tool = "select" | "highlight" | "underline" | "text" | "note" | "image" | "sign";

const ZOOMS = [0.5, 0.67, 0.8, 1, 1.25, 1.5, 2, 3];

export default function PdfEditor({ args }: AppProps) {
  const shell = useShell();
  return <PdfEditorView share={args?.share ?? ""} path={args?.path ?? ""} userName={shell.user.displayName || shell.user.username} />;
}

/** The editor without the window around it (tests render this). */
export function PdfEditorView({ share, path: initialPath, userName }: { share: string; path: string; userName: string }) {
  const [path, setPath] = useState(initialPath);
  const [reload, setReload] = useState(0);
  return <Editor key={`${path}#${reload}`} share={share} path={path} userName={userName} onOpen={setPath} onReload={() => setReload((n) => n + 1)} />;
}

function useStat(share: string, path: string) {
  return useQuery({
    queryKey: ["files", "stat", share, path],
    queryFn: () => unwrap(api.GET("/files/stat", { params: { query: { share, path } } })),
    retry: false,
  });
}

function Editor({ share, path, userName, onOpen, onReload }: { share: string; path: string; userName: string; onOpen: (p: string) => void; onReload: () => void }) {
  const name = basename(path);
  const dir = parent(path);
  const qc = useQueryClient();
  const stat = useStat(share, path);
  const [sources, setSources] = useState<Source[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [hist, setHist] = useState<History | null>(null);
  const [zoom, setZoom] = useState(1);
  const [tool, setTool] = useState<Tool>("select");
  const [side, setSide] = useState<"pages" | "search" | null>("pages");
  const [selected, setSelected] = useState<string[]>([]);
  const [anchor, setAnchor] = useState<string | null>(null);
  const [current, setCurrent] = useState<string | null>(null);
  const [activeAnnot, setActiveAnnot] = useState<string | null>(null);
  const [prompt, setPrompt] = useState<{ kind: "text" | "note"; page: string; rect: Rect; id?: string; text?: string } | null>(null);
  const [imageData, setImageData] = useState<string | null>(null);
  const [signature, setSignature] = useState<ChosenSignature | null>(null);
  const [placement, setPlacement] = useState<{ page: string; rect: Rect } | null>(null);
  const [dialog, setDialog] = useState<"save" | "insert" | "pick-signature" | "sign" | null>(null);
  const [taken, setTaken] = useState<string[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [reauthUntil, setReauthUntil] = useState(0);
  const bytes = useRef(new Map<number, Uint8Array>());
  const scroller = useRef<HTMLDivElement>(null);
  const imageInput = useRef<HTMLInputElement>(null);

  // Open the file (range requests: big files show their first pages at once).
  useEffect(() => {
    let task: Awaited<ReturnType<typeof openPdf>>["task"] | null = null;
    let cancelled = false;
    openPdf(fileUrl(share, path)).then(
      (r) => {
        task = r.task;
        if (cancelled) {
          void r.task.destroy();
          return;
        }
        setSources([{ share, path, doc: r.doc, pages: r.doc.numPages }]);
        setHist(initialHistory(r.doc.numPages));
      },
      (err: Error) => !cancelled && setLoadError(err?.name === "PasswordException" ? "This PDF is protected with a password; it can't be opened here." : errorMessage(err)),
    );
    return () => {
      cancelled = true;
      void task?.destroy();
    };
  }, [share, path]);
  useEffect(() => () => sources.slice(1).forEach((s) => void s.doc.loadingTask.destroy()), [sources]);

  const size = stat.data?.size ?? 0;
  const verify = useVerification(share, path, !!stat.data && size <= SERVER_PDF_LIMIT);
  const signed = !!verify.data?.signed;

  const doc = hist?.present;
  const edited = !!doc && !!sources[0] && isEdited(doc, sources[0].pages);
  const dispatch = useCallback((a: Action) => setHist((h) => (h ? apply(h, a) : h)), []);

  // Keyboard: undo/redo, delete.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      if (t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable)) return;
      const mod = e.ctrlKey || e.metaKey;
      if (mod && e.key.toLowerCase() === "z") {
        e.preventDefault();
        setHist((h) => (h ? (e.shiftKey ? redo(h) : undo(h)) : h));
      } else if (mod && e.key.toLowerCase() === "y") {
        e.preventDefault();
        setHist((h) => (h ? redo(h) : h));
      } else if ((e.key === "Delete" || e.key === "Backspace") && activeAnnot) {
        dispatch({ type: "unannotate", id: activeAnnot });
        setActiveAnnot(null);
      } else if (e.key === "Escape") {
        setTool("select");
        setActiveAnnot(null);
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [activeAnnot, dispatch]);

  const pageNumber = (id: string) => (doc ? doc.pages.findIndex((p) => p.id === id) + 1 : 0);
  const scrollTo = (id: string) => {
    setCurrent(id);
    scroller.current?.querySelector(`[data-page="${id}"]`)?.scrollIntoView({ block: "start" });
  };

  // ---- page selection (thumbnails) ----
  const select = (id: string, e: { shiftKey: boolean; ctrlKey: boolean; metaKey: boolean }) => {
    if (!doc) return;
    if (e.shiftKey && anchor) {
      const a = doc.pages.findIndex((p) => p.id === anchor);
      const b = doc.pages.findIndex((p) => p.id === id);
      const [lo, hi] = a < b ? [a, b] : [b, a];
      setSelected(doc.pages.slice(lo, hi + 1).map((p) => p.id));
    } else if (e.ctrlKey || e.metaKey) {
      setSelected((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]));
      setAnchor(id);
    } else {
      setSelected([id]);
      setAnchor(id);
      scrollTo(id);
    }
  };
  const targets = selected.length > 0 ? selected : current ? [current] : [];
  const moveBy = (d: number) => {
    if (!doc || targets.length === 0) return;
    const first = Math.min(...targets.map((id) => doc.pages.findIndex((p) => p.id === id)));
    dispatch({ type: "move", ids: targets, to: Math.max(0, first + d) });
  };

  // ---- loading other sources and bytes ----
  async function sourceBytes(i: number): Promise<Uint8Array> {
    const have = bytes.current.get(i);
    if (have) return have;
    const s = sources[i];
    if (!s) throw new Error("A PDF is missing.");
    const b = await fetchBytes(s.share, s.path);
    bytes.current.set(i, b);
    return b;
  }
  async function allBytes(): Promise<Uint8Array[]> {
    const used = new Set(doc!.pages.map((p) => p.src));
    used.add(0);
    const out: Uint8Array[] = [];
    for (let i = 0; i < sources.length; i++) out.push(used.has(i) ? await sourceBytes(i) : new Uint8Array());
    return out;
  }

  async function insertFrom(fromShare: string, e: FileEntry) {
    const { doc: other } = await openPdf(fileUrl(fromShare, e.path));
    const src = sources.length;
    setSources((s) => [...s, { share: fromShare, path: e.path, doc: other, pages: other.numPages }]);
    const at = targets.length > 0 && doc ? Math.max(...targets.map((id) => doc.pages.findIndex((p) => p.id === id))) + 1 : (doc?.pages.length ?? 0);
    dispatch({ type: "insert", pages: sourcePages(src, other.numPages).map((p) => ({ ...p, id: newId("m") })), at });
    toast("success", `Added ${other.numPages} page${other.numPages === 1 ? "" : "s"} from ${e.name}`);
  }

  async function openSave() {
    setTaken(await namesIn(share, dir).catch(() => []));
    setDialog("save");
  }

  async function save(c: SaveChoice) {
    if (!doc) return;
    setBusy("Saving…");
    try {
      const out = await runBuild(await allBytes(), doc, { author: userName });
      if (c.mode === "new") {
        await saveBytes(out, share, dir, c.name, false);
        toast("success", `Saved as ${c.name}`, `“${name}” wasn't changed.`);
        void qc.invalidateQueries({ queryKey: ["files", "list", share] });
        onOpen(dir ? `${dir}/${c.name}` : c.name);
      } else {
        await saveBytes(out, share, dir, name, true);
        toast("success", `Saved ${name}`, "The previous copy is in Previous versions while snapshots keep it.");
        void qc.invalidateQueries({ queryKey: ["files", "list", share] });
        void qc.invalidateQueries({ queryKey: verifyKey(share, path) });
        onReload();
      }
    } finally {
      setBusy(null);
    }
  }

  async function extract() {
    if (!doc || targets.length === 0) return;
    const ordered = doc.pages.filter((p) => targets.includes(p.id));
    const nums = ordered.map((p) => pageNumber(p.id));
    setBusy("Saving the pages…");
    try {
      const names = await namesIn(share, dir);
      const newName = splitName(name, nums, names);
      const out = await runBuild(await allBytes(), doc, { only: ordered.map((p) => p.id), author: userName });
      await saveBytes(out, share, dir, newName, false);
      void qc.invalidateQueries({ queryKey: ["files", "list", share] });
      toast("success", `Saved ${newName}`, "Next to the original.");
    } catch (err) {
      toast("error", "Couldn't save the pages", errorMessage(err));
    } finally {
      setBusy(null);
    }
  }

  // ---- signing ----
  async function startSigning() {
    if (edited) {
      toast("warning", "Save your changes first", "Signing seals the saved file, so save your edits (as a new version) and sign that.");
      return;
    }
    if (size > SERVER_PDF_LIMIT) {
      toast("warning", "This PDF is too big to sign here", "Up to 64 MB can be signed.");
      return;
    }
    setDialog("pick-signature");
  }

  async function sign(c: SignChoice, reason: string) {
    if (!doc || !placement) return;
    const ref = doc.pages.find((p) => p.id === placement.page);
    if (!ref || ref.src !== 0) throw new Error("Place the signature on a page of this PDF.");
    const r = placement.rect;
    const res = await signPdf({
      share,
      path,
      placement: { page: ref.index + 1, x: r.x, y: r.y, width: r.w, height: r.h },
      ...(signature?.kind === "saved" ? { signatureId: signature.id } : signature ? { image: signature.data } : {}),
      reason: reason || undefined,
      saveAs: c.saveAs,
      name: c.saveAs === "new" ? c.name : undefined,
    });
    setReauthUntil(Date.now() + 4.5 * 60_000);
    setPlacement(null);
    setTool("select");
    void qc.invalidateQueries({ queryKey: ["files", "list", share] });
    void qc.invalidateQueries({ queryKey: verifyKey(share, res.path) });
    toast("success", "Signed", c.saveAs === "new" ? `Saved as ${basename(res.path)}.` : `${name} is signed.`);
    if (res.path === path) onReload();
    else onOpen(res.path);
  }

  // ---- creating markup ----
  function onRect(page: PageRef, rect: Rect) {
    switch (tool) {
      case "highlight":
      case "underline":
        dispatch({ type: "annotate", annotation: { id: newId("a"), page: page.id, kind: tool, rect, color: tool === "highlight" ? "#ffe14d" : "#e0245e" } });
        break;
      case "text":
        setPrompt({ kind: "text", page: page.id, rect: { ...rect, w: Math.max(rect.w, 160), h: Math.max(rect.h, 24) } });
        break;
      case "note":
        setPrompt({ kind: "note", page: page.id, rect: { x: rect.x, y: rect.y + rect.h - 20, w: 20, h: 20 } });
        break;
      case "image":
        if (imageData) {
          dispatch({ type: "annotate", annotation: { id: newId("a"), page: page.id, kind: "image", rect: { ...rect, w: Math.max(rect.w, 60), h: Math.max(rect.h, 40) }, data: imageData } });
          setTool("select");
        }
        break;
      case "sign":
        if (page.src !== 0) {
          toast("warning", "Signatures go on this PDF's own pages");
          return;
        }
        setPlacement({ page: page.id, rect: { ...rect, w: Math.max(rect.w, 150), h: Math.max(rect.h, 60) } });
        void namesIn(share, dir).then(setTaken, () => setTaken([]));
        setDialog("sign");
        break;
    }
  }

  function pickImage(file: File) {
    if (!/^image\/(png|jpeg)$/.test(file.type)) {
      toast("warning", "Choose a PNG or JPEG image");
      return;
    }
    if (file.size > 10 * 1024 * 1024) {
      toast("warning", "That image is over 10 MB");
      return;
    }
    const r = new FileReader();
    r.onload = () => {
      setImageData(String(r.result));
      setTool("image");
      toast("info", "Drag a box on a page where the image goes");
    };
    r.readAsDataURL(file);
  }

  if (loadError)
    return (
      <div className="pad">
        <Alert tone="bad" title={`Couldn't open ${name}`}>
          {loadError}
        </Alert>
      </div>
    );
  if (!doc || !sources[0]) return <Loading label={`Opening ${name}…`} />;

  const writable = !!stat.data?.writable;
  const toolButton = (t: Tool, label: string, icon: ReactNode, onClick?: () => void) => (
    <IconButton label={label} className={`pdf-tool ${tool === t ? "is-active" : ""}`} aria-pressed={tool === t} onClick={onClick ?? (() => setTool(tool === t ? "select" : t))}>
      {icon}
    </IconButton>
  );

  return (
    <div className="pdf">
      <div className="pdf-bar">
        <IconButton label="Pages" className={`pdf-tool ${side === "pages" ? "is-active" : ""}`} onClick={() => setSide(side === "pages" ? null : "pages")}>
          <PagesIcon />
        </IconButton>
        <IconButton label="Search" className={`pdf-tool ${side === "search" ? "is-active" : ""}`} onClick={() => setSide(side === "search" ? null : "search")}>
          <SearchIcon />
        </IconButton>
        <span className="pdf-bar__sep" />
        <IconButton label="Zoom out" onClick={() => setZoom((z) => ZOOMS.filter((x) => x < z).pop() ?? z)}>
          <ZoomOutIcon />
        </IconButton>
        <span className="pdf-num pdf-zoom">{Math.round(zoom * 100)}%</span>
        <IconButton label="Zoom in" onClick={() => setZoom((z) => ZOOMS.find((x) => x > z) ?? z)}>
          <ZoomInIcon />
        </IconButton>
        <span className="pdf-bar__sep" />
        {toolButton("select", "Select and move", <CursorIcon />)}
        {toolButton("highlight", "Highlight (drag over text)", <HighlightIcon />)}
        {toolButton("underline", "Underline (drag under text)", <UnderlineIcon />)}
        {toolButton("text", "Add a text box", <TextBoxIcon />)}
        {toolButton("note", "Add a comment", <NoteIcon />)}
        {toolButton("image", "Add an image", <ImageIcon />, () => imageInput.current?.click())}
        <input
          ref={imageInput}
          type="file"
          accept="image/png,image/jpeg"
          hidden
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) pickImage(f);
            e.target.value = "";
          }}
        />
        <span className="pdf-bar__sep" />
        <IconButton label="Undo" disabled={!hist || hist.past.length === 0} onClick={() => setHist((h) => (h ? undo(h) : h))}>
          <UndoIcon />
        </IconButton>
        <IconButton label="Redo" disabled={!hist || hist.future.length === 0} onClick={() => setHist((h) => (h ? redo(h) : h))}>
          <RedoIcon />
        </IconButton>
        <span className="app-card__spacer" />
        {busy && <span className="small muted">{busy}</span>}
        {edited && <Badge tone="accent">Edited</Badge>}
        <Button size="sm" onClick={() => void startSigning()}>
          <PenIcon /> Sign
        </Button>
        <Button size="sm" variant="primary" disabled={!edited || !!busy} onClick={() => void openSave()}>
          <SaveIcon /> Save…
        </Button>
      </div>
      <VerifyBanner v={verify.data} loading={verify.isPending && verify.fetchStatus !== "idle"} />
      {tool === "sign" && signature && !placement && <div className="pdf-hint">Drag a box on a page where your signature goes. Esc cancels.</div>}
      {tool === "image" && imageData && <div className="pdf-hint">Drag a box on a page where the image goes. Esc cancels.</div>}
      <div className="pdf-main">
        {side === "pages" && (
          <aside className="pdf-side" aria-label="Pages">
            <div className="pdf-side__tools">
              <IconButton label="Turn left" disabled={targets.length === 0} onClick={() => dispatch({ type: "rotate", ids: targets, by: -90 })}>
                <RotateLeftIcon />
              </IconButton>
              <IconButton label="Turn right" disabled={targets.length === 0} onClick={() => dispatch({ type: "rotate", ids: targets, by: 90 })}>
                <RotateRightIcon />
              </IconButton>
              <IconButton label="Move up" disabled={targets.length === 0} onClick={() => moveBy(-1)}>
                <ArrowUpIcon />
              </IconButton>
              <IconButton label="Move down" disabled={targets.length === 0} onClick={() => moveBy(1)}>
                <ArrowDownIcon />
              </IconButton>
              <IconButton
                label="Delete pages"
                disabled={targets.length === 0 || targets.length >= doc.pages.length}
                onClick={() => {
                  dispatch({ type: "delete", ids: targets });
                  setSelected([]);
                }}
              >
                ×
              </IconButton>
              <IconButton label="Add pages from another PDF" onClick={() => setDialog("insert")}>
                <InsertIcon />
              </IconButton>
              <IconButton label="Save selected pages as a new file" disabled={targets.length === 0 || !!busy} onClick={() => void extract()}>
                <SplitIcon />
              </IconButton>
            </div>
            <ol className="pdf-thumbs">
              {doc.pages.map((p, i) => (
                <Thumb
                  key={p.id}
                  page={p}
                  number={i + 1}
                  source={sources[p.src]!}
                  selected={selected.includes(p.id)}
                  current={current === p.id}
                  onSelect={(e) => select(p.id, e)}
                  onDrop={(dragged) => dispatch({ type: "move", ids: selected.includes(dragged) ? selected : [dragged], to: i })}
                />
              ))}
            </ol>
          </aside>
        )}
        {side === "search" && <SearchPanel pages={doc.pages} sources={sources} onGo={scrollTo} />}
        <div className="pdf-scroll" ref={scroller}>
          {doc.pages.map((p) => (
            <PageView
              key={p.id}
              page={p}
              source={sources[p.src]!}
              zoom={zoom}
              tool={tool === "sign" && !signature ? "select" : tool}
              annotations={doc.annotations.filter((a) => a.page === p.id)}
              fields={p.src === 0 ? doc.fields : null}
              active={activeAnnot}
              placement={placement?.page === p.id ? placement.rect : null}
              onRect={(r) => onRect(p, r)}
              onSelectAnnot={(id) => setActiveAnnot(id)}
              onEditAnnot={(a) => (a.kind === "text" || a.kind === "note" ? setPrompt({ kind: a.kind, page: a.page, rect: a.rect, id: a.id, text: a.text }) : undefined)}
              onMoveAnnot={(id, rect) => dispatch({ type: "update", id, patch: { rect } })}
              onField={(n, v) => dispatch({ type: "field", name: n, value: v })}
              onVisible={() => setCurrent(p.id)}
            />
          ))}
        </div>
      </div>
      {activeAnnot && (
        <div className="pdf-annot-bar glass">
          <span className="small">Selected markup</span>
          <Button size="sm" variant="ghost" onClick={() => (dispatch({ type: "unannotate", id: activeAnnot }), setActiveAnnot(null))}>
            Remove
          </Button>
        </div>
      )}

      {prompt && (
        <TextPrompt
          kind={prompt.kind}
          initial={prompt.text ?? ""}
          onClose={() => setPrompt(null)}
          onDone={(text) => {
            if (prompt.id) dispatch({ type: "update", id: prompt.id, patch: { text } as Partial<Annotation> });
            else if (prompt.kind === "text")
              dispatch({ type: "annotate", annotation: { id: newId("a"), page: prompt.page, kind: "text", text, size: 12, color: "#111827", rect: prompt.rect } });
            else dispatch({ type: "annotate", annotation: { id: newId("a"), page: prompt.page, kind: "note", text, rect: prompt.rect } });
            setPrompt(null);
          }}
        />
      )}
      {dialog === "save" && (
        <SaveDialog name={name} suggested={versionName(name, taken)} taken={taken} writable={writable} signed={signed} onSave={save} onClose={() => setDialog(null)} />
      )}
      {dialog === "insert" && <PdfPicker title="Add pages from another PDF" onPick={insertFrom} onClose={() => setDialog(null)} />}
      {dialog === "pick-signature" && (
        <SignaturePicker
          defaultName={userName}
          onPick={(s) => {
            setSignature(s);
            setPlacement(null);
            setTool("sign");
          }}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog === "sign" && placement && (
        <SignDialog
          name={name}
          suggested={versionName(name, taken, "signed")}
          taken={taken}
          writable={writable}
          reauthFresh={Date.now() < reauthUntil}
          onSign={sign}
          onClose={() => {
            setDialog(null);
            setPlacement(null);
          }}
        />
      )}
    </div>
  );
}

// ---- verification banner ------------------------------------------------------

export function VerifyBanner({ v, loading }: { v?: PdfVerification; loading: boolean }) {
  if (loading || !v || !v.signed || v.signatures.length === 0) return null;
  const sigs = v.signatures;
  const last = sigs[sigs.length - 1]!;
  const when = (s: PdfSignatureInfo) => (s.signedAt ? new Date(s.signedAt).toLocaleString() : "an unknown time");
  const ours = (s: PdfSignatureInfo) => s.trust === "this_server" || s.trust === "revoked";
  // Only this server vouches for the name: anything else leads with what's known, not the claim.
  const who = (s: PdfSignatureInfo) =>
    !s.intact
      ? "A broken signature"
      : ours(s)
        ? `${s.name}${s.username ? ` (${s.username}${s.server ? ` on ${s.server}` : ""})` : ""}`
        : "A certificate not from this server";
  const status = (s: PdfSignatureInfo, i: number) => {
    const parts: string[] = [when(s)];
    if (!s.intact) parts.push(s.problem ?? "the signature doesn't match the file");
    else if (s.trust === "other") parts.push(`claims to be “${s.name}”, issued by “${s.issuer}”`);
    if (s.trust === "revoked" || s.revokedAt) parts.push("certificate since revoked");
    if (s.intact && !s.wholeFile) {
      const later = sigs.slice(i + 1).filter((x) => x.intact);
      parts.push(
        i === sigs.length - 1
          ? "the file was changed after this signature, and no one signed the changes"
          : `covers only an earlier version; the file was changed after it${later.length > 0 && v.unchanged ? `, and the changes are covered by the signature of ${who(sigs[sigs.length - 1]!)}` : ""}`,
      );
    }
    return parts.join(" · ");
  };
  const tone = v.trusted ? "good" : !last.intact ? "bad" : "warn";
  const headline = v.trusted
    ? sigs.length === 1
      ? `Signed by ${who(last)} · unchanged since it was signed`
      : `Signed ${sigs.length} times on this server · unchanged since the last signature`
    : !last.intact
      ? "Signature broken"
      : !v.unchanged
        ? "Changed after it was signed"
        : sigs.some((s) => !ours(s))
          ? "Signed by a certificate not from this server"
          : sigs.some((s) => s.trust === "revoked")
            ? "Signed with a certificate since revoked"
            : "Signed, with problems";
  return (
    <div className={`pdf-verify pdf-verify--${tone}`} role="status">
      {tone === "good" ? <ShieldCheckIcon size={18} /> : <ShieldAlertIcon size={18} />}
      <div className="pdf-verify__text">
        <strong>{headline}</strong>
        <ol className="pdf-verify__list">
          {sigs.map((s, i) => (
            <li key={`${s.serial}-${i}`} className="small">
              <span className="pdf-verify__who">{who(s)}</span> — {status(s, i)}
            </li>
          ))}
        </ol>
        <span className="small muted">
          A tamper-evident signature from a HardlineOS server ({v.server}), not a government-recognised qualified electronic signature. Revocations are this server's own list
          (no CRL or OCSP).
        </span>
      </div>
    </div>
  );
}

// ---- text and note prompt -------------------------------------------------------

function TextPrompt({ kind, initial, onDone, onClose }: { kind: "text" | "note"; initial: string; onDone: (t: string) => void; onClose: () => void }) {
  const [text, setText] = useState(initial);
  return (
    <Dialog
      title={kind === "text" ? "Text box" : "Comment"}
      onClose={onClose}
      onSubmit={() => text.trim() && onDone(text)}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={!text.trim()}>
            {initial ? "Save" : "Add"}
          </Button>
        </>
      }
    >
      <textarea className="input pdf-textarea" aria-label={kind === "text" ? "Text" : "Comment"} value={text} maxLength={2000} rows={4} onChange={(e) => setText(e.target.value)} />
    </Dialog>
  );
}

// ---- search ------------------------------------------------------------------------

function SearchPanel({ pages, sources, onGo }: { pages: PageRef[]; sources: Source[]; onGo: (id: string) => void }) {
  const [q, setQ] = useState("");
  const [results, setResults] = useState<{ id: string; n: number; snippet: string }[] | null>(null);
  const [running, setRunning] = useState(false);
  const cache = useRef(new Map<string, string>());

  async function run() {
    const needle = q.trim().toLowerCase();
    if (!needle) return;
    setRunning(true);
    const out: { id: string; n: number; snippet: string }[] = [];
    for (let i = 0; i < pages.length; i++) {
      const p = pages[i]!;
      const key = `${p.src}:${p.index}`;
      let text = cache.current.get(key);
      if (text === undefined) {
        const pg = await sources[p.src]!.doc.getPage(p.index + 1);
        const tc = await pg.getTextContent();
        text = tc.items.map((it) => ("str" in it ? it.str : "")).join(" ");
        cache.current.set(key, text);
      }
      const at = text.toLowerCase().indexOf(needle);
      if (at >= 0) out.push({ id: p.id, n: i + 1, snippet: text.slice(Math.max(0, at - 30), at + needle.length + 40) });
      if (i % 10 === 9) {
        setResults([...out]);
        await new Promise((r) => setTimeout(r, 0)); // keep the window responsive
      }
    }
    setResults(out);
    setRunning(false);
  }

  return (
    <aside className="pdf-side" aria-label="Search">
      <form
        className="pdf-search"
        onSubmit={(e) => {
          e.preventDefault();
          void run();
        }}
      >
        <TextInput aria-label="Find in this PDF" placeholder="Find…" value={q} onChange={(e) => setQ(e.target.value)} />
      </form>
      {running && <p className="small muted pad">Searching…</p>}
      {results && (
        <ul className="pdf-results">
          {results.length === 0 && !running && <li className="small muted">Not found.</li>}
          {results.map((r) => (
            <li key={r.id}>
              <button type="button" className="pdf-result" onClick={() => onGo(r.id)}>
                <span className="pdf-num small">p. {r.n}</span>
                <span className="small">…{r.snippet}…</span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </aside>
  );
}

// ---- pages ---------------------------------------------------------------------------

/** Loads a page once (pdf.js caches the rest). */
function usePage(source: Source, index: number): PDFPageProxy | null {
  const [page, setPage] = useState<PDFPageProxy | null>(null);
  useEffect(() => {
    let live = true;
    source.doc.getPage(index + 1).then((p) => live && setPage(p), () => undefined);
    return () => {
      live = false;
    };
  }, [source.doc, index]);
  return page;
}

/** Whether an element is on (or near) the screen. */
function useNearView<T extends Element>(margin = "600px"): [React.RefObject<T>, boolean] {
  const ref = useRef<T>(null);
  const [near, setNear] = useState(typeof IntersectionObserver === "undefined");
  useEffect(() => {
    const el = ref.current;
    if (!el || typeof IntersectionObserver === "undefined") return;
    const io = new IntersectionObserver((es) => setNear(es.some((e) => e.isIntersecting)), { rootMargin: margin });
    io.observe(el);
    return () => io.disconnect();
  }, [margin]);
  return [ref, near];
}

/** Draws a page into a canvas while it's near the view, and lets it go after. */
function useRender(page: PDFPageProxy | null, viewport: PageViewport | null, visible: boolean) {
  const canvas = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const c = canvas.current;
    if (!page || !viewport || !c) return;
    if (!visible) {
      c.width = 0;
      c.height = 0;
      return;
    }
    const ratio = Math.min(window.devicePixelRatio || 1, 2);
    c.width = Math.floor(viewport.width * ratio);
    c.height = Math.floor(viewport.height * ratio);
    const ctx = c.getContext("2d");
    if (!ctx) return;
    let task: RenderTask | null = page.render({ canvas: c, canvasContext: ctx, viewport, transform: ratio !== 1 ? [ratio, 0, 0, ratio, 0, 0] : undefined } as Parameters<PDFPageProxy["render"]>[0]);
    task.promise.catch(() => undefined);
    return () => {
      task?.cancel();
      task = null;
    };
  }, [page, viewport, visible]);
  return canvas;
}

function rectToView(vp: PageViewport, r: Rect) {
  const [x1, y1] = vp.convertToViewportPoint(r.x, r.y) as number[];
  const [x2, y2] = vp.convertToViewportPoint(r.x + r.w, r.y + r.h) as number[];
  return { left: Math.min(x1!, x2!), top: Math.min(y1!, y2!), width: Math.abs(x2! - x1!), height: Math.abs(y2! - y1!) };
}

function viewToRect(vp: PageViewport, a: { x: number; y: number }, b: { x: number; y: number }): Rect {
  const [px1, py1] = vp.convertToPdfPoint(a.x, a.y) as number[];
  const [px2, py2] = vp.convertToPdfPoint(b.x, b.y) as number[];
  return { x: Math.min(px1!, px2!), y: Math.min(py1!, py2!), w: Math.abs(px2! - px1!), h: Math.abs(py2! - py1!) };
}

interface Widget {
  id: string;
  fieldName: string;
  fieldType: string;
  rect: number[];
  checkBox?: boolean;
  radioButton?: boolean;
  buttonValue?: string;
  exportValue?: string;
  fieldValue?: string | string[];
  options?: { exportValue: string; displayValue: string }[];
  readOnly?: boolean;
  multiLine?: boolean;
  combo?: boolean;
  pushButton?: boolean;
}

function PageView({
  page: ref,
  source,
  zoom,
  tool,
  annotations,
  fields,
  active,
  placement,
  onRect,
  onSelectAnnot,
  onEditAnnot,
  onMoveAnnot,
  onField,
  onVisible,
}: {
  page: PageRef;
  source: Source;
  zoom: number;
  tool: Tool;
  annotations: Annotation[];
  fields: Record<string, string | boolean> | null;
  active: string | null;
  placement: Rect | null;
  onRect: (r: Rect) => void;
  onSelectAnnot: (id: string | null) => void;
  onEditAnnot: (a: Annotation) => void;
  onMoveAnnot: (id: string, r: Rect) => void;
  onField: (name: string, v: string | boolean) => void;
  onVisible: () => void;
}) {
  const page = usePage(source, ref.index);
  const [box, near] = useNearView<HTMLDivElement>();
  const viewport = useMemo(() => (page ? page.getViewport({ scale: zoom * 1.25, rotation: (page.rotate + ref.rotation) % 360 }) : null), [page, zoom, ref.rotation]);
  const canvas = useRender(page, viewport, near);
  const [widgets, setWidgets] = useState<Widget[]>([]);
  const [drag, setDrag] = useState<{ a: { x: number; y: number }; b: { x: number; y: number } } | null>(null);
  const [moving, setMoving] = useState<{ id: string; from: { x: number; y: number }; to: { x: number; y: number } } | null>(null);

  useEffect(() => {
    if (!page || !fields || !near) return;
    let live = true;
    page.getAnnotations({ intent: "display" }).then(
      (as) => live && setWidgets((as as Widget[]).filter((a) => (a as unknown as { subtype: string }).subtype === "Widget" && a.fieldName && !a.pushButton && a.fieldType !== "Sig")),
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, [page, fields !== null, near]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (near) onVisible();
  }, [near]); // eslint-disable-line react-hooks/exhaustive-deps

  const w = viewport?.width ?? 612 * zoom * 1.25;
  const h = viewport?.height ?? 792 * zoom * 1.25;
  const local = (e: RPointerEvent) => {
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    return { x: e.clientX - r.left, y: e.clientY - r.top };
  };

  return (
    <div className="pdf-page-wrap" data-page={ref.id} ref={box}>
      <div className="pdf-page" style={{ width: w, height: h }}>
        <canvas ref={canvas} className="pdf-page__canvas" style={{ width: w, height: h }} />
        {viewport && (
          <div
            className={`pdf-overlay pdf-overlay--${tool}`}
            onPointerDown={(e) => {
              if (e.target !== e.currentTarget) return;
              if (tool === "select") {
                onSelectAnnot(null);
                return;
              }
              e.currentTarget.setPointerCapture(e.pointerId);
              const p = local(e);
              setDrag({ a: p, b: p });
            }}
            onPointerMove={(e) => {
              if (drag) setDrag({ ...drag, b: local(e) });
              else if (moving) setMoving({ ...moving, to: local(e) });
            }}
            onPointerUp={() => {
              if (drag) {
                const small = Math.abs(drag.b.x - drag.a.x) < 6 && Math.abs(drag.b.y - drag.a.y) < 6;
                const b = small ? { x: drag.a.x + 1, y: drag.a.y + 1 } : drag.b;
                onRect(viewToRect(viewport, drag.a, b));
                setDrag(null);
              }
              if (moving) {
                const a = annotations.find((x) => x.id === moving.id);
                if (a) {
                  const [fx, fy] = viewport.convertToPdfPoint(moving.from.x, moving.from.y) as number[];
                  const [tx, ty] = viewport.convertToPdfPoint(moving.to.x, moving.to.y) as number[];
                  if (fx !== tx || fy !== ty) onMoveAnnot(a.id, { ...a.rect, x: a.rect.x + tx! - fx!, y: a.rect.y + ty! - fy! });
                }
                setMoving(null);
              }
            }}
          >
            {annotations.map((a) => {
              let st = rectToView(viewport, a.rect);
              if (moving?.id === a.id) st = { ...st, left: st.left + moving.to.x - moving.from.x, top: st.top + moving.to.y - moving.from.y };
              return (
                <div
                  key={a.id}
                  className={`pdf-annot pdf-annot--${a.kind} ${active === a.id ? "is-active" : ""}`}
                  style={{ ...st, ...(a.kind === "text" ? { fontSize: a.size * zoom * 1.25, color: a.color } : {}) }}
                  title={a.kind === "note" ? a.text : undefined}
                  onPointerDown={(e) => {
                    if (tool !== "select") return;
                    e.stopPropagation();
                    onSelectAnnot(a.id);
                    const ov = (e.currentTarget.parentElement as HTMLElement).getBoundingClientRect();
                    const p = { x: e.clientX - ov.left, y: e.clientY - ov.top };
                    (e.currentTarget.parentElement as HTMLElement).setPointerCapture(e.pointerId);
                    setMoving({ id: a.id, from: p, to: p });
                  }}
                  onDoubleClick={() => onEditAnnot(a)}
                >
                  {a.kind === "text" && a.text}
                  {a.kind === "note" && <NoteIcon size={Math.max(12, st.width)} />}
                  {a.kind === "image" && <img src={a.data} alt="" draggable={false} />}
                </div>
              );
            })}
            {fields &&
              widgets.map((wd) => {
                const st = rectToView(viewport, { x: wd.rect[0]!, y: wd.rect[1]!, w: wd.rect[2]! - wd.rect[0]!, h: wd.rect[3]! - wd.rect[1]! });
                const value = fields[wd.fieldName];
                const common = { className: "pdf-field", style: st, disabled: wd.readOnly, "aria-label": wd.fieldName };
                if (wd.checkBox) {
                  const on = value !== undefined ? value === true : !!wd.fieldValue && wd.fieldValue !== "Off";
                  return <input key={wd.id} type="checkbox" {...common} checked={on} onChange={(e) => onField(wd.fieldName, e.target.checked)} />;
                }
                if (wd.radioButton) {
                  const cur = value !== undefined ? value : wd.fieldValue;
                  return <input key={wd.id} type="radio" name={`${ref.id}:${wd.fieldName}`} {...common} checked={cur === wd.buttonValue} onChange={() => onField(wd.fieldName, wd.buttonValue ?? "")} />;
                }
                if (wd.fieldType === "Ch") {
                  const cur = value !== undefined ? String(value) : Array.isArray(wd.fieldValue) ? (wd.fieldValue[0] ?? "") : (wd.fieldValue ?? "");
                  return (
                    <select key={wd.id} {...common} value={cur} onChange={(e) => onField(wd.fieldName, e.target.value)}>
                      <option value="" />
                      {(wd.options ?? []).map((o) => (
                        <option key={o.exportValue} value={o.exportValue}>
                          {o.displayValue}
                        </option>
                      ))}
                    </select>
                  );
                }
                const text = value !== undefined ? String(value) : typeof wd.fieldValue === "string" ? wd.fieldValue : "";
                return wd.multiLine ? (
                  <textarea key={wd.id} {...common} value={text} onChange={(e) => onField(wd.fieldName, e.target.value)} />
                ) : (
                  <input key={wd.id} type="text" {...common} value={text} onChange={(e) => onField(wd.fieldName, e.target.value)} />
                );
              })}
            {placement && <div className="pdf-placement" style={rectToView(viewport, placement)} />}
            {drag && (
              <div
                className={`pdf-ghost pdf-ghost--${tool}`}
                style={{ left: Math.min(drag.a.x, drag.b.x), top: Math.min(drag.a.y, drag.b.y), width: Math.abs(drag.b.x - drag.a.x), height: Math.abs(drag.b.y - drag.a.y) }}
              />
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function Thumb({
  page: ref,
  number,
  source,
  selected,
  current,
  onSelect,
  onDrop,
}: {
  page: PageRef;
  number: number;
  source: Source;
  selected: boolean;
  current: boolean;
  onSelect: (e: { shiftKey: boolean; ctrlKey: boolean; metaKey: boolean }) => void;
  onDrop: (draggedId: string) => void;
}) {
  const [box, near] = useNearView<HTMLLIElement>("200px");
  const page = usePage(source, ref.index);
  const viewport = useMemo(() => (page ? page.getViewport({ scale: 0.2, rotation: (page.rotate + ref.rotation) % 360 }) : null), [page, ref.rotation]);
  const canvas = useRender(page, viewport, near);
  const [over, setOver] = useState(false);
  return (
    <li
      ref={box}
      className={`pdf-thumb ${selected ? "is-selected" : ""} ${current ? "is-current" : ""} ${over ? "is-over" : ""}`}
      draggable
      onDragStart={(e) => e.dataTransfer.setData("application/x-hardlineos-page", ref.id)}
      onDragOver={(e) => {
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setOver(false);
        const id = e.dataTransfer.getData("application/x-hardlineos-page");
        if (id && id !== ref.id) onDrop(id);
      }}
    >
      <button type="button" className="pdf-thumb__btn" aria-pressed={selected} aria-label={`Page ${number}`} onClick={(e) => onSelect(e)}>
        <canvas ref={canvas} style={viewport ? { width: viewport.width, height: viewport.height } : { width: 110, height: 140 }} />
      </button>
      <span className="pdf-num small">
        {number}
        {ref.src !== 0 && <span title="Added from another PDF"> +</span>}
      </span>
    </li>
  );
}
