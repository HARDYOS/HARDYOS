import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { dateTime } from "../../format";
import { Alert, Badge, Button, Card, ErrorBox, Loading, PageHeader, type Tone } from "../../ui";
import { ConfirmDialog } from "../../ui/Dialog";
import { toast } from "../../ui/toasts";
import { type PdfCertificate, reissueCertificate, revokeCertificate, useCertificates } from "../pdf/pdfApi";

const STATE: Record<PdfCertificate["state"], { label: string; tone: Tone }> = {
  active: { label: "Active", tone: "good" },
  revoked: { label: "Revoked", tone: "bad" },
  expired: { label: "Expired", tone: "warn" },
  replaced: { label: "Replaced", tone: "neutral" },
};

/**
 * Control Panel › Document signing (decision 596): the server's document
 * signing CA and each person's signing certificate, with revoke and
 * reissue. The keys stay with the root helper; nothing here shows them.
 */
export function DocumentSigning() {
  const q = useCertificates();
  const qc = useQueryClient();
  const [action, setAction] = useState<{ kind: "revoke" | "reissue"; cert: PdfCertificate } | null>(null);

  if (q.isPending) return <Loading />;
  if (q.isError) return <ErrorBox error={q.error} onRetry={() => q.refetch()} />;
  const { ca, certificates, previousCas } = q.data;

  function downloadCA() {
    if (!ca) return;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([ca.certificate], { type: "application/x-pem-file" }));
    a.download = "hardlineos-document-signing-ca.pem";
    a.click();
    URL.revokeObjectURL(a.href);
  }

  return (
    <>
      <PageHeader
        title="Document signing"
        subtitle="People sign PDFs in the PDF editor with a certificate this server issues them on first use. The signatures are tamper-evident and say which server made them; they aren't government-recognised qualified electronic signatures."
      />
      <Card title="This server's signing authority" actions={ca ? <Button size="sm" onClick={downloadCA}>Download certificate</Button> : undefined}>
        {ca ? (
          <dl className="kv">
            <dt>Name</dt>
            <dd>{ca.subject}</dd>
            <dt>Fingerprint (SHA-256)</dt>
            <dd className="mono small" style={{ wordBreak: "break-all" }}>
              {ca.sha256.match(/.{2}/g)?.join(":")}
            </dd>
            <dt>Valid until</dt>
            <dd>{dateTime(ca.notAfter)}</dd>
          </dl>
        ) : (
          <p className="small muted">Made the first time someone signs.</p>
        )}
        <p className="small muted">
          Its key never leaves the root helper and is never backed up. Settings backups with keys keep its certificate and the list of issued certificates, so after a
          restore the server still recognises the signatures it made before (a new key signs from then on).

          It can only vouch for documents, not web sites. To have other PDF readers trust these signatures, add this certificate to them as a trusted certificate.
          Revocations are this server's own list (there's no CRL or OCSP).
        </p>
      </Card>
      {previousCas && previousCas.length > 0 && (
        <Card title="Earlier signing authorities (from a restored backup)">
          <p className="small muted">Signatures they made still count as this server's. Their keys were never kept, so they can't sign anything new.</p>
          <ul className="pdf-prev-cas">
            {previousCas.map((p) => (
              <li key={p.sha256}>
                <strong>{p.subject}</strong>
                <span className="mono small" style={{ display: "block", wordBreak: "break-all" }}>
                  SHA-256 {p.sha256.match(/.{2}/g)?.join(":")}
                </span>
                <span className="small muted">valid until {dateTime(p.notAfter)}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}
      <Card title="Signing certificates">
        {certificates.length === 0 ? (
          <p className="small muted" style={{ margin: 0 }}>
            Nobody has signed anything yet.
          </p>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Person</th>
                  <th>Serial</th>
                  <th>Valid until</th>
                  <th>State</th>
                  <th className="actions">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {certificates.map((c) => (
                  <tr key={c.serial}>
                    <td>
                      <strong>{c.displayName || c.username}</strong>
                      <span className="cell-sub">{c.username}</span>
                    </td>
                    <td className="mono small">{c.serial.slice(0, 16)}…</td>
                    <td className="mono small">{dateTime(c.notAfter)}</td>
                    <td>
                      <Badge tone={STATE[c.state].tone}>{STATE[c.state].label}</Badge>
                      {c.revokedBy && <span className="cell-sub">by {c.revokedBy}</span>}
                    </td>
                    <td className="actions">
                      {c.state === "active" && (
                        <Button size="sm" variant="ghost" onClick={() => setAction({ kind: "revoke", cert: c })}>
                          Revoke…
                        </Button>
                      )}
                      <Button size="sm" onClick={() => setAction({ kind: "reissue", cert: c })}>
                        Reissue…
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {action && (
        <ConfirmDialog
          title={action.kind === "revoke" ? `Revoke ${action.cert.username}'s signing certificate?` : `Issue ${action.cert.username} a new signing certificate?`}
          confirmLabel={action.kind === "revoke" ? "Revoke" : "Reissue"}
          typeToConfirm={action.cert.username}
          danger={action.kind === "revoke"}
          onClose={() => setAction(null)}
          onConfirm={async () => {
            const { kind, cert } = action;
            if (kind === "revoke") await revokeCertificate(cert.userId, cert.username);
            else await reissueCertificate(cert.userId, cert.username);
            toast("success", kind === "revoke" ? "Certificate revoked" : "New certificate issued");
            await qc.invalidateQueries({ queryKey: ["pdf", "certificates"] });
          }}
        >
          <Alert tone={action.kind === "revoke" ? "warn" : "info"}>
            {action.kind === "revoke"
              ? "Its key is deleted at once. Files it signed show that the certificate was revoked, whenever they were signed; a new certificate is made the next time they sign."
              : "The current certificate is revoked and its key deleted, and a new one is issued now."}
          </Alert>
          <p className="small">Type the username to confirm.</p>
        </ConfirmDialog>
      )}
    </>
  );
}
