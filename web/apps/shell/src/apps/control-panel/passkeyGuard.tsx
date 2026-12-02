import { type ReactNode, useState } from "react";
import { ApiFailure } from "../../api";
import { ConfirmDialog } from "../../ui/Dialog";

interface Pending {
  message: string;
  accounts: string[];
  retry: () => Promise<unknown>;
}

/**
 * Changes that move or remove the base domain passkeys belong to (Remote
 * Access saved or left, the hostnames turned off or their token changed)
 * answer 409 passkeys_would_stop with the accounts that would be left with
 * only recovery codes (decision 542). guard(run) runs the change; on that
 * answer it shows them and, once confirmed, runs it again acknowledged and
 * then calls onDone.
 */
export function usePasskeyGuard(onDone?: () => void): { guard: <T>(run: (acknowledge: boolean) => Promise<T>) => Promise<T | undefined>; dialog: ReactNode } {
  const [pending, setPending] = useState<Pending | null>(null);
  async function guard<T>(run: (acknowledge: boolean) => Promise<T>): Promise<T | undefined> {
    try {
      return await run(false);
    } catch (e) {
      if (e instanceof ApiFailure && e.code === "passkeys_would_stop") {
        setPending({ message: e.message, accounts: e.details, retry: () => run(true) });
        return undefined;
      }
      throw e;
    }
  }
  const dialog = pending ? (
    <ConfirmDialog
      title="Passkeys will stop working"
      confirmLabel="Go on anyway"
      onClose={() => setPending(null)}
      onConfirm={async () => {
        const p = pending;
        await p.retry();
        setPending(null);
        onDone?.();
      }}
    >
      <p>{pending.message}</p>
      <ul aria-label="Accounts that lose their passkeys">
        {pending.accounts.map((a) => (
          <li key={a}>{a}</li>
        ))}
      </ul>
    </ConfirmDialog>
  ) : null;
  return { guard, dialog };
}

/** The query string that acknowledges it on the hostnames' endpoints. */
export function ackQuery(acknowledge: boolean): { acknowledgePasskeys?: boolean } {
  return acknowledge ? { acknowledgePasskeys: true } : {};
}
