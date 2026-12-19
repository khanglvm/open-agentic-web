import { useEffect, useRef } from "react";
import { ShieldAlert } from "lucide-react";
import type { PendingConfirmation } from "../workbench-store";

interface ConfirmDialogProps {
  confirmation: PendingConfirmation | null;
  onClose: () => void;
}

export function ConfirmDialog({ confirmation, onClose }: ConfirmDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (confirmation && !dialog.open) {
      dialog.returnValue = "";
      dialog.showModal();
    } else if (!confirmation && dialog.open) {
      dialog.close();
    }
  }, [confirmation]);

  const handleClose = () => {
    const dialog = dialogRef.current;
    if (!dialog || !confirmation) return;
    const accepted = dialog.returnValue === "confirm";
    dialog.returnValue = "";
    confirmation.resolve(accepted);
    onClose();
  };

  return (
    <dialog
      ref={dialogRef}
      className="confirm-dialog"
      aria-labelledby="confirm-dialog-title"
      onClose={handleClose}
    >
      {confirmation && (
        <form method="dialog" className="confirm-dialog-body">
          <div className="confirm-dialog-head">
            <ShieldAlert className="icon-md icon-warn" aria-hidden="true" />
            <h1 id="confirm-dialog-title">{confirmation.title}</h1>
          </div>
          <p className="confirm-dialog-desc">{confirmation.description}</p>
          <dl className="confirm-meta">
            <div>
              <dt>Action</dt>
              <dd>
                <code>{confirmation.actionName}</code>
              </dd>
            </div>
            <div>
              <dt>Origin</dt>
              <dd>
                <code>{confirmation.origin}</code>
              </dd>
            </div>
            <div>
              <dt>Effect</dt>
              <dd>{confirmation.effect}</dd>
            </div>
          </dl>
          <div className="confirm-args">
            <span className="confirm-args-label">Arguments</span>
            <pre>{JSON.stringify(confirmation.args, null, 2)}</pre>
          </div>
          <div className="confirm-actions">
            <button type="submit" value="decline" className="btn btn-secondary" autoFocus>
              {confirmation.declineLabel}
            </button>
            <button type="submit" value="confirm" className="btn btn-primary">
              {confirmation.confirmLabel}
            </button>
          </div>
        </form>
      )}
    </dialog>
  );
}
