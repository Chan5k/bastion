'use client';

import { useId, useRef, useState, type FormEvent } from 'react';
import { useRouter } from 'next/navigation';
import { Plus } from 'lucide-react';
import { api, ApiRequestError } from '@/lib/api';
import { Dialog } from './ui';

export function NewProjectButton() {
  const router = useRouter();
  const id = useId();
  const nameInput = useRef<HTMLInputElement>(null);
  const pending = useRef(false);
  const [open, setOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string>();

  const close = () => {
    if (!pending.current) setOpen(false);
  };

  const create = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (pending.current) return;
    const values = new FormData(event.currentTarget);
    const name = String(values.get('name') ?? '').trim();
    const packageName = String(values.get('package') ?? '').trim();
    if (!name) {
      setError('Enter a project name.');
      nameInput.current?.focus();
      return;
    }

    pending.current = true;
    setSaving(true);
    setError(undefined);
    try {
      const { project } = await api<{ project: { id: string } }>('/projects', {
        method: 'POST',
        json: { name, packageName: packageName || undefined },
      });
      setOpen(false);
      router.push(`/projects/${project.id}`);
    } catch (reason) {
      setError(
        reason instanceof ApiRequestError ? reason.message : 'Project creation failed. Try again.',
      );
    } finally {
      pending.current = false;
      setSaving(false);
    }
  };

  return (
    <>
      <button
        className="btn btn-primary"
        type="button"
        aria-haspopup="dialog"
        onClick={() => {
          setError(undefined);
          setOpen(true);
        }}
      >
        <Plus size={16} aria-hidden="true" /> New project
      </button>
      <Dialog title="New project" open={open} onClose={close} initialFocusRef={nameInput}>
        {open && (
          <form onSubmit={create} className="grid gap-4" aria-busy={saving}>
            <p className="text-sm text-muted">
              Each project keeps its artifacts, protection profiles, and licenses together.
            </p>
            <label htmlFor={`${id}-name`} className="grid gap-1 text-sm">
              Project name
              <input
                ref={nameInput}
                id={`${id}-name`}
                name="name"
                className="input"
                placeholder="Release service"
                required
                disabled={saving}
              />
            </label>
            <label htmlFor={`${id}-package`} className="grid gap-1 text-sm">
              <span>
                Package name <span className="text-muted">(optional)</span>
              </span>
              <input
                id={`${id}-package`}
                name="package"
                className="input mono"
                placeholder="com.example.release"
                disabled={saving}
              />
            </label>
            {error && (
              <p className="error-state" role="alert">
                {error}
              </p>
            )}
            <div className="flex flex-wrap justify-end gap-2">
              <button type="button" className="btn" onClick={close} disabled={saving}>
                Cancel
              </button>
              <button type="submit" className="btn btn-primary" disabled={saving}>
                {saving ? 'Creating…' : 'Create project'}
              </button>
            </div>
          </form>
        )}
      </Dialog>
    </>
  );
}
