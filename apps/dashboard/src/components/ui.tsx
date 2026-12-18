'use client';

import {
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  useId,
  type CSSProperties,
  type ReactNode,
  type RefObject,
} from 'react';
import { createPortal } from 'react-dom';
import Link from 'next/link';
import {
  AlertCircle,
  CheckCircle2,
  Circle,
  Clock3,
  LoaderCircle,
  ShieldCheck,
  type LucideIcon,
} from 'lucide-react';

export function Card({ children, className = '' }: { children: ReactNode; className?: string }) {
  return <div className={`card ${className}`}>{children}</div>;
}

const STATUS_STYLES: Record<string, string> = {
  succeeded: 'status-good',
  complete: 'status-good',
  active: 'status-good',
  running: 'status-accent',
  queued: 'status-neutral',
  failed: 'status-critical',
  revoked: 'status-critical',
  suspended: 'status-warn',
  expired: 'status-warn',
  cancelled: 'status-neutral',
  completed: 'status-good',
  installed: 'status-good',
  recovered: 'status-good',
  skipped: 'status-neutral',
  building: 'status-accent',
};

export function StatusBadge({ status }: { status: string }) {
  const cls = STATUS_STYLES[status] ?? 'status-neutral';
  const Icon =
    cls === 'status-good'
      ? CheckCircle2
      : cls === 'status-critical'
        ? AlertCircle
        : cls === 'status-warn'
          ? Clock3
          : cls === 'status-accent'
            ? LoaderCircle
            : Circle;
  return (
    <span className={`status-chip ${cls}`}>
      <Icon size={12} aria-hidden="true" />
      {status === 'succeeded' || status === 'complete' ? 'Completed' : status.replace(/_/g, ' ')}
    </span>
  );
}

export function Badge({ children }: { children: ReactNode }) {
  return <span className="badge">{children}</span>;
}

export function PageHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="page-header">
      <div>
        <h1 className="font-heading" title={title}>
          {title}
        </h1>
        {description && <p className="mt-1 text-sm text-muted">{description}</p>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="card empty-state">
      <div className="text-sm font-medium">{title}</div>
      <p className="max-w-sm text-sm text-muted">{description}</p>
      {action}
    </div>
  );
}

export interface MenuItem {
  label: string;
  onSelect: () => void;
  danger?: boolean;
  disabled?: boolean;
}

const HIDDEN_MENU_STYLE: CSSProperties = {
  position: 'fixed',
  top: 0,
  left: 0,
  visibility: 'hidden',
};

/** Compact "•••" contextual action menu. Closes on outside click / Escape. */
export function Menu({ items, label = 'Actions' }: { items: MenuItem[]; label?: string }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const [menuStyle, setMenuStyle] = useState<CSSProperties>(HIDDEN_MENU_STYLE);

  useLayoutEffect(() => {
    if (!open) return;

    const positionMenu = () => {
      const trigger = ref.current?.getBoundingClientRect();
      const menu = menuRef.current;
      if (!trigger || !menu) return;

      const gap = 4;
      const viewportPadding = 8;
      const width = menu.offsetWidth;
      const height = menu.offsetHeight;
      const spaceBelow = window.innerHeight - trigger.bottom - viewportPadding;
      const spaceAbove = trigger.top - viewportPadding;
      const openAbove = height > spaceBelow && spaceAbove > spaceBelow;

      setMenuStyle({
        position: 'fixed',
        top: openAbove
          ? Math.max(viewportPadding, trigger.top - height - gap)
          : Math.min(trigger.bottom + gap, window.innerHeight - height - viewportPadding),
        left: Math.max(
          viewportPadding,
          Math.min(trigger.right - width, window.innerWidth - width - viewportPadding),
        ),
        visibility: 'visible',
      });
    };

    positionMenu();
    window.addEventListener('resize', positionMenu);
    window.addEventListener('scroll', positionMenu, true);
    return () => {
      window.removeEventListener('resize', positionMenu);
      window.removeEventListener('scroll', positionMenu, true);
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onDoc = (e: MouseEvent) => {
      const target = e.target as Node;
      if (!ref.current?.contains(target) && !menuRef.current?.contains(target)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false);
    document.addEventListener('mousedown', onDoc);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDoc);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  return (
    <div ref={ref} className="relative">
      <button
        aria-label={label}
        aria-expanded={open}
        aria-haspopup="menu"
        className="btn px-2 py-1 text-sm leading-none"
        onClick={(e) => {
          e.preventDefault();
          e.stopPropagation();
          if (open) {
            setOpen(false);
          } else {
            setMenuStyle(HIDDEN_MENU_STYLE);
            setOpen(true);
          }
        }}
      >
        •••
      </button>
      {open &&
        createPortal(
          <div
            ref={menuRef}
            className="action-menu z-[100] min-w-40 border border-border bg-[var(--surface)] py-1"
            style={menuStyle}
            role="menu"
            aria-label={label}
            onKeyDown={(event) => {
              const buttons = Array.from(
                event.currentTarget.querySelectorAll<HTMLButtonElement>('button:not(:disabled)'),
              );
              const index = buttons.indexOf(document.activeElement as HTMLButtonElement);
              if (['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) {
                event.preventDefault();
                const next =
                  event.key === 'Home'
                    ? 0
                    : event.key === 'End'
                      ? buttons.length - 1
                      : (index + (event.key === 'ArrowDown' ? 1 : -1) + buttons.length) %
                        buttons.length;
                buttons[next]?.focus();
              } else if (event.key === 'Escape') {
                setOpen(false);
                ref.current?.querySelector('button')?.focus();
              }
            }}
          >
            {items.map((it, i) => (
              <button
                key={i}
                disabled={it.disabled}
                role="menuitem"
                autoFocus={i === items.findIndex((item) => !item.disabled)}
                onClick={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                  setOpen(false);
                  it.onSelect();
                }}
                className={`block w-full px-3 py-1.5 text-left text-sm disabled:cursor-not-allowed disabled:text-muted ${
                  it.danger
                    ? 'text-[var(--danger)] hover:bg-[var(--critical-soft)]'
                    : 'hover:bg-[var(--surface-2)]'
                }`}
              >
                {it.label}
              </button>
            ))}
          </div>,
          document.body,
        )}
    </div>
  );
}

/**
 * Modal confirmation for destructive actions (§37, §49). Renders nothing when
 * `open` is false. The confirm button shows a pending state while onConfirm runs
 * and surfaces any thrown error inline instead of closing.
 */
export function ConfirmDialog({
  open,
  title,
  body,
  confirmLabel = 'Confirm',
  danger = false,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: string;
  body?: ReactNode;
  confirmLabel?: string;
  danger?: boolean;
  onConfirm: () => Promise<void> | void;
  onCancel: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (open) {
      setError(null);
      setBusy(false);
    }
  }, [open]);
  if (!open) return null;
  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      await onConfirm();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Action failed');
      setBusy(false);
    }
  };
  return (
    <Dialog
      open={open}
      title={title}
      onClose={() => {
        if (!busy) onCancel();
      }}
    >
      {body && <div className="mt-2 text-sm text-muted">{body}</div>}
      {error && <div className="error-state mt-3 text-sm text-[var(--danger)]">{error}</div>}
      <div className="mt-5 flex justify-end gap-2">
        <button className="btn" onClick={onCancel} disabled={busy}>
          Cancel
        </button>
        <button
          className={`btn ${danger ? 'btn-danger' : 'btn-primary'}`}
          onClick={run}
          disabled={busy}
        >
          {busy ? 'Working…' : confirmLabel}
        </button>
      </div>
    </Dialog>
  );
}

export function Stat({
  label,
  value,
  hint,
  icon: Icon = ShieldCheck,
  points,
  tone = 'accent',
}: {
  label: string;
  value: ReactNode;
  hint?: string;
  icon?: LucideIcon;
  points?: number[];
  tone?: 'accent' | 'good' | 'critical';
}) {
  return (
    <Card className="stat-tile">
      <span className={`stat-icon tone-${tone}`}>
        <Icon size={21} aria-hidden="true" />
      </span>
      <div className="stat-content">
        <div className="stat-label">{label}</div>
        <div className="stat-value">{value}</div>
        {hint && <div className="stat-hint">{hint}</div>}
      </div>
      {points && points.length > 1 && <Sparkline values={points} tone={tone} />}
    </Card>
  );
}

export function LockIcon() {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 24 24"
      className="h-3 w-3"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
    >
      <rect x="5" y="10" width="14" height="11" rx="2" />
      <path d="M8 10V6a4 4 0 0 1 8 0v4" />
    </svg>
  );
}

export function Toggle({
  label,
  hint,
  checked,
  onChange,
  disabled = false,
  lockedNote,
  showUpgrade = true,
}: {
  label: string;
  hint: string;
  checked: boolean;
  onChange: (v: boolean) => void;
  disabled?: boolean;
  lockedNote?: string;
  showUpgrade?: boolean;
}) {
  return (
    <label
      className={`toggle-row ${
        disabled ? 'toggle-locked' : 'cursor-pointer hover:bg-[var(--surface-2)]'
      }`}
      title={disabled ? lockedNote : undefined}
    >
      <div>
        <div className="text-sm">
          {label}
          {disabled && showUpgrade && (
            <span className="upgrade-chip">
              <LockIcon /> upgrade
            </span>
          )}
        </div>
        <div className="text-xs text-muted">{hint}</div>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        disabled={disabled}
        onClick={() => !disabled && onChange(!checked)}
        className={`toggle-control ${checked ? 'toggle-on' : 'toggle-off'} ${disabled ? 'cursor-not-allowed' : ''}`}
      >
        <span className="toggle-thumb" />
      </button>
    </label>
  );
}

export function Sparkline({ values, tone = 'accent' }: { values: number[]; tone?: string }) {
  const max = Math.max(...values, 1),
    min = Math.min(...values);
  const points = values
    .map(
      (value, i) =>
        `${(i * 100) / Math.max(1, values.length - 1)},${30 - ((value - min) * 26) / Math.max(1, max - min)}`,
    )
    .join(' ');
  return (
    <svg className={`sparkline tone-${tone}`} viewBox="0 0 100 34" aria-hidden="true">
      <polyline
        points={points}
        fill="none"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function SectionHeader({ title, actions }: { title: string; actions?: ReactNode }) {
  return (
    <div className="section-header">
      <h2>{title}</h2>
      {actions}
    </div>
  );
}

export function DataPanel({
  title,
  actions,
  children,
  className = '',
}: {
  title: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <Card className={`data-panel ${className}`}>
      <SectionHeader title={title} actions={actions} />
      {children}
    </Card>
  );
}

export function ActivityRow({
  title,
  detail,
  time,
  tone = 'good',
}: {
  title: string;
  detail: string;
  time: string;
  tone?: 'good' | 'critical' | 'accent';
}) {
  const Icon = tone === 'critical' ? AlertCircle : tone === 'accent' ? ShieldCheck : CheckCircle2;
  return (
    <li className="activity-row">
      <span className={`activity-icon tone-${tone}`}>
        <Icon size={14} aria-hidden="true" />
      </span>
      <div>
        <strong>{title}</strong>
        <span>{detail}</span>
      </div>
      <time>{time}</time>
    </li>
  );
}

export function Button({
  variant = 'secondary',
  className = '',
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'primary' | 'secondary' | 'danger';
}) {
  return (
    <button
      className={`btn ${variant === 'secondary' ? '' : `btn-${variant}`} ${className}`}
      {...props}
    />
  );
}
export function Input(props: React.InputHTMLAttributes<HTMLInputElement>) {
  return <input {...props} className={`input ${props.className ?? ''}`} />;
}
export function Select(props: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return <select {...props} className={`input ${props.className ?? ''}`} />;
}

export function Table({
  children,
  className = '',
  ...props
}: React.TableHTMLAttributes<HTMLTableElement>) {
  return (
    <div className="table-scroll">
      <table className={`w-full text-sm ${className}`} {...props}>
        {children}
      </table>
    </div>
  );
}

export function Tooltip({ label, children }: { label: string; children: ReactNode }) {
  const id = useId();
  return (
    <span className="tooltip-trigger" tabIndex={0} aria-describedby={id}>
      {children}
      <span id={id} className="tooltip-content" role="tooltip">
        {label}
      </span>
    </span>
  );
}

export const Dropdown = Menu;
export const MetricCard = Stat;

export function SidebarItem({
  href,
  label,
  icon: Icon,
  active = false,
  onNavigate,
}: {
  href: string;
  label: string;
  icon: LucideIcon;
  active?: boolean;
  onNavigate?: () => void;
}) {
  return (
    <Link
      href={href}
      onClick={onNavigate}
      aria-current={active ? 'page' : undefined}
      className={`sidebar-item ${active ? 'nav-active' : ''}`}
    >
      <Icon size={17} aria-hidden="true" />
      <span>{label}</span>
    </Link>
  );
}

export function Tabs({
  items,
  value,
  onChange,
  label,
}: {
  items: { value: string; label: string }[];
  value: string;
  onChange: (value: string) => void;
  label: string;
}) {
  return (
    <div
      className="tabs"
      role="tablist"
      aria-label={label}
      onKeyDown={(event) => {
        if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
        event.preventDefault();
        const index = items.findIndex((item) => item.value === value);
        const next =
          event.key === 'Home'
            ? 0
            : event.key === 'End'
              ? items.length - 1
              : (index + (event.key === 'ArrowRight' ? 1 : -1) + items.length) % items.length;
        onChange(items[next].value);
        (event.currentTarget.children[next] as HTMLButtonElement).focus();
      }}
    >
      {items.map((item) => (
        <button
          key={item.value}
          role="tab"
          aria-selected={item.value === value}
          tabIndex={item.value === value ? 0 : -1}
          className={item.value === value ? 'tab-active' : ''}
          onClick={() => onChange(item.value)}
        >
          {item.label}
        </button>
      ))}
    </div>
  );
}

/** Native modal handles focus containment, Escape and restoration. */
export function Dialog({
  open,
  title,
  children,
  onClose,
  className = '',
  showHeader = true,
  initialFocusRef,
}: {
  open: boolean;
  title: string;
  children: ReactNode;
  onClose: () => void;
  className?: string;
  showHeader?: boolean;
  initialFocusRef?: RefObject<HTMLElement | null>;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => {
    const dialog = ref.current;
    if (!open || !dialog) {
      if (dialog?.open) dialog.close();
      return;
    }
    const trigger = document.activeElement;
    if (!dialog.open) dialog.showModal();
    initialFocusRef?.current?.focus();
    return () => {
      if (dialog.open) dialog.close();
      if (trigger instanceof HTMLElement && trigger.isConnected)
        trigger.focus({ preventScroll: true });
    };
  }, [open, initialFocusRef]);
  return (
    <dialog
      ref={ref}
      aria-labelledby={id}
      className={`native-dialog card ${className}`}
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget) {
          const rect = event.currentTarget.getBoundingClientRect();
          if (
            event.clientX < rect.left ||
            event.clientX > rect.right ||
            event.clientY < rect.top ||
            event.clientY > rect.bottom
          )
            onClose();
        }
      }}
    >
      {showHeader ? (
        <div className="section-header">
          <h2 id={id}>{title}</h2>
          <button className="btn" aria-label="Close dialog" onClick={onClose}>
            ×
          </button>
        </div>
      ) : (
        <h2 id={id} className="sr-only">
          {title}
        </h2>
      )}
      {children}
    </dialog>
  );
}
