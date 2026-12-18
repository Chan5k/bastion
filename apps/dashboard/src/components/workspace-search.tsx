'use client';

import { useEffect, useRef, useState } from 'react';
import { ArrowUpRight, Search } from 'lucide-react';
import { useRouter } from 'next/navigation';
import { Dialog } from './ui';
import { navigationGroups } from './navigation';

export function WorkspaceSearch({ sentinel, staff }: { sentinel: boolean; staff: boolean }) {
  const router = useRouter();
  const queryInput = useRef<HTMLInputElement>(null);
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState(0);
  const entries = navigationGroups(sentinel, staff)
    .flatMap(({ label: group, items }) => items.map((item) => ({ ...item, group })))
    .filter((item) =>
      `${item.label} ${item.group}`.toLowerCase().includes(query.trim().toLowerCase()),
    );
  const active = entries[selected];

  const launch = () => {
    setQuery('');
    setSelected(0);
    setOpen(true);
  };

  useEffect(() => {
    const keydown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === 'k') {
        if (document.querySelector('dialog[open]')) return;
        event.preventDefault();
        launch();
      }
    };
    window.addEventListener('keydown', keydown);
    return () => window.removeEventListener('keydown', keydown);
  }, []);

  useEffect(() => {
    if (open)
      document
        .getElementById(`workspace-command-${selected}`)
        ?.scrollIntoView({ block: 'nearest' });
  }, [open, selected]);

  const go = (href: string) => {
    setOpen(false);
    router.push(href);
  };

  return (
    <>
      <button
        type="button"
        className="btn workspace-search"
        aria-label="Find a workspace page"
        aria-haspopup="dialog"
        onClick={launch}
      >
        <Search size={15} aria-hidden="true" />
        <span>Find a page</span>
        <kbd>Ctrl K</kbd>
      </button>
      <Dialog
        title="Find a workspace page"
        className="workspace-palette"
        initialFocusRef={queryInput}
        open={open}
        onClose={() => setOpen(false)}
      >
        <input
          ref={queryInput}
          className="input"
          placeholder="Search pages"
          role="combobox"
          aria-label="Search workspace pages"
          aria-expanded="true"
          aria-controls="workspace-results"
          aria-activedescendant={active ? `workspace-command-${selected}` : undefined}
          value={query}
          onChange={(event) => {
            setQuery(event.target.value);
            setSelected(0);
          }}
          onKeyDown={(event) => {
            if (event.key === 'Enter' && active) {
              event.preventDefault();
              go(active.href);
            }
            if (entries.length && (event.key === 'ArrowDown' || event.key === 'ArrowUp')) {
              event.preventDefault();
              const direction = event.key === 'ArrowDown' ? 1 : -1;
              setSelected((selected + direction + entries.length) % entries.length);
            }
          }}
        />
        <ul
          className="workspace-results"
          id="workspace-results"
          role="listbox"
          aria-label="Workspace pages"
        >
          {entries.map(({ href, label, icon: Icon, group }, index) => (
            <li
              key={href}
              role="option"
              id={`workspace-command-${index}`}
              aria-selected={index === selected}
              onMouseDown={(event) => event.preventDefault()}
              onClick={() => go(href)}
            >
              <Icon size={16} aria-hidden="true" /> {label}
              <small>{group}</small>
              <ArrowUpRight size={13} aria-hidden="true" />
            </li>
          ))}
        </ul>
        {!entries.length && (
          <p className="state-message" role="status">
            No pages match your search.
          </p>
        )}
        <p className="workspace-palette-help">↑ ↓ Navigate · Enter Open · Esc Close</p>
      </Dialog>
    </>
  );
}
