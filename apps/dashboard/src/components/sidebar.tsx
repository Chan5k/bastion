'use client';

import { useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import {
  Menu,
  X,
  BookOpen,
  House,
  Folder,
  ScanLine,
  CreditCard,
  Code2,
  Settings,
  Users,
} from 'lucide-react';
import { api } from '@/lib/api';
import { BrandLockup } from '@/components/brand';
import { APP_NAV, ADMIN_NAV_ITEM } from '@/components/navigation';
import { SidebarItem } from '@/components/ui';

export function Sidebar() {
  const path = usePathname();
  const sentinel = path.startsWith('/sentinel');
  const [isStaff, setIsStaff] = useState(false);
  const drawer = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    api<{ platformRole?: string; isPlatformAdmin?: boolean }>('/auth/me')
      .then((me) => setIsStaff((me.platformRole ?? 'user') !== 'user' || !!me.isPlatformAdmin))
      .catch(() => setIsStaff(false));
  }, []);
  useEffect(() => {
    drawer.current?.close();
  }, [path]);
  useEffect(() => {
    const media = matchMedia('(min-width: 1024px)');
    const close = () => {
      if (media.matches) drawer.current?.close();
    };
    media.addEventListener('change', close);
    return () => media.removeEventListener('change', close);
  }, []);
  const productNav = sentinel
    ? [
        { href: '/sentinel', label: 'Overview', icon: House },
        { href: '/sentinel/projects', label: 'Projects', icon: Folder },
        { href: '/sentinel/new', label: 'New scan', icon: ScanLine },
        { href: '/sentinel/billing', label: 'Sentinel billing', icon: CreditCard },
        { href: '/sentinel/api-keys', label: 'Account API keys', icon: Code2 },
        { href: '/sentinel/team', label: 'Organization team', icon: Users },
        { href: '/sentinel/settings', label: 'Account settings', icon: Settings },
      ]
    : APP_NAV;
  const nav = isStaff ? [...productNav, ADMIN_NAV_ITEM] : productNav;
  const content = (
    <>
      <Link href={sentinel ? '/sentinel' : '/overview'} className="app-brand">
        <BrandLockup />
      </Link>
      <nav aria-label="Application navigation">
        {nav.map((item) => {
          const active =
            path === item.href || (item.href !== '/sentinel' && path.startsWith(item.href + '/'));
          return (
            <SidebarItem
              key={item.href}
              {...item}
              active={active}
              onNavigate={() => drawer.current?.close()}
            />
          );
        })}
      </nav>
      <div className="sidebar-footer">
        <Link href={sentinel ? '/docs/sentinel' : '/docs'} className="sidebar-item">
          <BookOpen size={17} aria-hidden="true" />
          Documentation
        </Link>
        <p>
          {sentinel ? 'Bastion Sentinel · Java analysis' : 'Bastion Protect · Release protection'}
        </p>
      </div>
    </>
  );
  return (
    <>
      <aside className="app-sidebar desktop-sidebar">{content}</aside>
      <div className="mobile-app-bar">
        <Link href={sentinel ? '/sentinel' : '/overview'}>
          <BrandLockup />
        </Link>
        <button
          className="btn"
          aria-label="Open navigation"
          aria-haspopup="dialog"
          onClick={() => drawer.current?.showModal()}
        >
          <Menu size={20} />
        </button>
      </div>
      <dialog
        ref={drawer}
        className="sidebar-drawer"
        aria-label="Application navigation"
        onClick={(event) => {
          if (
            event.target === drawer.current &&
            event.clientX > event.currentTarget.getBoundingClientRect().right
          )
            drawer.current.close();
        }}
      >
        <button
          className="drawer-close btn"
          aria-label="Close navigation"
          onClick={() => drawer.current?.close()}
        >
          <X size={18} />
        </button>
        <div className="app-sidebar">{content}</div>
      </dialog>
    </>
  );
}
