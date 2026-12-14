'use client';

import { useEffect, useRef } from 'react';
import Link from 'next/link';
import { ArrowRight, ChevronDown, Menu, X, ShieldCheck, ScanLine } from 'lucide-react';
import { BrandLockup } from './brand';
import styles from './corporate.module.css';

const links = [
  ['Solutions', '/#solutions'],
  ['Technology', '/#technology'],
  ['Security', '/#security'],
  ['Company', '/#company'],
  ['Documentation', '/docs'],
] as const;

export function MarketingNav() {
  const header = useRef<HTMLElement>(null);
  const products = useRef<HTMLDetailsElement>(null);
  const productTrigger = useRef<HTMLElement>(null);
  const drawer = useRef<HTMLDialogElement>(null);
  const menuButton = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    const close = (event: MouseEvent | KeyboardEvent) => {
      if (event instanceof KeyboardEvent) {
        if (event.key !== 'Escape' || !products.current?.open) return;
        products.current.open = false;
        productTrigger.current?.focus();
      } else if (!header.current?.contains(event.target as Node) && products.current)
        products.current.open = false;
    };
    document.addEventListener('click', close);
    document.addEventListener('keydown', close);
    return () => {
      document.removeEventListener('click', close);
      document.removeEventListener('keydown', close);
    };
  }, []);
  const closeDrawer = () => drawer.current?.close();
  return (
    <header className={styles.nav} ref={header}>
      <div className={`${styles.container} ${styles.navInner}`}>
        <Link href="/" aria-label="Bastion home">
          <BrandLockup />
        </Link>
        <nav className={styles.desktopLinks} aria-label="Main navigation">
          <details className={styles.dropdown} ref={products}>
            <summary ref={productTrigger}>
              Products
              <ChevronDown size={12} aria-hidden="true" />
            </summary>
            <div
              className={styles.dropdownPanel}
              onClick={() => {
                if (products.current) products.current.open = false;
              }}
            >
              <Link href="/products/protect">
                <ShieldCheck size={20} aria-hidden="true" />
                <span>
                  <strong>Bastion Protect</strong>
                  <small>Java Application Protection</small>
                </span>
              </Link>
              <Link href="/products/sentinel">
                <ScanLine size={20} aria-hidden="true" />
                <span>
                  <strong>
                    Bastion Sentinel <em>Beta</em>
                  </strong>
                  <small>AI-Powered Vulnerability Intelligence</small>
                </span>
              </Link>
            </div>
          </details>
          {links.map(([name, href]) => (
            <Link key={name} href={href}>
              {name}
            </Link>
          ))}
        </nav>
        <div className={styles.navActions}>
          <Link href="/login" className={styles.signin}>
            Sign in
          </Link>
          <Link href="/#products" className={`${styles.button} ${styles.primary} ${styles.navCta}`}>
            Get started
            <ArrowRight size={14} aria-hidden="true" />
          </Link>
          <button
            className={styles.menuButton}
            aria-label="Open navigation"
            aria-haspopup="dialog"
            ref={menuButton}
            onClick={() => drawer.current?.showModal()}
          >
            <Menu size={21} aria-hidden="true" />
          </button>
        </div>
        <dialog
          className={styles.drawer}
          ref={drawer}
          aria-labelledby="mobile-nav-title"
          onClose={() => menuButton.current?.focus()}
          onClick={(event) => {
            if (event.target === event.currentTarget) closeDrawer();
          }}
        >
          <div className={styles.drawerHead}>
            <span id="mobile-nav-title">Bastion navigation</span>
            <button
              className={styles.menuButton}
              aria-label="Close navigation"
              onClick={closeDrawer}
            >
              <X size={20} aria-hidden="true" />
            </button>
          </div>
          <nav aria-label="Mobile navigation" onClick={closeDrawer}>
            <Link href="/products/protect">
              Bastion Protect <span>Java Application Protection</span>
            </Link>
            <Link href="/products/sentinel">
              Bastion Sentinel <span>Beta · Vulnerability Intelligence</span>
            </Link>
            {links.map(([name, href]) => (
              <Link key={name} href={href}>
                {name}
              </Link>
            ))}
            <Link href="/login">Sign in</Link>
            <Link href="/#products" className={`${styles.button} ${styles.primary}`}>
              Get started
              <ArrowRight size={14} aria-hidden="true" />
            </Link>
          </nav>
        </dialog>
      </div>
    </header>
  );
}
