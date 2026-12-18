import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import Link from 'next/link';
import { notFound } from 'next/navigation';
import { BrandMark } from '@/components/brand';

const SLUGS = [
  'sentinel',
  'quickstart',
  'protection-profiles',
  'licensing',
  'sdk',
  'api',
  'cli',
  'cicd',
  'security',
  'security-report',
  'troubleshooting',
];

export function generateStaticParams() {
  return SLUGS.map((slug) => ({ slug }));
}

/** Tiny markdown renderer — enough for our docs (headings, code, lists, quotes). */
function renderMarkdown(md: string): string {
  const lines = md.split('\n');
  const html: string[] = [];
  let inCode = false;
  let inList = false;
  for (const line of lines) {
    if (line.startsWith('```')) {
      if (inCode) {
        html.push('</code></pre>');
        inCode = false;
      } else {
        html.push('<pre class="doc-pre"><code>');
        inCode = true;
      }
      continue;
    }
    if (inCode) {
      html.push(escapeHtml(line));
      continue;
    }
    if (line.startsWith('# ')) html.push(`<h1>${inline(line.slice(2))}</h1>`);
    else if (line.startsWith('## ')) html.push(`<h2>${inline(line.slice(3))}</h2>`);
    else if (line.startsWith('> ')) html.push(`<blockquote>${inline(line.slice(2))}</blockquote>`);
    else if (/^[-*] /.test(line)) {
      if (!inList) {
        html.push('<ul>');
        inList = true;
      }
      html.push(`<li>${inline(line.slice(2))}</li>`);
      continue;
    } else if (/^\d+\. /.test(line)) {
      html.push(`<p>${inline(line)}</p>`);
    } else if (line.trim() === '') {
      if (inList) {
        html.push('</ul>');
        inList = false;
      }
    } else html.push(`<p>${inline(line)}</p>`);
  }
  if (inList) html.push('</ul>');
  return html.join('\n');
}

const escapeHtml = (s: string) =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const inline = (s: string) =>
  escapeHtml(s)
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');

export default async function DocPage({ params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params;
  if (!SLUGS.includes(slug)) notFound();
  let md = '';
  try {
    md = await readFile(join(process.cwd(), '..', 'docs', 'content', `${slug}.md`), 'utf8');
  } catch {
    notFound();
  }

  return (
    <div className="public-docs-shell">
      <a className="skip-link" href="#documentation">Skip to documentation</a>
      <header className="public-docs-header">
        <Link href="/" className="landing-brand" aria-label="Bastion home">
          <BrandMark className="landing-brand-mark" priority />
          <span>Bastion</span>
        </Link>
        <Link href="/docs" className="btn">
          ← Documentation
        </Link>
      </header>
      <main id="documentation" tabIndex={-1} className="mx-auto max-w-3xl px-6 py-12">
        <div className="docs-kicker">Bastion / Documentation / {slug.replaceAll('-', ' ')}</div>
        <article
          className="doc mt-5 border-t border-border pt-3"
          dangerouslySetInnerHTML={{ __html: renderMarkdown(md) }}
        />
      </main>
    </div>
  );
}
