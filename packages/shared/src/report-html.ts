/**
 * Standalone, self-contained HTML protection report for a single build.
 *
 * Pure function: takes the data already stored per build (the ProtectionReport
 * and the optional SecurityReport) and returns one HTML document a user can open
 * in a browser as its own page. No external assets except Google Fonts; every
 * number is a real measurement passed in — nothing is fabricated here.
 *
 * Served on demand by `GET /builds/:id/report/html`, so EVERY build gets an
 * openable report link automatically with no pipeline changes.
 */
import type { ProtectionReport } from './builds.js';
import type { SecurityReport } from './security.js';

export interface BuildReportHtmlInput {
  report: ProtectionReport;
  security: SecurityReport | null;
}

function esc(s: unknown): string {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

const nf = (n: number): string => (Number.isFinite(n) ? n.toLocaleString('en-US') : '—');

/** A horizontal bar row: label, a track sized by pct, and the value at the end. */
function bar(label: string, value: number, pct: number, tone: 'exposed' | 'protected'): string {
  const w = Math.max(0, Math.min(100, pct));
  return `<div class="row"><span class="rk">${esc(label)}</span><div class="track"><div class="fill ${tone}" style="width:${w.toFixed(1)}%"></div><span class="val${value === 0 ? ' zero' : ''}">${nf(value)}</span></div></div>`;
}

function techRow(label: string, applied: boolean, detail: string): string {
  return `<tr><td class="rowlbl">${esc(label)}</td><td class="mark">${
    applied ? `<span class="yes">✓</span>` : `<span class="no">—</span>`
  }</td><td class="detail">${applied ? esc(detail) : '<span class="no">not applied</span>'}</td></tr>`;
}

export function renderBuildReportHtml(input: BuildReportHtmlInput): string {
  const { report, security } = input;
  const m = report.metrics;
  const mc = security?.minecraft;
  const name = mc?.pluginName || 'Protected build';
  const version = mc?.pluginVersion || report.version || '';
  const profile = security?.profile || '';
  const score = security?.score;

  // Readable identifiers before/after (always present when a security report was produced).
  const idBefore = security?.beforeAfter.originalSemanticCount ?? 0;
  const idAfter = security?.beforeAfter.remainingSemanticCount ?? 0;
  const idPct = idBefore > 0 ? Math.round(((idBefore - idAfter) / idBefore) * 100) : 0;

  // Sensitive plaintext strings: prefer the before/after observed change if present.
  const sChange = security?.advancedAnalysis?.beforeAfter?.observedChanges?.find(
    (c) => c.metric === 'sensitiveStrings',
  );
  const sensBefore = sChange?.before ?? security?.strings.sensitiveRemaining ?? 0;
  const sensAfter = sChange?.after ?? security?.strings.sensitiveRemaining ?? 0;

  const loadTest = mc?.loadTest;
  const leak = mc?.semanticLeakage;
  const enabled = new Set(report.enabledTransformations ?? []);

  // Load-test verdict banner (Minecraft builds only).
  const verdict = loadTest
    ? (() => {
        const st = loadTest.status;
        const tone = st === 'passed' ? 'ok' : st === 'failed' ? 'bad' : 'warn';
        const label =
          st === 'passed'
            ? 'Load test — PASSED'
            : st === 'failed'
              ? 'Load test — FAILED'
            : `${mc?.verificationStatus === 'STATICALLY_VERIFIED_ONLY' ? 'Static verification only' : 'Unverified runtime'} — load test skipped`;
        const detail =
          st === 'passed'
            ? `Reached ENABLED on ${esc(mc?.platform ?? 'the server')}${mc?.apiVersion ? ` ${esc(mc.apiVersion)}` : ''}.`
            : esc((loadTest as { detail?: string }).detail ?? 'Not run for this build.');
        return `<div class="verdict ${tone}"><div class="tag"><span class="dot"></span>${label}</div><div class="vd">${detail}</div></div>`;
      })()
    : '';

  const scoreBadge = score
    ? `<div class="score"><div class="sv mono">${score.value}<small>/100</small></div><div class="sb">${esc(score.band)} protection</div></div>`
    : '';

  // Before/after charts (only meaningful when a security report exists).
  const charts = security
    ? `
    <section>
      <div class="sec-head"><h2>Before &amp; after</h2><span class="note">measured from the original vs the protected jar · lower is better</span></div>
      <div class="charts">
        <div class="chart">
          <h3>Readable identifiers</h3>
          <div class="cnote">class + method + field names a decompiler recovers${idPct > 0 ? ` · −${idPct}%` : ''}</div>
          ${bar('Before', idBefore, 100, 'exposed')}
          ${bar('After', idAfter, idBefore > 0 ? (idAfter / idBefore) * 100 : 0, 'protected')}
        </div>
        <div class="chart">
          <h3>Sensitive plaintext strings</h3>
          <div class="cnote">readable secrets / URLs left in the jar</div>
          ${bar('Before', sensBefore, 100, 'exposed')}
          ${bar('After', sensAfter, sensBefore > 0 ? (sensAfter / sensBefore) * 100 : 0, 'protected')}
        </div>
        <div class="chart">
          <h3>Strings protected</h3>
          <div class="cnote">constants moved behind a decrypt-at-use accessor</div>
          ${bar('Encrypted', m.stringsProtected ?? 0, 100, 'protected')}
          ${bar('Plaintext left', Math.max(0, (security.strings.analyzed ?? 0) - (security.strings.protected ?? 0)), security.strings.analyzed ? ((security.strings.analyzed - security.strings.protected) / security.strings.analyzed) * 100 : 0, 'exposed')}
        </div>
      </div>
    </section>`
    : '';

  const techniques = `
    <section>
      <div class="sec-head"><h2>Techniques applied</h2><span class="note">counts are what the pipeline verified &amp; committed, not attempts</span></div>
      <div class="tablewrap">
        <table>
          <thead><tr><th>Technique</th><th>Applied</th><th>Result</th></tr></thead>
          <tbody>
            ${techRow('Identifier renaming', enabled.has('identifier-renaming') || (m.identifiersRenamed ?? 0) > 0, `${nf(m.classesProcessed ?? 0)} classes · ${nf(m.methodsProcessed ?? 0)} members`)}
            ${techRow('String encryption', enabled.has('string-encryption') || (m.stringsProtected ?? 0) > 0, `${nf(m.stringsProtected ?? 0)} strings`)}
            ${techRow('Control-flow suite', enabled.has('control-flow') || (m.methodsControlFlowObfuscated ?? 0) > 0, `${nf(m.methodsControlFlowObfuscated ?? 0)} methods · ${nf(m.dataFlowTransforms ?? 0)} data-flow · ${nf(m.flowRangeTransforms ?? 0)} range · ${nf(m.flowConditionTransforms ?? 0)} condition · ${nf(m.flowExceptionTransforms ?? 0)} exception · ${nf(m.flowExceptionReturnTransforms ?? 0)} exception-return · ${nf(m.flowSwitchTransforms ?? 0)} switch${(m.flowTransformsRolledBack ?? 0) > 0 ? ` · ${nf(m.flowTransformsRolledBack ?? 0)} rolled back` : ''}`)}
            ${techRow('Virtualization (VM)', enabled.has('virtualization') || (m.methodsVirtualized ?? 0) > 0, `${nf(m.methodsVirtualized ?? 0)} methods`)}
            ${techRow('Native driver hardening', enabled.has('native-driver') || (m.nativeDriverMethods ?? 0) > 0, `${nf(m.nativeDriverMethods ?? 0)} methods${m.nativeDriverTarget ? ` · ${esc(m.nativeDriverTarget)}` : ''} · ${nf(m.nativeDriverBytes ?? 0)} bytes`)}
            ${techRow('Adaptive Advanced-IR', enabled.has('advanced-ir') || (m.methodsAdvancedIr ?? 0) > 0, `${nf(m.methodsAdvancedIr ?? 0)} methods`)}
            ${techRow('True flattening (state-machine)', enabled.has('control-flow-flattening') || (m.methodsFlattened ?? 0) > 0, `${nf(m.methodsFlattened ?? 0)} methods · ${nf(m.flatteningRegions ?? 0)} regions${(m.flatteningRolledBack ?? 0) > 0 ? ` · ${nf(m.flatteningRolledBack ?? 0)} rolled back` : ''}`)}
            ${techRow('Integrity manifest', enabled.has('integrity'), 'runtime tamper checks')}
            ${techRow('Build diversification', enabled.has('build-diversification'), 'per-build polymorphism')}
          </tbody>
        </table>
      </div>
    </section>`;

  const heading = `${esc(name)}${version ? ` <span class="ver mono">${esc(version)}</span>` : ''}`;
  const subline = [
    mc ? `${esc(mc.platform)}${mc.apiVersion ? ` ${esc(mc.apiVersion)}` : ''}` : null,
    mc?.javaVersion ? `Java ${esc(mc.javaVersion)}` : null,
    profile ? `profile: ${esc(profile)}` : null,
    `build #${esc(report.buildNumber)}`,
  ]
    .filter(Boolean)
    .join(' · ');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(name)} — protection report</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap">
<style>
  /* Dark-first — matches the Bastion dashboard theme (globals.css). Light is a
     faithful inversion, applied when the OS prefers light or a data-theme stamps it. */
  :root{
    --font-sans:'Inter',system-ui,sans-serif;--font-mono:'JetBrains Mono',ui-monospace,monospace;
    --bg:#101113;--surface:#17191c;--surface-2:#1c1e22;--border:#33363c;--muted:#a5aab3;--fg:#f2f3f5;--accent:#9ebcf9;--ok:#72cc9d;--warn:#eab663;--danger:#fa8b86;--radius:6px;
    --ground:var(--bg);--ink:var(--fg);--hair:var(--border);--exposed:var(--danger);--protected:var(--ok);--bad:var(--danger);
    --exposed-soft:color-mix(in srgb,var(--danger) 16%,transparent);--protected-soft:color-mix(in srgb,var(--ok) 16%,transparent);
    --ok-soft:color-mix(in srgb,var(--ok) 14%,transparent);--warn-soft:color-mix(in srgb,var(--warn) 14%,transparent);--bad-soft:color-mix(in srgb,var(--danger) 14%,transparent);
    --shadow:0 1px 2px rgba(0,0,0,.3),0 10px 30px rgba(0,0,0,.35);
  }
  @media (prefers-color-scheme:light){:root:not([data-theme="dark"]){
    --bg:#f3f4f6;--surface:#fff;--surface-2:#f4f5f7;--border:#d3d7de;--muted:#505d70;--fg:#13161c;--accent:#2855a2;--ok:#126843;--warn:#89500b;--danger:#ad332d;
    --shadow:0 1px 2px rgba(16,22,34,.05),0 8px 24px rgba(16,22,34,.06);
  }}
  :root[data-theme="light"]{
    --bg:#f3f4f6;--surface:#fff;--surface-2:#f4f5f7;--border:#d3d7de;--muted:#505d70;--fg:#13161c;--accent:#2855a2;--ok:#126843;--warn:#89500b;--danger:#ad332d;
    --shadow:0 1px 2px rgba(16,22,34,.05),0 8px 24px rgba(16,22,34,.06);
  }
  *{box-sizing:border-box}
  body{background:var(--ground);color:var(--ink);font-family:var(--font-sans);line-height:1.55;margin:0}
  .wrap{max-width:1000px;margin:0 auto;padding:40px 24px 72px}
  h1,h2,h3{font-family:var(--font-sans);text-wrap:balance;margin:0;letter-spacing:-.01em}
  .mono{font-family:var(--font-mono);font-variant-numeric:tabular-nums}
  .eyebrow{font-family:var(--font-mono);font-size:11px;letter-spacing:.18em;text-transform:uppercase;color:var(--muted)}
  header{display:flex;flex-wrap:wrap;gap:22px 32px;align-items:flex-end;justify-content:space-between;border-bottom:1px solid var(--hair);padding-bottom:24px}
  header h1{font-size:clamp(24px,3.6vw,36px);font-weight:600;line-height:1.05;margin-top:8px}
  header h1 .ver{font-size:.5em;font-weight:500;color:var(--muted)}
  .sub{color:var(--muted);margin-top:9px;font-size:13.5px}
  .rightcol{display:flex;gap:14px;align-items:stretch;flex-wrap:wrap}
  .score{background:var(--surface);border:1px solid var(--hair);border-radius:12px;padding:12px 18px;box-shadow:var(--shadow);text-align:center;min-width:120px}
  .score .sv{font-family:var(--font-mono);font-size:30px;font-weight:600;letter-spacing:-.02em}
  .score .sv small{font-size:13px;color:var(--muted);font-weight:400}
  .score .sb{font-size:11.5px;color:var(--muted);text-transform:capitalize;margin-top:2px}
  .verdict{display:flex;flex-direction:column;gap:4px;border-radius:12px;padding:12px 18px;min-width:220px;justify-content:center}
  .verdict.ok{background:var(--ok-soft);border:1px solid color-mix(in srgb,var(--ok) 40%,transparent)}
  .verdict.warn{background:var(--warn-soft);border:1px solid color-mix(in srgb,var(--warn) 40%,transparent)}
  .verdict.bad{background:var(--bad-soft);border:1px solid color-mix(in srgb,var(--bad) 40%,transparent)}
  .verdict .tag{display:flex;align-items:center;gap:8px;font-family:var(--font-sans);font-weight:700;font-size:14.5px}
  .verdict.ok .tag{color:var(--ok)}.verdict.warn .tag{color:var(--warn)}.verdict.bad .tag{color:var(--bad)}
  .verdict .dot{width:9px;height:9px;border-radius:50%;background:currentColor}
  .verdict .vd{font-size:12px;color:var(--muted)}
  section{margin-top:40px}
  .sec-head{display:flex;align-items:baseline;gap:12px;margin-bottom:16px;flex-wrap:wrap}
  .sec-head h2{font-size:18px;font-weight:700}
  .sec-head .note{font-size:12px;color:var(--muted)}
  .charts{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}
  .chart{background:var(--surface);border:1px solid var(--hair);border-radius:14px;padding:16px;box-shadow:var(--shadow)}
  .chart h3{font-size:13px;font-weight:600}
  .chart .cnote{font-size:11px;color:var(--muted);margin:2px 0 12px}
  .row{display:grid;grid-template-columns:58px 1fr;align-items:center;gap:9px;margin-bottom:9px}
  .row .rk{font-size:10.5px;color:var(--muted);font-family:var(--font-mono)}
  .track{position:relative;background:var(--surface-2);border-radius:6px;height:23px;overflow:hidden}
  .fill{position:absolute;inset:0 auto 0 0;border-radius:6px}
  .fill.exposed{background:var(--exposed-soft);border-right:2px solid var(--exposed)}
  .fill.protected{background:var(--protected-soft);border-right:2px solid var(--protected)}
  .val{position:absolute;right:8px;top:50%;transform:translateY(-50%);font-family:var(--font-mono);font-size:12px;font-weight:600}
  .val.zero{color:var(--protected)}
  .tablewrap{overflow-x:auto;border:1px solid var(--hair);border-radius:14px;box-shadow:var(--shadow)}
  table{border-collapse:collapse;width:100%;background:var(--surface);font-size:13.5px}
  th,td{text-align:left;padding:11px 16px;border-bottom:1px solid var(--hair)}
  thead th{font-family:var(--font-mono);font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);font-weight:500;background:var(--surface-2)}
  tbody tr:last-child td{border-bottom:none}
  td.mark{width:70px}
  td.detail{font-family:var(--font-mono);font-size:12px;color:var(--muted)}
  .yes{color:var(--protected);font-weight:700}
  .no{color:var(--muted)}
  .caveats{margin-top:36px;background:var(--surface);border:1px solid var(--hair);border-left:3px solid var(--accent);border-radius:12px;padding:16px 20px}
  .caveats h3{font-size:12px;font-family:var(--font-mono);letter-spacing:.08em;text-transform:uppercase;color:var(--accent);font-weight:600;margin-bottom:9px}
  .caveats ul{margin:0;padding-left:18px;color:var(--muted);font-size:12.5px}
  .caveats li{margin-bottom:6px}
  footer{margin-top:30px;font-size:11px;color:var(--muted);font-family:var(--font-mono)}
  @media (max-width:720px){.charts{grid-template-columns:1fr}}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <div class="eyebrow">Bastion protection report</div>
      <h1>${heading}</h1>
      <div class="sub">${esc(subline)} · generated ${esc((report.generatedAt || '').slice(0, 10))}</div>
    </div>
    <div class="rightcol">${scoreBadge}${verdict}</div>
  </header>
  ${charts}
  ${techniques}
  ${leak ? `<section>
    <div class="sec-head"><h2>Remaining semantic names</h2><span class="note">observed in the final JAR</span></div>
    <div class="tablewrap"><table><thead><tr><th>Classes</th><th>Methods</th><th>Fields</th><th>Sensitive plaintext strings</th><th>Without known keep reason</th></tr></thead>
    <tbody><tr><td>${leak.readableClasses}</td><td>${leak.readableMethods}</td><td>${leak.readableFields}</td><td>${leak.plaintextSensitiveStrings}</td><td>${leak.unexplained}</td></tr></tbody></table></div>
    ${leak.samples.length ? `<div class="tablewrap" style="margin-top:14px"><table><thead><tr><th>Symbol</th><th>Kind</th><th>Reason</th></tr></thead><tbody>${leak.samples.slice(0, 30).map((s) => `<tr><td class="detail">${esc(s.owner)}#${esc(s.symbol)}</td><td>${esc(s.kind)}</td><td>${esc(s.reason)}</td></tr>`).join('')}</tbody></table></div>` : ''}
  </section>` : ''}
  <div class="caveats">
    <h3>Read honestly</h3>
    <ul>
      <li>These are <b>recovery measurements</b>, not an "uncrackability" score. Client-side protection raises the cost of static reverse-engineering; it is not unbreakable.</li>
      <li>Every count is what the pipeline <b>verified and committed</b> — transformations that could not be proven safe were skipped or rolled back to the original, never shipped unverified.</li>
      ${loadTest && loadTest.status === 'passed' ? '<li>The protected plugin was <b>load-tested</b> on a real server and reached ENABLED before this report was produced.</li>' : ''}
    </ul>
  </div>
  <footer>Bastion · build #${esc(report.buildNumber)} · all figures measured from the real artifacts</footer>
</div>
</body>
</html>`;
}
