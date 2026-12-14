import { AegisReportSchema } from '@bastion/shared';
import { Report, type SentinelReport, type SentinelFinding } from '@bastion/sentinel';
import type { AegisReport } from './engine.js';

export function mergeAegisReport(legacy: SentinelReport, aegis: AegisReport): SentinelReport {
  AegisReportSchema.parse(aegis);
  if (legacy.sha256 !== aegis.provenance.artifactHash)
    throw new Error('aegis_artifact_identity_mismatch');
  const report = structuredClone(legacy);
  report.aegis = aegis;
  const titles: Record<string, string> = {
    'CWE-89': 'Untrusted data in SQL syntax',
    'CWE-78': 'Untrusted process or server-command input',
    'CWE-22': 'Untrusted filesystem path',
    'CWE-470': 'Untrusted dynamic class selection',
    'CWE-918': 'Untrusted network destination',
    'CWE-862': 'Sensitive operation without enforced authorization',
  };
  for (const f of aegis.findings) {
    if (f.evidence.feasibility.state === 'infeasible_under_assumptions') continue;
    const split = f.location.method.indexOf('('),
      dot = f.location.method.lastIndexOf('.', split),
      owner = f.location.method.slice(0, dot).replaceAll('/', '.'),
      name = f.location.method.slice(dot + 1, split),
      descriptor = f.location.method.slice(split);
    if (
      f.location.file.length > 1000 ||
      owner.length > 500 ||
      name.length > 500 ||
      descriptor.length > 1000
    ) {
      if (
        !report.limitations.includes(
          'Some Aegis locations exceed the legacy UI contract; inspect the structured Aegis evidence.',
        )
      )
        report.limitations.push(
          'Some Aegis locations exceed the legacy UI contract; inspect the structured Aegis evidence.',
        );
      continue;
    }
    const evidence = {
      id: f.evidence.id,
      file: f.location.file,
      className: owner,
      method: name,
      descriptor,
      ...(f.location.line ? { line: f.location.line } : {}),
      instruction: Number(f.evidence.sink.slice(f.evidence.sink.lastIndexOf('@') + 1)),
      summary: `Aegis ${f.evidence.id}: ${f.evidence.nodes.length} trace locations; ${f.evidence.guards.filter((g) => g.enforced).length} locally enforced guards. This is a modeled candidate requiring context review.`,
      sources: [f.evidence.source.slice(0, 500)],
    };
    const existing = report.findings.find(
      (candidate) =>
        candidate.cwe === f.cwe &&
        candidate.evidence.some(
          (e) =>
            e.file === evidence.file &&
            e.className === owner &&
            e.method === name &&
            e.line === evidence.line,
        ),
    );
    if (existing) {
      if (existing.evidence.length < 100 && !existing.evidence.some((e) => e.id === evidence.id))
        existing.evidence.push(evidence);
      continue;
    }
    if (report.findings.length >= 5000) {
      report.limitations.push(
        'Combined finding budget reached; additional Aegis candidates remain in the structured report.',
      );
      break;
    }
    const candidate: SentinelFinding = {
      id: f.id,
      rule: 'aegis-' + f.rule,
      cwe: f.cwe,
      title: titles[f.cwe] ?? 'Aegis security candidate',
      severity: f.severity,
      confidence: f.confidence,
      verification: 'review_required',
      source:
        report.inputKind === 'source'
          ? 'source'
          : f.framework === 'bukkit'
            ? 'minecraft'
            : 'bytecode',
      status: 'open',
      description:
        'Aegis recorded an evidence-checked analysis witness. Reachability, deployment assumptions and exploitability require review. ' +
        f.evidence.assumptions.join(' ').slice(0, 3000),
      remediation:
        f.cwe === 'CWE-89'
          ? 'Use constant SQL templates and bind values separately.'
          : f.cwe === 'CWE-22'
            ? 'Enforce canonical containment within an allowed root, including symlink policy.'
            : 'Validate the trust boundary and enforce a context-specific allowlist or authorization policy before the sensitive operation.',
      evidence: [evidence],
    };
    report.findings.push(candidate);
  }
  report.stages.push({
    name: 'aegis',
    status: aegis.status === 'partial' ? 'partial' : 'complete',
    detail: `${aegis.coverage.methods} methods; ${aegis.findings.length} evidence-backed candidates; ${aegis.unknowns.length} explicit limitations.`,
  });
  if (aegis.status === 'partial')
    report.limitations.push(
      'Aegis analysis is partial. Inspect aegis.unknowns and coverage; absence of a finding is not proof of safety.',
    );
  return Report.parse(report);
}
