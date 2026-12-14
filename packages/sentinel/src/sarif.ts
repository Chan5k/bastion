import type { SentinelReport } from './model.js';
export function toSarif(report: SentinelReport) {
  const rules = [
    ...new Map(
      report.findings.map((f) => [
        f.rule,
        {
          id: f.rule,
          name: f.rule,
          shortDescription: { text: f.title },
          help: { text: f.remediation },
          properties: { tags: ['security', f.cwe] },
        },
      ]),
    ).values(),
  ];
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 'Bastion Sentinel', version: report.toolVersion, rules } },
        results: report.findings.map((f) => ({
          ruleId: f.rule,
          level: ['critical', 'high'].includes(f.severity)
            ? 'error'
            : f.severity === 'info'
              ? 'note'
              : 'warning',
          message: { text: f.description },
          fingerprints: { 'bastion/v1': f.id },
          properties: {
            severity: f.severity,
            confidence: f.confidence,
            verification: f.verification,
            cwe: f.cwe,
            status: f.status,
          },
          locations: f.evidence.map((e) => ({
            physicalLocation: {
              artifactLocation: { uri: encodeURI(e.file).replace(/#/g, '%23') },
              ...(e.line ? { region: { startLine: e.line } } : {}),
            },
            ...(e.className
              ? {
                  logicalLocations: [
                    {
                      fullyQualifiedName: `${e.className}.${e.method ?? ''}${e.descriptor ?? ''}`,
                      kind: 'function',
                    },
                  ],
                }
              : {}),
            message: { text: e.summary },
          })),
        })),
        invocations: [
          {
            executionSuccessful: !report.stages.some((s) => s.status === 'failed'),
            toolExecutionNotifications: report.limitations.map((text) => ({
              level: 'warning',
              message: { text },
            })),
          },
        ],
        properties: {
          coverage: report.coverage,
          sha256: report.sha256,
          aiStatus: report.ai.status,
        },
      },
    ],
  };
}
