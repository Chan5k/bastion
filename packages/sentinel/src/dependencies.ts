import type { ArchiveEntry } from './archive.js';
import type { SentinelDependency, SentinelFinding } from './model.js';
import { createHash } from 'node:crypto';

export function identifyDependencies(entries: ArchiveEntry[]): SentinelDependency[] {
  const result = new Map<string, SentinelDependency>();
  const add = (group: string, artifact: string, version: string, evidence: string) => {
    if (
      ![group, artifact, version].every((x) => /^[\w.+-]{1,200}$/.test(x)) ||
      /^(?:unknown|unspecified)$/i.test(version)
    )
      return;
    const name = group + ':' + artifact;
    result.set(name + '@' + version, {
      name,
      version,
      evidence,
      vulnerabilities: [],
      lookupStatus: 'pending',
      reachable: 'unknown',
    });
  };
  for (const entry of entries) {
    if (/META-INF\/maven\/[^/]+\/[^/]+\/pom.properties$/.test(entry.path)) {
      const props = Object.fromEntries(
        entry.bytes
          .toString('utf8')
          .split(/\r?\n/)
          .filter((x) => !/^\s*[#!]/.test(x))
          .map((line) => {
            const at = line.indexOf('=');
            return at < 0 ? ['', ''] : [line.slice(0, at).trim(), line.slice(at + 1).trim()];
          }),
      );
      add(props.groupId ?? '', props.artifactId ?? '', props.version ?? '', entry.path);
    } else if (/(?:^|\/)pom.xml$/.test(entry.path) && entry.bytes.length < 2 * 1024 ** 2) {
      const raw = entry.bytes.toString('utf8');
      let xml = '',
        position = 0;
      for (;;) {
        const start = raw.indexOf('<!--', position);
        if (start < 0) {
          xml += raw.slice(position);
          break;
        }
        xml += raw.slice(position, start);
        const end = raw.indexOf('-->', start + 4);
        if (end < 0) break;
        position = end + 3;
      }
      let cursor = 0;
      while (cursor < xml.length) {
        const start = xml.indexOf('<dependency>', cursor);
        if (start < 0) break;
        const end = xml.indexOf('</dependency>', start + 12);
        if (end < 0) break;
        const block = xml.slice(start + 12, end);
        cursor = end + 13;
        const tag = (name: string) =>
          new RegExp(`<${name}>\\s*([^<]+?)\\s*</${name}>`).exec(block)?.[1]?.trim() ?? '';
        add(tag('groupId'), tag('artifactId'), tag('version'), entry.path);
      }
    }
  }
  return [...result.values()].slice(0, 500);
}

export async function lookupDependencies(
  dependencies: SentinelDependency[],
  options: {
    enabled: boolean;
    signal?: AbortSignal;
    fetcher?: typeof fetch;
    readCache?: (key: string) => Promise<unknown | null>;
    writeCache?: (key: string, data: unknown) => Promise<void>;
  },
): Promise<SentinelFinding[]> {
  const findings: SentinelFinding[] = [];
  for (const dependency of dependencies) {
    options.signal?.throwIfAborted();
    if (!options.enabled) {
      dependency.lookupStatus = 'disabled';
      continue;
    }
    const key = `${dependency.name}@${dependency.version}`;
    try {
      let data = await options.readCache?.(key);
      if (!data) {
        const response = await (options.fetcher ?? fetch)('https://api.osv.dev/v1/query', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            package: { ecosystem: 'Maven', name: dependency.name },
            version: dependency.version,
          }),
          signal: options.signal
            ? AbortSignal.any([options.signal, AbortSignal.timeout(10000)])
            : AbortSignal.timeout(10000),
        });
        if (!response.ok) throw new Error('osv_unavailable');
        const text = await boundedText(response, 2 * 1024 ** 2);
        data = JSON.parse(text);
        await options.writeCache?.(key, data);
      }
      const records = (data as { vulns?: unknown[] }).vulns ?? [];
      if (!Array.isArray(records)) throw new Error('osv_invalid_response');
      dependency.lookupStatus = 'complete';
      dependency.checkedAt = new Date().toISOString();
      dependency.vulnerabilities = records
        .map((v) => (v as { id?: unknown }).id)
        .filter((x): x is string => typeof x === 'string' && /^[A-Za-z0-9_.-]{1,200}$/.test(x))
        .slice(0, 100);
      for (const id of dependency.vulnerabilities) {
        const hash = createHash('sha256')
          .update(key + id)
          .digest('hex')
          .slice(0, 24);
        findings.push({
          id: hash,
          rule: 'dependency-known-vulnerability',
          cwe: 'CWE-1395',
          title: `Known vulnerable component: ${dependency.name}`,
          severity: 'medium',
          confidence: 'high',
          verification: 'review_required',
          source: 'dependency',
          status: 'open',
          dependency: key,
          description: `OSV reports ${id} for metadata-identified ${key}. Application reachability and exploitability have not been established.`,
          remediation:
            'Review the advisory and upgrade to a fixed compatible version; assess whether the affected functionality is reachable.',
          evidence: [
            {
              id: hash + '-e',
              file: dependency.evidence,
              summary: `Embedded metadata identifies ${key}; OSV advisory ${id}.`,
              sources: [],
            },
          ],
        });
      }
    } catch {
      dependency.lookupStatus = 'unavailable';
    }
  }
  return findings;
}

export async function boundedText(response: Response, maxBytes: number): Promise<string> {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > maxBytes) throw new Error('response_size_limit');
      chunks.push(Buffer.from(value));
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  return Buffer.concat(chunks).toString('utf8');
}
