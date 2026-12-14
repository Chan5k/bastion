const known =
  /(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|gh[pousr]_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)/g;
export function redact(value: string): string {
  return value
    .replace(known, '[REDACTED]')
    .replace(
      /((?:password|secret|api[_-]?key|access[_-]?token|authorization)\s*[=:]\s*["']?)[^\s"',;}]+/gi,
      '$1[REDACTED]',
    );
}
export function hasSecret(value: string): boolean {
  known.lastIndex = 0;
  const result = known.test(value);
  known.lastIndex = 0;
  return result;
}
export function hasCredentialAssignment(value: string): boolean {
  const pattern =
    /(?:^|\n)\s*["']?(?:password|secret|api[_-]?key|access[_-]?token)["']?\s*[:=]\s*["']?([^\s"'#;,}]{8,200})/gi;
  for (const match of value.matchAll(pattern))
    if (!/(?:example|change.?me|placeholder|your.?key|\$\{)/i.test(match[1]!)) return true;
  return false;
}
