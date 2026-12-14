/** Public capability copy is separate from permissions and entitlements. */
export const protectFeatures = [
  ['Java bytecode obfuscation', 'Protect identifiers and restructure eligible JVM code.'],
  ['Method virtualization', 'Virtualize eligible methods within compatibility boundaries.'],
  ['Control-flow transformations', 'Apply configured transformations with bytecode validation.'],
  ['String encryption', 'Reduce exposed string literals in supported artifacts.'],
  ['Identifier protection', 'Rename eligible classes and members with private mappings.'],
  ['Integrity verification', 'Check protected artifacts for unauthorized modification.'],
  ['License enforcement', 'Manage signed licenses, activation limits and revocation.'],
  ['Compatibility testing', 'Inspect bytecode verification and optional Paper load tests.'],
] as const;

export const sentinelFeatures = [
  ['Java source security scanning', 'Analyze Java source project ZIP archives.'],
  ['Compiled JAR vulnerability analysis', 'Investigate applications without original source.'],
  ['Minecraft plugin security analysis', 'Inspect Bukkit, Spigot and Paper plugin context.'],
  ['Static analysis', 'Trace candidate weaknesses to supporting code evidence.'],
  [
    'Dependency vulnerability detection',
    'Correlate identified versions with vulnerability records.',
  ],
  ['Bytecode intelligence', 'Inspect classes, methods, instructions and call relationships.'],
  ['AI-assisted investigations', 'Investigate deterministic candidates with hosted Gemini.'],
  ['Evidence-based remediation guidance', 'Connect recommendations to actual scan evidence.'],
] as const;

export const mission =
  'Developing advanced security technologies that help organizations identify software vulnerabilities, protect intellectual property, and maintain application integrity.';
