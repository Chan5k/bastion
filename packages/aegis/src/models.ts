import type { Node, Method } from './ir.js';

export interface Sink {
  rule: string;
  cwe: string;
  severity: 'high' | 'medium';
  arguments: number[];
}
// Deployment/JVM metadata is not a request-controlled configuration source by default.
// Custom properties remain trust boundaries. Overriding this metadata is a deployment assumption.
const runtimeMetadata = new Set([
  'user.dir',
  'user.home',
  'file.separator',
  'path.separator',
  'line.separator',
  'os.name',
  'os.arch',
  'os.version',
  'java.home',
  'java.version',
  'java.vendor',
  'java.class.path',
  'java.library.path',
  'java.io.tmpdir',
]);
function literalInput(n: Node, m: Method): string | undefined {
  const pending = [...(n.inputs[0] ?? [])],
    seen = new Set<string>(),
    values = new Set<string>();
  while (pending.length) {
    const id = pending.pop()!;
    if (seen.has(id)) continue;
    seen.add(id);
    if (seen.size > 32) return;
    const value = m.nodes.find((v) => v.id === id);
    if (!value) return;
    if (typeof value.constant === 'string') values.add(value.constant);
    else if (['ALOAD', 'ASTORE', 'CHECKCAST'].includes(value.op))
      pending.push(...value.inputs.flat());
    else return;
  }
  return values.size === 1 ? [...values][0] : undefined;
}
// Models match owners and descriptors. A method named getParameter/execute is not itself evidence.
export function source(n: Node, m: Method): string | null {
  const c = n.call;
  if (
    c?.owner === 'java/util/Properties' &&
    c.name === 'getProperty' &&
    c.descriptor.startsWith('(Ljava/lang/String;')
  )
    return 'configuration-trust-boundary';
  if (
    c?.owner === 'java/lang/System' &&
    c.name === 'getProperty' &&
    c.descriptor.startsWith('(Ljava/lang/String;')
  )
    return runtimeMetadata.has(literalInput(n, m) ?? '') ? null : 'configuration-trust-boundary';
  if (
    c?.owner === 'java/sql/ResultSet' &&
    ['getString', 'getNString', 'getObject', 'getBytes'].includes(c.name)
  )
    return 'persisted-data-trust-boundary';
  if (
    c &&
    [
      'org/bukkit/configuration/ConfigurationSection',
      'org/bukkit/configuration/MemorySection',
      'org/bukkit/configuration/file/FileConfiguration',
      'org/bukkit/configuration/file/YamlConfiguration',
    ].includes(c.owner) &&
    ['getString', 'getStringList'].includes(c.name) &&
    c.descriptor.startsWith('(Ljava/lang/String;')
  )
    return 'configuration-trust-boundary';
  if (
    c?.owner === 'java/io/BufferedReader' &&
    c.name === 'readLine' &&
    c.descriptor === '()Ljava/lang/String;'
  )
    return 'external-text-input';
  if (
    c?.owner === 'java/util/Scanner' &&
    ['next', 'nextLine'].includes(c.name) &&
    c.descriptor === '()Ljava/lang/String;'
  )
    return 'external-text-input';
  if (
    c &&
    ['javax/servlet/http/Cookie', 'jakarta/servlet/http/Cookie'].includes(c.owner) &&
    c.name === 'getValue' &&
    c.descriptor === '()Ljava/lang/String;'
  )
    return 'http-cookie';
  if (
    c?.owner === 'java/lang/System' &&
    c.name === 'getenv' &&
    c.descriptor === '(Ljava/lang/String;)Ljava/lang/String;'
  )
    return 'environment';
  if (
    c &&
    ['javax/servlet/http/HttpServletRequest', 'jakarta/servlet/http/HttpServletRequest'].includes(
      c.owner,
    ) &&
    [
      'getParameter',
      'getParameterValues',
      'getParameterMap',
      'getParameterNames',
      'getHeader',
      'getHeaderNames',
      'getHeaders',
      'getQueryString',
      'getInputStream',
      'getReader',
      'getCookies',
    ].includes(c.name)
  )
    return 'http-input';
  if (
    c &&
    [
      'org/bukkit/entity/Player',
      'org/bukkit/event/player/AsyncPlayerChatEvent',
      'org/bukkit/event/player/PlayerCommandPreprocessEvent',
    ].includes(c.owner) &&
    ['getMessage', 'getName', 'getDisplayName'].includes(c.name)
  )
    return 'player-input';
  if (n.op === 'PARAM' && n.parameter !== undefined && n.parameter >= 0) {
    if (
      m.name === 'onCommand' &&
      m.descriptor ===
        '(Lorg/bukkit/command/CommandSender;Lorg/bukkit/command/Command;Ljava/lang/String;[Ljava/lang/String;)Z' &&
      n.type === '[Ljava/lang/String;'
    )
      return 'command-arguments';
    if (
      m.name === 'onPluginMessageReceived' &&
      m.descriptor === '(Ljava/lang/String;Lorg/bukkit/entity/Player;[B)V' &&
      n.parameter === 2
    )
      return 'plugin-message';
    if (
      m.annotations.some((a) =>
        /^Lorg\/springframework\/web\/bind\/annotation\/(RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping);$/.test(
          a,
        ),
      ) &&
      n.type !== 'Lorg/springframework/ui/Model;'
    )
      return 'http-entry-parameter';
  }
  return null;
}
export function sink(n: Node): Sink | null {
  const c = n.call;
  if (!c) return null;
  if (
    (['java/sql/Statement', 'java/sql/Connection'].includes(c.owner) &&
      [
        'execute',
        'executeQuery',
        'executeUpdate',
        'executeLargeUpdate',
        'addBatch',
        'prepareStatement',
        'prepareCall',
      ].includes(c.name) &&
      c.descriptor.startsWith('(Ljava/lang/String;')) ||
    (c.owner === 'org/springframework/jdbc/core/JdbcTemplate' &&
      [
        'query',
        'queryForObject',
        'queryForRowSet',
        'queryForList',
        'queryForMap',
        'update',
        'batchUpdate',
        'execute',
      ].includes(c.name) &&
      (c.descriptor.startsWith('(Ljava/lang/String;') ||
        (c.name === 'batchUpdate' && c.descriptor.startsWith('([Ljava/lang/String;'))))
  ) {
    return { rule: 'sql-text', cwe: 'CWE-89', severity: 'high', arguments: [0] };
  }
  if (
    (c.owner === 'java/lang/Runtime' && c.name === 'exec') ||
    (c.owner === 'java/lang/ProcessBuilder' && ['<init>', 'command'].includes(c.name))
  )
    return {
      rule: 'process-input',
      cwe: 'CWE-78',
      severity: 'high',
      arguments:
        c.owner === 'java/lang/Runtime' &&
        /\[Ljava\/lang\/String;/.test(c.descriptor.slice(c.descriptor.indexOf(';') + 1))
          ? [0, 1]
          : [0],
    };
  if (
    c.owner === 'java/io/File' &&
    [
      'exists',
      'isFile',
      'isDirectory',
      'canRead',
      'canWrite',
      'delete',
      'list',
      'listFiles',
      'mkdir',
      'mkdirs',
      'createNewFile',
    ].includes(c.name)
  )
    return { rule: 'file-access', cwe: 'CWE-22', severity: 'high', arguments: [-1] };
  if (
    (['java/nio/file/Files'].includes(c.owner) &&
      [
        'readAllBytes',
        'readString',
        'write',
        'writeString',
        'newInputStream',
        'newOutputStream',
        'delete',
        'deleteIfExists',
      ].includes(c.name)) ||
    (['java/io/FileInputStream', 'java/io/FileOutputStream'].includes(c.owner) &&
      c.name === '<init>')
  )
    return { rule: 'file-access', cwe: 'CWE-22', severity: 'high', arguments: [0] };
  if (c.owner === 'java/net/URL' && ['openConnection', 'openStream'].includes(c.name))
    return { rule: 'network-destination', cwe: 'CWE-918', severity: 'high', arguments: [-1] };
  if (
    (c.owner === 'java/lang/Class' && c.name === 'forName') ||
    (c.owner === 'java/lang/ClassLoader' && ['loadClass', 'defineClass'].includes(c.name))
  )
    return { rule: 'dynamic-loading', cwe: 'CWE-470', severity: 'high', arguments: [0] };
  if (['org/bukkit/Bukkit', 'org/bukkit/Server'].includes(c.owner) && c.name === 'dispatchCommand')
    return { rule: 'server-command-input', cwe: 'CWE-78', severity: 'high', arguments: [1] };
  return null;
}
export function argument(n: Node, ordinal: number): string[] {
  if (!n.call) return [];
  return n.inputs[ordinal + (['static', 'dynamic'].includes(n.call.dispatch) ? 0 : 1)] ?? [];
}
export function permission(n: Node): boolean {
  return (
    !!n.call &&
    [
      'org/bukkit/command/CommandSender',
      'org/bukkit/permissions/Permissible',
      'org/bukkit/entity/Player',
    ].includes(n.call.owner) &&
    n.call.name === 'hasPermission' &&
    n.call.descriptor === '(Ljava/lang/String;)Z'
  );
}
export function privileged(n: Node): boolean {
  return (
    !!n.call &&
    ((['org/bukkit/Bukkit', 'org/bukkit/Server'].includes(n.call.owner) &&
      ['dispatchCommand', 'shutdown'].includes(n.call.name)) ||
      (['org/bukkit/entity/Player', 'org/bukkit/permissions/ServerOperator'].includes(
        n.call.owner,
      ) &&
        n.call.name === 'setOp'))
  );
}
export function transfer(n: Node, cwe: string): 'propagate' | 'sanitized' | 'unknown' {
  const c = n.call;
  if (!c) return 'propagate';
  // Numeric parsing constrains SQL syntax only. It is not a universal sanitizer.
  if (
    cwe === 'CWE-89' &&
    ((c.owner === 'java/lang/Integer' &&
      c.name === 'parseInt' &&
      c.descriptor === '(Ljava/lang/String;)I') ||
      (c.owner === 'java/lang/Long' &&
        c.name === 'parseLong' &&
        c.descriptor === '(Ljava/lang/String;)J'))
  )
    return 'sanitized';
  if (c.dispatch === 'dynamic' && n.bootstrap?.startsWith('java/lang/invoke/StringConcatFactory.'))
    return 'propagate';
  if (
    [
      'java/lang/String',
      'java/lang/StringBuilder',
      'java/lang/StringBuffer',
      'java/nio/file/Path',
      'java/nio/file/Paths',
    ].includes(c.owner) &&
    [
      'valueOf',
      'toString',
      'concat',
      'join',
      'append',
      'format',
      'get',
      'of',
      'resolve',
      'normalize',
      'toAbsolutePath',
      '<init>',
      'substring',
      'replace',
    ].includes(c.name)
  )
    return 'propagate';
  return 'unknown';
}
