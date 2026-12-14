import { Open } from 'unzipper';
import type { sentinelConfig } from './config.js';
export interface ArchiveEntry {
  path: string;
  bytes: Buffer;
}
export class ScanInputError extends Error {
  constructor(public readonly code: string) {
    super(code);
  }
}
const crcTable = Uint32Array.from({ length: 256 }, (_, i) => {
  let c = i;
  for (let b = 0; b < 8; b++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
  return c >>> 0;
});

/** Read entries in memory, never materialize archive paths or symlinks on disk. */
export async function readArchive(
  input: Buffer,
  config: ReturnType<typeof sentinelConfig>,
  signal?: AbortSignal,
  options: { identity?: 'portable' | 'jvm-memory-only' } = {},
): Promise<ArchiveEntry[]> {
  if (input.length > config.maxInputBytes) throw new ScanInputError('input_size_limit');
  const result: ArchiveEntry[] = [];
  let expanded = 0,
    count = 0;
  const deadline = Date.now() + config.timeoutMs;
  const check = () => {
    signal?.throwIfAborted();
    if (Date.now() > deadline) throw new ScanInputError('archive_timeout');
  };
  async function read(bytes: Buffer, prefix: string, depth: number): Promise<void> {
    check();
    if (
      bytes.length < 4 ||
      bytes.readUInt16LE(0) !== 0x4b50 ||
      ![0x0403, 0x0605, 0x0807].includes(bytes.readUInt16LE(2))
    )
      throw new ScanInputError('invalid_archive_magic');
    let directory;
    try {
      directory = await Open.buffer(bytes);
    } catch {
      throw new ScanInputError('corrupt_archive');
    }
    count += directory.files.length;
    if (count > config.maxEntries) throw new ScanInputError('archive_entry_limit');
    const seen = new Set<string>();
    for (const entry of directory.files) {
      check();
      const name = entry.path.replace(/\\/g, '/').normalize('NFC');
      const segments = name.replace(/\/$/, '').split('/');
      if (
        !name ||
        name.length > 800 ||
        name.startsWith('/') ||
        [...name].some(
          (char) => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127 || char === ':',
        ) ||
        segments.some((x) => !x || x === '.' || x === '..')
      )
        throw new ScanInputError('unsafe_archive_path');
      // JVM class identities are case sensitive. This opt-in is only for consumers
      // that stage files under generated names, never under archive-controlled paths.
      const identity = (options.identity === 'jvm-memory-only' ? name : name.toLowerCase()).replace(
        /\/$/,
        '',
      );
      if (seen.has(identity)) throw new ScanInputError('duplicate_archive_path');
      seen.add(identity);
      const meta = entry as typeof entry & { externalFileAttributes?: number; flags?: number };
      const unixType = ((meta.externalFileAttributes ?? 0) >>> 16) & 0xf000;
      if (unixType === 0xa000 || (unixType && unixType !== 0x8000 && unixType !== 0x4000))
        throw new ScanInputError('archive_link_or_special_file');
      if ((meta.flags ?? 0) & 1) throw new ScanInputError('encrypted_archive');
      if (entry.type === 'Directory') continue;
      if (
        entry.uncompressedSize > config.maxEntryBytes ||
        expanded + entry.uncompressedSize > config.maxExpandedBytes
      )
        throw new ScanInputError('archive_expansion_limit');
      if (
        entry.uncompressedSize > 0 &&
        entry.uncompressedSize / Math.max(1, entry.compressedSize) > config.maxRatio
      )
        throw new ScanInputError('archive_ratio_limit');
      const chunks: Buffer[] = [];
      let size = 0,
        crc = 0xffffffff;
      const stream = entry.stream();
      try {
        for await (const chunk of stream) {
          check();
          const part = Buffer.from(chunk);
          size += part.length;
          expanded += part.length;
          if (size > config.maxEntryBytes || expanded > config.maxExpandedBytes)
            throw new ScanInputError('archive_expansion_limit');
          chunks.push(part);
          for (const byte of part) crc = (crc >>> 8) ^ crcTable[(crc ^ byte) & 255]!;
        }
      } catch (error) {
        stream.destroy();
        if (error instanceof ScanInputError || signal?.aborted) throw error;
        throw new ScanInputError('corrupt_archive_entry');
      }
      if (size !== entry.uncompressedSize) throw new ScanInputError('archive_size_mismatch');
      if ((crc ^ 0xffffffff) >>> 0 !== entry.crc32)
        throw new ScanInputError('archive_checksum_mismatch');
      const body = Buffer.concat(chunks, size);
      const fullPath = prefix + name;
      result.push({ path: fullPath, bytes: body });
      if (/\.(?:jar|zip)$/i.test(name)) {
        if (depth >= config.maxDepth) throw new ScanInputError('nested_depth_limit');
        await read(body, fullPath + '!/', depth + 1);
      }
    }
  }
  await read(input, '', 0);
  if (!result.length) throw new ScanInputError('empty_archive');
  return result;
}
