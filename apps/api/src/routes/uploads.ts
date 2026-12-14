import type { RouteRegistrar } from '../lib/route-registrar.js';
import type { FastifyRequest } from 'fastify';
import { createHash, randomUUID } from 'node:crypto';
import { z } from 'zod';
import { Open } from 'unzipper';
import { AppError, notFound } from '@bastion/shared';
import { analyzeProject, type FileEntry } from '@bastion/android-analyzer';
import { analyzePluginEntries, type JarEntry } from '@bastion/minecraft-analyzer';
import { query } from '@bastion/database';
import { getStorage } from '@bastion/storage';
import { loadProject, projectScopeId, requirePermission } from '../lib/context.js';
import { audit } from '../lib/audit.js';

const UPLOAD_TTL_HOURS = 24;
// Archive extraction is intentionally much tighter than the upload limit: these
// bounds cap CPU/memory amplification from hostile compressed archives.
export const MAX_ARCHIVE_ENTRIES = 20_000;
export const MAX_ARCHIVE_ENTRY_BYTES = 32 * 1024 ** 2;
export const MAX_ARCHIVE_DECOMPRESSED_BYTES = 512 * 1024 ** 2;

type UploadKind = 'zip' | 'apk' | 'aab' | 'jar' | 'aar';
const KIND_BY_EXT: Record<string, UploadKind> = {
  zip: 'zip',
  apk: 'apk',
  aab: 'aab',
  jar: 'jar',
  aar: 'aar',
};

export const CreateUpload = z.object({
  projectId: z.string().uuid(),
  filename: z.string().min(1).max(260),
  sizeBytes: z.number().int().positive(),
});

export async function uploadRoutes(app: RouteRegistrar): Promise<void> {
  const verifyLimit = Number(process.env.API_UPLOAD_VERIFY_CONCURRENCY ?? 2);
  let activeVerifications = 0;
  /**
   * Step 1: create an upload record and return a presigned PUT URL. The browser
   * uploads the file directly to private object storage — the API never proxies
   * bytes and never exposes storage credentials.
   */
  app.post('/uploads', async (req, reply) => {
    const ctx = req.auth!;
    const customerApi = req.routeOptions.config.customerApi;
    requirePermission(ctx, 'project:write');
    const input = CreateUpload.parse(req.body);
    const project = await loadProject(ctx, input.projectId);
    if (!project) throw notFound('Project');
    if (customerApi && (project.archived_at || project.deleted_at)) {
      throw new AppError('conflict', 'Restore the project before uploading an artifact.');
    }
    if (!validUploadFilename(input.filename)) {
      throw new AppError('validation_failed', 'Use a plain filename without directory separators.');
    }

    const ext = input.filename.split('.').pop()?.toLowerCase() ?? '';
    const kind = KIND_BY_EXT[ext];
    if (!kind) {
      throw new AppError('unsupported_artifact', `Unsupported file type ".${ext}".`, {
        suggestion: 'Upload a .zip Android project, an .apk, an .aab, or a .jar/.aar library.',
      });
    }
    const max = uploadMaxBytes();
    if (input.sizeBytes > max) {
      throw uploadTooLarge(max);
    }

    const storage = getStorage();
    const uploadId = randomUUID();
    const key = storage.uploadKey(ctx.organizationId, input.projectId, uploadId, input.filename);
    const presigned = await storage.presignUpload('uploads', key, contentTypeFor(kind),
      customerApi ? input.sizeBytes : undefined);
    await query(
      `INSERT INTO uploads(id,organization_id,project_id,filename,kind,size_bytes,storage_key,status,expires_at,created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,'pending',$8,$9)`,
      [
        uploadId,
        ctx.organizationId,
        input.projectId,
        input.filename,
        kind,
        input.sizeBytes,
        key,
        new Date(Date.now() + UPLOAD_TTL_HOURS * 3_600_000).toISOString(),
        ctx.userId,
      ],
    );
    await audit(ctx, 'upload.created', `started upload ${input.filename}`, {
      type: 'upload',
      id: uploadId,
    });
    return reply.status(201).send({
      uploadId,
      upload: customerApi
        ? { url: presigned.url, expiresIn: presigned.expiresIn, contentType: contentTypeFor(kind), sizeBytes: input.sizeBytes }
        : presigned,
    });
  });

  /**
   * Step 2: mark upload complete (checksum optional) and run static analysis.
   * We fetch the object from storage, extract a bounded set of Gradle/manifest
   * files, and run the analyzer. Analysis never executes any project code.
   */
  const completeUpload = async (req: FastifyRequest) => {
    const ctx = req.auth!;
    const customerApi = req.routeOptions.config.customerApi;
    requirePermission(ctx, 'project:write');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const body = z
      .object({ sha256: z.string().regex(/^[a-fA-F0-9]{64}$/).optional() })
      .parse(req.body ?? {});

    const { rows } = await query(
      `SELECT * FROM uploads WHERE id=$1 AND organization_id=$2 AND ($3::uuid IS NULL OR project_id=$3)`,
      [id, ctx.organizationId, projectScopeId(ctx)],
    );
    const upload = rows[0];
    if (!upload) throw notFound('Upload');
    if (customerApi && upload.status === 'completed' &&
        (!body.sha256 || body.sha256.toLowerCase() === upload.sha256)) {
      return { uploadId: id, analysis: upload.analysis };
    }
    if (upload.status !== 'pending' && upload.status !== 'uploading') {
      throw new AppError('conflict', `Upload is already ${upload.status}.`, {
        suggestion: 'Create a new upload instead of replacing committed input bytes.',
      });
    }

    const storage = getStorage();
    if (customerApi && new Date(upload.expires_at).getTime() <= Date.now()) {
      throw new AppError('conflict', 'This upload has expired.');
    }
    const head = await storage.head('uploads', upload.storage_key, AbortSignal.timeout(10_000))
      .catch((cause) => { throw new AppError('storage_error', 'Could not read upload metadata.', { cause }); });
    if (!head) {
      throw new AppError('upload_rejected', 'Uploaded object was not found in storage.', {
        suggestion: 'Retry the upload; the presigned URL may have expired before completion.',
      });
    }
    const max = uploadMaxBytes();
    if (head.size > max) {
      // Persist the authoritative size and make the failed terminal state visible
      // instead of leaving a rejected object looking uploadable/pending forever.
      await failUpload(id, head.size);
      throw uploadTooLarge(max);
    }
    if (customerApi && head.size !== Number(upload.size_bytes)) {
      throw new AppError('upload_rejected', 'Upload size differs from the declared size.');
    }

    // Read the committed object once, calculate the authoritative digest, and
    // analyze those exact bytes. The worker later verifies this digest again
    // before extraction, closing the presigned-PUT replacement window.
    const buffer = await storage.getObject('uploads', upload.storage_key, max, AbortSignal.timeout(60_000))
      .catch((cause: { code?: string }) => {
        if (cause.code === 'object_too_large') throw uploadTooLarge(max);
        throw new AppError('storage_error', 'Could not read the uploaded object.', { cause });
      });
    if (buffer.length !== head.size) {
      throw new AppError('upload_rejected', 'Uploaded object changed while it was being committed.', {
        suggestion: 'Create a new upload and retry.',
      });
    }
    const authoritativeSha256 = createHash('sha256').update(buffer).digest('hex');
    if (body.sha256 && body.sha256.toLowerCase() !== authoritativeSha256) {
      await failUpload(id, head.size);
      throw new AppError('upload_rejected', 'Uploaded object checksum does not match.', {
        suggestion: 'Create a new upload and retry the transfer.',
      });
    }

    let analysis = null;
    try {
      analysis = await analyzeUpload(upload.kind, buffer, customerApi);
    } catch (err) {
      if (customerApi && ['jar', 'zip', 'aar'].includes(upload.kind)) {
        await failUpload(id, head.size);
        if (err instanceof AppError) throw err;
        throw new AppError('upload_rejected', 'The uploaded archive is invalid or could not be analyzed.');
      }
      if (err instanceof AppError) throw err;
      req.log.warn({ err }, 'analysis failed');
    }

    let committedKey = upload.storage_key;
    if (customerApi) {
      // The presigned PUT can remain valid after completion. Publish the
      // verified bytes at a server-only key that the client cannot overwrite.
      committedKey = `org/${ctx.organizationId}/project/${upload.project_id}/committed/${id}/${authoritativeSha256}`;
      await storage.putObject('uploads', committedKey, buffer, contentTypeFor(upload.kind), AbortSignal.timeout(60_000))
        .catch((cause) => { throw new AppError('storage_error', 'Could not commit the uploaded object.', { cause }); });
    }
    const updated = await query(
      `UPDATE uploads SET status='completed', sha256=$1, size_bytes=$2, analysis=$3, storage_key=$5
        WHERE id=$4 AND status IN ('pending','uploading')`,
      [authoritativeSha256, head.size, analysis ? JSON.stringify(analysis) : null, id, committedKey],
    );
    if (!updated.rowCount) throw new AppError('conflict', 'Upload state changed. Retrieve its latest status.');
    await audit(ctx, 'upload.completed', `completed upload ${upload.filename}`, {
      type: 'upload',
      id,
    });
    return { uploadId: id, analysis };
  };
  app.post('/uploads/:id/complete', async (req, reply) => {
    if (!req.routeOptions.config.customerApi) return completeUpload(req);
    if (activeVerifications >= verifyLimit) {
      reply.header('retry-after', '2');
      throw new AppError('rate_limited', 'The service is verifying other uploads. Retry shortly.');
    }
    activeVerifications++;
    try {
      return await completeUpload(req);
    } finally {
      activeVerifications--;
    }
  });

  app.get('/uploads/:id', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'project:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { rows } = await query(
      `SELECT * FROM uploads WHERE id=$1 AND organization_id=$2 AND ($3::uuid IS NULL OR project_id=$3)`,
      [id, ctx.organizationId, projectScopeId(ctx)],
    );
    if (!rows[0]) throw notFound('Upload');
    const upload = rows[0];
    if (req.routeOptions.config.customerApi) delete upload.storage_key;
    return { upload };
  });

  app.get('/uploads', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'project:read');
    const q = z.object({
      projectId: z.string().uuid().optional(),
      limit: z.coerce.number().int().min(1).max(100).default(50),
      offset: z.coerce.number().int().min(0).max(100_000).default(0),
    }).parse(req.query);
    const { rows } = await query(
      `SELECT id,project_id,filename,kind,sha256,size_bytes,status,created_at,expires_at
        FROM uploads WHERE organization_id=$1 AND ($2::uuid IS NULL OR project_id=$2)
          AND ($3::uuid IS NULL OR project_id=$3) ORDER BY created_at DESC,id DESC LIMIT $4 OFFSET $5`,
      [ctx.organizationId, projectScopeId(ctx), q.projectId ?? null, q.limit, q.offset],
    );
    return { uploads: rows };
  });

  app.get('/uploads/:id/download', async (req) => {
    const ctx = req.auth!;
    requirePermission(ctx, 'project:read');
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { rows: [upload] } = await query(
      `SELECT storage_key,filename,sha256 FROM uploads WHERE id=$1 AND organization_id=$2
        AND ($3::uuid IS NULL OR project_id=$3) AND status='completed'`,
      [id, ctx.organizationId, projectScopeId(ctx)],
    );
    if (!upload) throw notFound('Completed upload');
    const storage = getStorage();
    const head = await storage.head('uploads', upload.storage_key, AbortSignal.timeout(10_000))
      .catch((cause) => { throw new AppError('storage_error', 'Could not read upload metadata.', { cause }); });
    if (!head) throw notFound('Stored upload');
    const url = await storage.presignDownload('uploads', upload.storage_key, upload.filename);
    await audit(ctx, 'artifact.downloaded', 'Downloaded an original upload', { type: 'upload', id });
    return { url, filename: upload.filename, sha256: upload.sha256 };
  });
}

function failUpload(id: string, size: number) {
  return query(`UPDATE uploads SET status='failed',size_bytes=$1 WHERE id=$2 AND status IN ('pending','uploading')`,
    [size, id]);
}

function validUploadFilename(name: string) {
  return !/[/\\:\p{Cc}]/u.test(name) &&
    !/^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(name.trim());
}

function contentTypeFor(kind: string): string {
  return kind === 'zip' ? 'application/zip' : 'application/octet-stream';
}

function uploadMaxBytes(): number {
  return Number(process.env.UPLOAD_MAX_BYTES ?? 256 * 1024 ** 2);
}

function uploadTooLarge(max: number): AppError {
  return new AppError('upload_rejected', 'File exceeds the maximum upload size.', {
    suggestion: `Maximum allowed is ${(max / 1024 ** 3).toFixed(1)} GB.`,
    details: { maxBytes: max },
  });
}

export function enforceExtractionLimits(
  entryCount: number,
  decompressedBytes: number,
  nextEntryBytes: number,
): void {
  if (entryCount > MAX_ARCHIVE_ENTRIES) {
    throw new AppError('upload_rejected', 'Archive contains too many entries.', {
      suggestion: `Use an archive with at most ${MAX_ARCHIVE_ENTRIES} entries.`,
      details: { maxEntries: MAX_ARCHIVE_ENTRIES },
    });
  }
  if (nextEntryBytes > MAX_ARCHIVE_ENTRY_BYTES) {
    throw new AppError('upload_rejected', 'An archive entry exceeds the extraction size limit.', {
      suggestion: `Keep every archive entry at or below ${MAX_ARCHIVE_ENTRY_BYTES} bytes.`,
      details: { maxEntryBytes: MAX_ARCHIVE_ENTRY_BYTES },
    });
  }
  if (decompressedBytes + nextEntryBytes > MAX_ARCHIVE_DECOMPRESSED_BYTES) {
    throw new AppError('upload_rejected', 'Archive exceeds the total extraction size limit.', {
      suggestion: `Keep extracted content at or below ${MAX_ARCHIVE_DECOMPRESSED_BYTES} bytes.`,
      details: { maxDecompressedBytes: MAX_ARCHIVE_DECOMPRESSED_BYTES },
    });
  }
}

type ArchiveFile = Awaited<ReturnType<typeof Open.buffer>>['files'][number];

async function readArchiveEntry(file: ArchiveFile, consumedBytes: number): Promise<Buffer> {
  // The central-directory size lets us reject before decompression in the normal
  // case. Streaming checks enforce the same bounds if metadata is malformed.
  enforceExtractionLimits(0, consumedBytes, file.uncompressedSize ?? 0);
  const chunks: Buffer[] = [];
  let entryBytes = 0;
  const stream = file.stream();
  try {
    for await (const chunk of stream) {
      const bytes = Buffer.from(chunk as Uint8Array);
      entryBytes += bytes.length;
      enforceExtractionLimits(0, consumedBytes, entryBytes);
      chunks.push(bytes);
    }
  } catch (err) {
    stream.destroy();
    throw err;
  }
  return Buffer.concat(chunks, entryBytes);
}

/** Extract only files the analyzer needs, from the uploaded zip or jar, then analyze. */
async function analyzeUpload(kind: UploadKind, buffer: Buffer, strict = false) {
  const archive = strict && (kind === 'jar' || kind === 'zip' || kind === 'aar')
    ? await checkedArchive(buffer)
    : undefined;
  if (kind === 'jar') {
    const directory = archive ?? await Open.buffer(buffer);
    enforceExtractionLimits(directory.files.length, 0, 0);
    const jarEntries: JarEntry[] = [];
    let decompressedBytes = 0;
    for (const file of directory.files) {
      if (file.type !== 'File') continue;
      const data = await readArchiveEntry(file, decompressedBytes);
      decompressedBytes += data.length;
      jarEntries.push({ path: file.path, data });
    }
    const mcAnalysis = analyzePluginEntries(jarEntries);
    const baseAnalysis = await analyzeProject([
      { path: `app.${kind}`, size: buffer.length, read: async () => '' },
    ]);
    return {
      ...baseAnalysis,
      ...(strict ? { compatibility: {
        classMajorVersion: mcAnalysis.classMajorVersion,
        javaVersion: mcAnalysis.javaVersion,
        detectedMinecraftVersion: mcAnalysis.detectedMinecraftVersion,
        declaredApiVersion: mcAnalysis.descriptor?.apiVersion ?? null,
        requiredDependencies: mcAnalysis.descriptor?.depend ?? [],
        optionalDependencies: mcAnalysis.descriptor?.softDepend ?? [],
        warnings: mcAnalysis.warnings,
      } } : {}),
      minecraftPlugin: mcAnalysis.isPlugin
        ? {
            isPlugin: true,
            platform: mcAnalysis.platform,
            name: mcAnalysis.descriptor?.name ?? null,
            version: mcAnalysis.descriptor?.version ?? null,
            main: mcAnalysis.descriptor?.main ?? null,
            classCount: mcAnalysis.classCount,
            vmAnalysis: mcAnalysis.vmAnalysis ?? null,
          }
        : null,
    };
  }

  if (kind !== 'zip') {
    // Binary artifacts: analyze from filename metadata only.
    return analyzeProject([{ path: `app.${kind}`, size: 0, read: async () => '' }]);
  }
  const directory = archive ?? await Open.buffer(buffer);
  enforceExtractionLimits(directory.files.length, 0, 0);
  const WANTED =
    /(^|\/)(settings\.gradle(\.kts)?|build\.gradle(\.kts)?|gradle\.properties|libs\.versions\.toml|gradle-wrapper\.properties|AndroidManifest\.xml)$|\.(kt|java)$/;
  const entries: FileEntry[] = [];
  let decompressedBytes = 0;
  for (const file of directory.files) {
    if (file.type !== 'File') continue;
    const path = file.path.replace(/\\/g, '/');
    const wanted = WANTED.test(path);
    let contents = '';
    if (wanted) {
      const data = await readArchiveEntry(file, decompressedBytes);
      decompressedBytes += data.length;
      contents = data.toString('utf8');
    }
    entries.push({
      path,
      size: file.uncompressedSize ?? 0,
      read: async () => contents,
    });
  }
  return analyzeProject(entries);
}

async function checkedArchive(buffer: Buffer) {
  const archive = await Open.buffer(buffer);
  enforceExtractionLimits(archive.files.length, 0, 0);
  const seen = new Set<string>();
  let announcedBytes = 0;
  for (const file of archive.files) {
    const metadata = file as ArchiveFile & {
      flags: number; compressionMethod: number; externalFileAttributes: number;
    };
    const fileType = (metadata.externalFileAttributes >>> 16) & 0o170000;
    if ((metadata.flags & 1) || ![0, 8].includes(metadata.compressionMethod) ||
        ![0, 0o100000, 0o040000].includes(fileType)) {
      throw new AppError('upload_rejected', 'Archive contains encryption, a special entry, or unsupported compression.');
    }
    const path = file.path.replace(/\/$/, '');
    const segments = path.split('/');
    if (segments.some((segment) => !segment || segment === '.' || segment === '..' ||
        !validUploadFilename(segment) || /[. ]$/.test(segment))) {
      throw new AppError('upload_rejected', 'Archive contains an unsafe entry path.');
    }
    const key = path.normalize('NFC').toLowerCase();
    if (seen.has(key)) throw new AppError('upload_rejected', 'Archive contains duplicate entry paths.');
    seen.add(key);
    const size = file.uncompressedSize ?? 0;
    enforceExtractionLimits(0, announcedBytes, size);
    announcedBytes += size;
    if (size > 1024 ** 2 && size > Math.max(1, file.compressedSize ?? 0) * 200) {
      throw new AppError('upload_rejected', 'Archive entry exceeds the compression ratio limit.');
    }
  }
  return archive;
}
