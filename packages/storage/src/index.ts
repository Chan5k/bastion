import {
  DeleteObjectCommand,
  GetObjectCommand,
  HeadBucketCommand,
  HeadObjectCommand,
  PutObjectCommand,
  S3Client,
} from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import { Readable } from 'node:stream';

/**
 * S3-compatible object storage (MinIO in dev, S3/R2/GCS in prod).
 *
 * Rules embodied here:
 *  - Buckets are private. Browsers never receive raw credentials.
 *  - Uploads and downloads use short-lived signed URLs.
 *  - Object keys are namespaced by organization so nothing crosses tenants.
 */

export interface StorageConfig {
  endpoint: string;
  publicEndpoint?: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  forcePathStyle: boolean;
  uploadsBucket: string;
  artifactsBucket: string;
  signedUrlTtl: number;
}

export function storageConfigFromEnv(): StorageConfig {
  return {
    endpoint: process.env.S3_ENDPOINT ?? 'http://localhost:9000',
    publicEndpoint: process.env.S3_PUBLIC_ENDPOINT || undefined,
    region: process.env.S3_REGION ?? 'us-east-1',
    accessKeyId: process.env.S3_ACCESS_KEY_ID ?? 'bastion',
    secretAccessKey: process.env.S3_SECRET_ACCESS_KEY ?? '',
    forcePathStyle: (process.env.S3_FORCE_PATH_STYLE ?? 'true') === 'true',
    uploadsBucket: process.env.S3_BUCKET_UPLOADS ?? 'bastion-uploads',
    artifactsBucket: process.env.S3_BUCKET_ARTIFACTS ?? 'bastion-artifacts',
    signedUrlTtl: Number(process.env.S3_SIGNED_URL_TTL ?? 300),
  };
}

export class Storage {
  private readonly s3: S3Client;
  private readonly publicS3: S3Client;
  constructor(private readonly cfg: StorageConfig) {
    const options = {
      region: cfg.region,
      forcePathStyle: cfg.forcePathStyle,
      credentials: { accessKeyId: cfg.accessKeyId, secretAccessKey: cfg.secretAccessKey },
    };
    this.s3 = new S3Client({ ...options, endpoint: cfg.endpoint });
    this.publicS3 = cfg.publicEndpoint
      ? new S3Client({ ...options, endpoint: cfg.publicEndpoint })
      : this.s3;
  }

  /** Namespaced upload key: uploads are temporary and lifecycle-expired. */
  uploadKey(orgId: string, projectId: string, uploadId: string, filename: string): string {
    return `org/${orgId}/project/${projectId}/uploads/${uploadId}/${sanitize(filename)}`;
  }

  artifactKey(orgId: string, buildId: string, filename: string): string {
    return `org/${orgId}/builds/${buildId}/${sanitize(filename)}`;
  }

  /** Presigned PUT so the browser uploads directly to storage, never via the API. */
  async presignUpload(bucket: 'uploads' | 'artifacts', key: string, contentType?: string, size?: number) {
    const cmd = new PutObjectCommand({
      Bucket: this.bucket(bucket),
      Key: key,
      ContentType: contentType,
      ContentLength: size,
    });
    const url = await getSignedUrl(this.publicS3, cmd, {
      expiresIn: this.cfg.signedUrlTtl,
      ...(size === undefined ? {} : { signableHeaders: new Set(['content-length', 'content-type']) }),
    });
    return { url, key, expiresIn: this.cfg.signedUrlTtl };
  }

  async presignDownload(
    bucket: 'uploads' | 'artifacts', key: string, downloadName?: string, audience: 'public' | 'internal' = 'public',
  ) {
    const cmd = new GetObjectCommand({
      Bucket: this.bucket(bucket),
      Key: key,
      ResponseContentDisposition: downloadName
        ? `attachment; filename="${sanitize(downloadName)}"`
        : undefined,
    });
    return getSignedUrl(audience === 'internal' ? this.s3 : this.publicS3, cmd, {
      expiresIn: this.cfg.signedUrlTtl,
    });
  }

  async checkBuckets(signal: AbortSignal): Promise<void> {
    await Promise.all((['uploads', 'artifacts'] as const).map((bucket) =>
      this.s3.send(new HeadBucketCommand({ Bucket: this.bucket(bucket) }),
        { abortSignal: signal }),
    ));
  }

  async putObject(
    bucket: 'uploads' | 'artifacts',
    key: string,
    body: Buffer | Uint8Array,
    contentType?: string,
    signal?: AbortSignal,
  ) {
    await this.s3.send(
      new PutObjectCommand({
        Bucket: this.bucket(bucket),
        Key: key,
        Body: body,
        ContentType: contentType,
      }),
      signal ? { abortSignal: signal } : undefined,
    );
  }

  async getObject(
    bucket: 'uploads' | 'artifacts',
    key: string,
    maxBytes = Number.POSITIVE_INFINITY,
    signal?: AbortSignal,
  ): Promise<Buffer> {
    const res = await this.s3.send(
      new GetObjectCommand({ Bucket: this.bucket(bucket), Key: key }),
      signal ? { abortSignal: signal } : undefined,
    );
    const stream = res.Body as Readable;
    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of stream) {
      const bytes = Buffer.from(chunk);
      total += bytes.length;
      if (total > maxBytes) {
        stream.destroy();
        throw Object.assign(new Error('Object exceeds the configured read limit.'), {
          code: 'object_too_large',
        });
      }
      chunks.push(bytes);
    }
    return Buffer.concat(chunks, total);
  }

  async head(bucket: 'uploads' | 'artifacts', key: string, signal?: AbortSignal): Promise<{ size: number } | null> {
    try {
      const res = await this.s3.send(
        new HeadObjectCommand({ Bucket: this.bucket(bucket), Key: key }),
        signal ? { abortSignal: signal } : undefined,
      );
      return { size: res.ContentLength ?? 0 };
    } catch (err) {
      if ((err as { $metadata?: { httpStatusCode?: number } }).$metadata?.httpStatusCode === 404) {
        return null;
      }
      throw err;
    }
  }

  async delete(bucket: 'uploads' | 'artifacts', key: string): Promise<void> {
    await this.s3.send(new DeleteObjectCommand({ Bucket: this.bucket(bucket), Key: key }));
  }

  private bucket(b: 'uploads' | 'artifacts'): string {
    return b === 'uploads' ? this.cfg.uploadsBucket : this.cfg.artifactsBucket;
  }
}

function sanitize(name: string): string {
  return name.replace(/[^\w.\-/]+/g, '_').replace(/\.\.+/g, '_');
}

let singleton: Storage | null = null;
export function getStorage(): Storage {
  if (!singleton) singleton = new Storage(storageConfigFromEnv());
  return singleton;
}

let sentinelSingleton: Storage | null = null;
/** Product-specific bucket policy keeps Sentinel retention independent of Protect uploads. */
export function getSentinelStorage(): Storage {
  if (!sentinelSingleton) {
    const config = storageConfigFromEnv();
    sentinelSingleton = new Storage({
      ...config,
      uploadsBucket: process.env.SENTINEL_BUCKET_INPUTS ?? 'bastion-sentinel-inputs',
      artifactsBucket: process.env.SENTINEL_BUCKET_REPORTS ?? 'bastion-sentinel-reports',
    });
  }
  return sentinelSingleton;
}
