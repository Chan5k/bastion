import { z } from 'zod';
import { zodToJsonSchema } from 'zod-to-json-schema';
import { ArtifactKind, BUILD_STATUSES, ProtectionConfig, type Permission } from '@bastion/shared';
import { Finding, InputKind, Report, Severity } from '@bastion/sentinel';
import { CUSTOMER_SCOPES } from './key-scopes.js';
import { CustomerBuildRequest } from './protection-rules.js';

export const CUSTOMER_PREFIX = '/api/v1';
type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
type Access = Permission | 'public' | 'bearer' | 'session';
type Schema = Record<string, unknown>;
type Parameter = {
  name: string;
  in: 'path' | 'query' | 'header';
  schema: Schema;
  required?: boolean;
};
type Operation = {
  method: Method;
  source: string;
  path: string;
  summary: string;
  access: Access;
  response: Schema;
  status?: number;
  body?: Record<string, { schema: Schema }>;
  params?: Parameter[];
  other?: Record<string, unknown>;
  contentType?: string;
};
type Options = Partial<Omit<Operation, 'method' | 'source' | 'summary' | 'access' | 'response'>>;

function json(schema: z.ZodTypeAny): Schema {
  const { $schema, ...rest } = zodToJsonSchema(schema, {
    target: 'jsonSchema2019-09',
    $refStrategy: 'none',
  });
  return rest;
}
const string = { type: 'string' };
const time = { type: 'string', format: 'date-time' };
const uuid = { type: 'string', format: 'uuid' };
const count = { type: 'integer', minimum: 0 };
const bool = { type: 'boolean' };
const nullable = (value: Schema) => ({ anyOf: [value, { type: 'null' }] });
const array = (items: Schema) => ({ type: 'array', items });
const record = (
  properties: Record<string, Schema>,
  required = Object.keys(properties),
): Schema => ({ type: 'object', properties, required, additionalProperties: true });
const ref = (name: string) => ({ $ref: `#/components/schemas/${name}` });
const shape = (name: string, value: Schema) => record({ [name]: value });
const items = (name: string, value: Schema) => shape(name, array(value));
const enumeration = (...values: string[]) => ({ type: 'string', enum: values });
const ok = shape('ok', { const: true });
const data = { type: 'object', additionalProperties: true };
const content = (schema: Schema) => ({ 'application/json': { schema } });
const body = (schema: z.ZodTypeAny) => content(json(schema));
const q = (name: string, schema: Schema, required = false): Parameter => ({
  name,
  in: 'query',
  schema,
  required,
});
const h = (name: string, schema: Schema): Parameter => ({ name, in: 'header', schema });
const page = [
  q('limit', { type: 'integer', minimum: 1, maximum: 100, default: 50 }),
  q('offset', { type: 'integer', minimum: 0, maximum: 100000, default: 0 }),
];
const byProject = q('projectId', uuid);
const idempotency = h('Idempotency-Key', uuid);

const filename = z.string().min(1).max(260);
const projectName = z.string().min(1).max(120);
const packageName = z.string().max(200).optional();
const keyBody = z.object({
  name: projectName,
  description: z.string().max(500).nullish(),
  projectId: z.string().uuid().nullish(),
  scopes: z.array(z.enum(CUSTOMER_SCOPES)).min(1).max(CUSTOMER_SCOPES.length),
  expiresAt: z.string().datetime({ offset: true }).nullish(),
});
const findingStatus = enumeration('open', 'accepted', 'resolved', 'false_positive');

const schemas = {
  Error: record({
    error: record(
      {
        code: string,
        message: string,
        suggestion: string,
        details: data,
        requestId: string,
        correlationId: string,
      },
      ['code', 'message', 'requestId', 'correlationId'],
    ),
  }),
  Key: record({
    id: uuid,
    name: string,
    description: nullable(string),
    prefix: string,
    project_id: nullable(uuid),
    scopes: array(string),
    expires_at: nullable(time),
    last_used_at: nullable(time),
    revoked_at: nullable(time),
    created_at: time,
  }),
  CreatedKey: record({ apiKey: ref('Key'), secret: { type: 'string', pattern: '^bpk_live_' } }),
  Project: record({
    id: uuid,
    name: string,
    package_name: nullable(string),
    default_profile_id: nullable(uuid),
    created_at: time,
    updated_at: time,
    archived_at: nullable(time),
    deleted_at: nullable(time),
  }),
  ProtectionConfig: json(ProtectionConfig),
  Profile: record({
    id: uuid,
    project_id: uuid,
    name: string,
    env: enumeration('development', 'staging', 'production'),
    version: count,
    config: ref('ProtectionConfig'),
    created_at: time,
    updated_at: time,
  }),
  Upload: record({
    id: uuid,
    project_id: uuid,
    filename: string,
    kind: enumeration('zip', 'apk', 'aab', 'jar', 'aar'),
    sha256: nullable(string),
    size_bytes: string,
    status: enumeration('pending', 'uploading', 'completed', 'failed', 'expired'),
    created_at: time,
    expires_at: time,
  }),
  Build: record(
    {
      id: uuid,
      project_id: uuid,
      build_number: count,
      status: enumeration(...BUILD_STATUSES),
      stage: string,
      upload_id: nullable(uuid),
      profile_id: nullable(uuid),
      license_id: nullable(uuid),
      error_code: nullable(string),
      created_at: time,
      started_at: nullable(time),
      finished_at: nullable(time),
    },
    ['id', 'project_id', 'build_number', 'status', 'stage', 'created_at'],
  ),
  Artifact: record({
    id: uuid,
    kind: json(ArtifactKind),
    filename: string,
    size_bytes: string,
    sha256: string,
    sensitive: bool,
    created_at: time,
  }),
  ProtectReport: record(
    {
      buildNumber: count,
      version: nullable(string),
      enabledTransformations: array(string),
      configuredNotApplied: array(string),
      unloadedTechniques: array(record({ transform: string, reason: string })),
      metrics: {
        type: 'object',
        additionalProperties: { type: ['number', 'string', 'boolean', 'null'] },
      },
      warnings: array(
        record({
          code: string,
          severity: enumeration('info', 'warning', 'error'),
          message: string,
        }),
      ),
      toolVersions: { type: 'object', additionalProperties: string },
      generatedAt: time,
    },
    ['buildNumber', 'enabledTransformations', 'metrics', 'warnings', 'toolVersions', 'generatedAt'],
  ),
  ProtectSecurityReport: record({
    score: record({
      value: count,
      band: enumeration('minimal', 'moderate', 'strong', 'high'),
      dimensions: array(data),
      notEvaluated: array(string),
    }),
    layers: array(
      record({
        id: string,
        label: string,
        applied: bool,
        evaluated: bool,
        coverage: nullable({ type: 'number' }),
        metrics: data,
      }),
    ),
  }),
  SentinelReport: json(Report),
  SentinelFinding: record(
    {
      ...(json(Finding).properties as Record<string, Schema>),
      id: uuid,
      findingKey: string,
      status: findingStatus,
    },
    [...new Set([...(json(Finding).required as string[]), 'id', 'findingKey', 'status'])],
  ),
  SentinelProject: record({ id: uuid, name: string, organization_id: uuid, created_at: time }),
  SentinelScan: record({
    id: uuid,
    project_id: uuid,
    filename: string,
    input_kind: json(InputKind),
    sha256: string,
    size_bytes: string,
    status: enumeration(
      'uploading',
      'queued',
      'running',
      'succeeded',
      'partial',
      'failed',
      'cancelled',
      'deleting',
      'deleted',
    ),
    stage: string,
    stages: array(data),
    error_code: nullable(string),
    created_at: time,
    started_at: nullable(time),
    finished_at: nullable(time),
    expires_at: time,
  }),
  License: record({
    id: uuid,
    project_id: uuid,
    license_key: string,
    name: nullable(string),
    status: enumeration('active', 'suspended', 'revoked', 'expired'),
    expires_at: nullable(time),
    grace_period_seconds: count,
    created_at: time,
  }),
};

export const customerOperations: Operation[] = [];
function operation(
  method: Method,
  source: string,
  access: Access,
  summary: string,
  response: Schema,
  options: Options = {},
) {
  customerOperations.push({ method, source, path: source, access, summary, response, ...options });
}

operation(
  'GET',
  '/health',
  'public',
  'Check API liveness',
  record({ status: { const: 'ok' }, version: { const: 'v1' } }),
);
operation(
  'GET',
  '/ready',
  'public',
  'Check API database and object storage readiness',
  shape('status', { const: 'ready' }),
);
operation('GET', '/openapi.json', 'public', 'Get the OpenAPI specification', data);
operation(
  'GET',
  '/capabilities',
  'bearer',
  'Discover API settings and input limits',
  record({
    version: { const: 'v1' },
    scopes: array(enumeration(...CUSTOMER_SCOPES)),
    protect: record({
      uploadKinds: array(string),
      buildInputKinds: array(string),
      maxUploadBytes: count,
      buildStages: array(string),
      buildStatuses: array(string),
      minecraftPlatforms: array(string),
    }),
    sentinel: record({
      enabled: bool,
      aiEnabled: bool,
      maxInputBytes: count,
      reportFormats: array(string),
    }),
  }),
);
operation(
  'GET',
  '/apikeys',
  'session',
  'List redacted organization credentials',
  record({
    apiKeys: array(ref('Key')),
    availableScopes: array(enumeration(...CUSTOMER_SCOPES)),
  }),
  { path: '/api-keys' },
);
operation('POST', '/apikeys', 'session', 'Issue a scoped customer credential', ref('CreatedKey'), {
  path: '/api-keys',
  status: 201,
  body: body(keyBody),
});
operation(
  'POST',
  '/apikeys/:id/rotate',
  'session',
  'Replace and revoke an existing credential',
  ref('CreatedKey'),
  {
    path: '/api-keys/:id/rotate',
    status: 201,
    body: body(keyBody.pick({ expiresAt: true })),
  },
);
operation('POST', '/apikeys/:id/revoke', 'session', 'Revoke a credential', ok, {
  path: '/api-keys/:id/revoke',
});

operation(
  'GET',
  '/projects',
  'project:read',
  'List Protect projects',
  items('projects', ref('Project')),
  {
    params: [q('status', enumeration('active', 'archived', 'trashed', 'all')), ...page],
  },
);
operation(
  'POST',
  '/projects',
  'project:write',
  'Create a Protect project and default profile',
  shape('project', ref('Project')),
  {
    status: 201,
    body: body(z.object({ name: projectName, packageName })),
  },
);
operation(
  'GET',
  '/projects/:id',
  'project:read',
  'Get a Protect project and resource counts',
  record({
    project: ref('Project'),
    stats: record({ builds: string, artifacts: string, reports: string }),
  }),
);
operation(
  'PATCH',
  '/projects/:id',
  'project:write',
  'Update a Protect project',
  shape('project', ref('Project')),
  {
    body: body(
      z.object({
        name: projectName.optional(),
        packageName,
        applicationId: packageName,
        currentVersion: z.string().max(64).optional(),
        defaultProfileId: z.string().uuid().optional(),
      }),
    ),
  },
);
operation('DELETE', '/projects/:id', 'project:delete', 'Move a Protect project to the trash', ok);
operation('POST', '/projects/:id/archive', 'project:write', 'Archive a Protect project', ok);
operation(
  'POST',
  '/projects/:id/restore',
  'project:write',
  'Restore an archived or trashed Protect project',
  ok,
);
operation(
  'GET',
  '/overview',
  'project:read',
  'Get Protect workspace activity',
  record({ stats: data, recentBuilds: array(data) }),
);
operation(
  'GET',
  '/me/plan-capabilities',
  'project:read',
  'Get effective Protect plan entitlements',
  record({
    plan: string,
    capabilities: data,
  }),
  { path: '/protect/capabilities' },
);
operation(
  'GET',
  '/protect/presets',
  'project:read',
  'List built-in protection profiles',
  record({
    presets: { type: 'object', additionalProperties: ref('ProtectionConfig') },
    minecraftPresets: { type: 'object', additionalProperties: ref('ProtectionConfig') },
  }),
);
operation(
  'GET',
  '/projects/:id/profiles',
  'project:read',
  'List saved protection profiles',
  items('profiles', ref('Profile')),
);
operation(
  'POST',
  '/projects/:id/profiles',
  'project:write',
  'Create a protection profile within plan entitlements',
  shape('profile', ref('Profile')),
  {
    status: 201,
    body: content(
      record({ name: string, env: string, config: ref('ProtectionConfig') }, ['name', 'config']),
    ),
  },
);
operation(
  'PUT',
  '/profiles/:profileId',
  'project:write',
  'Replace a saved protection configuration',
  shape('profile', ref('Profile')),
  {
    body: content(record({ name: string, config: ref('ProtectionConfig') }, ['config'])),
  },
);

operation(
  'POST',
  '/uploads',
  'project:write',
  'Allocate an original artifact and sign a storage PUT',
  record({
    uploadId: uuid,
    upload: record({
      url: { type: 'string', format: 'uri' },
      expiresIn: count,
      contentType: string,
      sizeBytes: count,
    }),
  }),
  {
    status: 201,
    body: body(
      z.object({ projectId: z.string().uuid(), filename, sizeBytes: z.number().int().positive() }),
    ),
  },
);
operation(
  'GET',
  '/uploads',
  'project:read',
  'List original artifacts',
  items('uploads', ref('Upload')),
  { params: [byProject, ...page] },
);
operation(
  'GET',
  '/uploads/:id',
  'project:read',
  'Get original artifact metadata and static analysis',
  shape('upload', ref('Upload')),
);
operation(
  'POST',
  '/uploads/:id/complete',
  'project:write',
  'Validate and commit uploaded bytes',
  record({ uploadId: uuid, analysis: nullable(data) }),
  {
    body: body(
      z.object({
        sha256: z
          .string()
          .regex(/^[a-fA-F0-9]{64}$/)
          .optional(),
      }),
    ),
  },
);
operation(
  'GET',
  '/uploads/:id/download',
  'project:read',
  'Sign a download for an original artifact',
  record({ url: string, filename: string, sha256: string }),
);

operation(
  'POST',
  '/projects/:id/builds',
  'build:start',
  'Queue a Protect build',
  shape('build', ref('Build')),
  {
    status: 201,
    body: content({
      ...json(CustomerBuildRequest),
      oneOf: [{ required: ['protectionProfileId'] }, { required: ['config'] }],
    }),
    params: [idempotency],
    other: {
      200: {
        description: 'An existing build for the same idempotency key and payload',
        content: content(shape('build', ref('Build'))),
      },
    },
  },
);
operation('GET', '/builds', 'build:read', 'List Protect builds', items('builds', ref('Build')), {
  params: [byProject, ...page],
});
operation(
  'GET',
  '/builds/:id',
  'build:read',
  'Get Protect build status, reports and artifact references',
  record({ build: ref('Build'), artifacts: array(ref('Artifact')) }),
);
operation(
  'GET',
  '/builds/:id/artifacts',
  'build:read',
  'List generated build artifacts',
  items('artifacts', ref('Artifact')),
);
operation(
  'GET',
  '/builds/:id/artifacts/:artifactId/download',
  'build:read',
  'Sign a download for a generated artifact',
  record({ url: string, filename: string, sensitive: bool }),
);
operation(
  'GET',
  '/builds/:id/recovery',
  'build:read',
  'Get recorded recovery events for a build',
  record({ enabled: bool, recoveryOf: nullable(uuid), events: array(data) }),
);
operation(
  'GET',
  '/builds/:id/logs',
  'build:read',
  'Read redacted build log lines after a cursor',
  record({
    logs: array(record({ id: string, ts: time, stage: string, level: string, message: string })),
    cursor: string,
  }),
  { params: [q('after', { type: 'string', pattern: '^\\d{1,18}$' })] },
);
operation(
  'POST',
  '/builds/:id/cancel',
  'build:start',
  'Cancel a queued or running Protect build',
  ok,
);
operation(
  'DELETE',
  '/builds/:id',
  'build:start',
  'Delete a terminal Protect build and its artifacts',
  record({ ok: bool, orphanedObjects: count }),
);
operation(
  'GET',
  '/builds/:id/report',
  'build:read',
  'Get actual transformation metrics and compatibility warnings',
  shape('report', nullable(ref('ProtectReport'))),
);
operation(
  'GET',
  '/builds/:id/report/html',
  'build:read',
  'Render the recorded protection report as HTML',
  string,
  {
    contentType: 'text/html',
    other: { 202: { description: 'Report pending', content: { 'text/html': { schema: string } } } },
  },
);
operation(
  'GET',
  '/builds/:id/security-report',
  'build:read',
  'Get the measured security score and analysis',
  shape('securityReport', nullable(ref('ProtectSecurityReport'))),
);
operation(
  'GET',
  '/builds/:id/security-report/json',
  'build:read',
  'Export the measured security report',
  data,
);
operation(
  'GET',
  '/builds/:id/security-report/compare',
  'build:read',
  'Compare two accessible builds with measured reports',
  shape('comparison', data),
  { params: [q('against', uuid, true)] },
);

operation(
  'GET',
  '/sentinel/status',
  'bearer',
  'Check Sentinel deployment availability',
  record({ enabled: bool, product: { const: 'sentinel' }, aiEnabled: bool }),
);
operation(
  'GET',
  '/sentinel/projects',
  'sentinel:read',
  'List Sentinel projects',
  items('projects', ref('SentinelProject')),
);
operation(
  'POST',
  '/sentinel/projects',
  'sentinel:write',
  'Create a Sentinel project',
  shape('project', ref('SentinelProject')),
  { status: 201, body: body(z.object({ name: projectName })) },
);
operation(
  'POST',
  '/sentinel/projects/:id/scans',
  'sentinel:scan',
  'Queue a Sentinel scan of uploaded bytes or an accessible Protect JAR',
  record(
    {
      scanId: uuid,
      sha256: string,
      status: string,
      reused: bool,
    },
    ['scanId', 'sha256', 'status'],
  ),
  {
    status: 202,
    body: {
      'application/octet-stream': {
        schema: {
          type: 'string',
          format: 'binary',
          description: 'Raw JAR or Java source ZIP. Supply X-Sentinel-Filename.',
        },
      },
      ...body(
        z.union([
          z.object({ uploadId: z.string().uuid() }).strict(),
          z.object({ buildId: z.string().uuid(), artifactId: z.string().uuid() }).strict(),
        ]),
      ),
    },
    params: [
      idempotency,
      h('X-Sentinel-Filename', string),
      h('X-Sentinel-Kind', json(InputKind)),
      h('X-Sentinel-Dependencies', bool),
      h('X-Sentinel-AI', bool),
      h('X-Sentinel-AI-Public-Test', bool),
    ],
  },
);
operation(
  'GET',
  '/sentinel/scans',
  'sentinel:read',
  'List Sentinel scans',
  items('scans', ref('SentinelScan')),
  { params: [byProject, ...page] },
);
operation(
  'GET',
  '/sentinel/scans/:id',
  'sentinel:read',
  'Get scan status, coverage, severity counts and AI status',
  record({
    scan: ref('SentinelScan'),
    summary: nullable(
      record({
        coverage: data,
        counts: array(record({ severity: string, cwe: string, count })),
        aiStatus: string,
      }),
    ),
    investigation: nullable(
      record({ status: string, error_code: nullable(string), next_attempt_at: nullable(time) }),
    ),
  }),
);
operation(
  'GET',
  '/sentinel/scans/:id/findings',
  'sentinel:read',
  'Page recorded findings and evidence',
  items('findings', ref('SentinelFinding')),
  {
    params: [q('severity', json(Severity)), q('status', findingStatus), q('cwe', string), ...page],
  },
);
operation(
  'GET',
  '/sentinel/scans/:id/export',
  'sentinel:read',
  'Export a persisted Sentinel JSON or SARIF report',
  {
    anyOf: [ref('SentinelReport'), record({ version: { const: '2.1.0' }, runs: array(data) })],
  },
  { path: '/sentinel/scans/:id/report', params: [q('format', enumeration('json', 'sarif'))] },
);
operation(
  'PATCH',
  '/sentinel/findings/:id',
  'sentinel:write',
  'Update the triage status of a Sentinel finding',
  ok,
  {
    body: content(shape('status', findingStatus)),
  },
);
operation(
  'POST',
  '/sentinel/scans/:id/cancel',
  'sentinel:scan',
  'Cancel an active Sentinel scan',
  ok,
);
operation(
  'DELETE',
  '/sentinel/scans/:id',
  'sentinel:delete',
  'Schedule Sentinel scan and artifact deletion',
  shape('status', { const: 'deleting' }),
);
operation(
  'GET',
  '/sentinel/overview',
  'sentinel:read',
  'Get Sentinel workspace counters and trends',
  record({ counts: data, severity: array(data), trends: array(data) }),
);
operation(
  'GET',
  '/sentinel/billing',
  'sentinel:read',
  'Read Sentinel usage, plan limits and external processing policy',
  record({
    entitlement: data,
    limits: data,
    usage: array(data),
    aiEnabled: bool,
    aiPublicTestOnly: bool,
    plans: array(string),
    checkoutEnabled: bool,
    checkoutPlans: array(string),
    processingDisclosure: string,
  }),
);

operation(
  'GET',
  '/licenses',
  'license:read',
  'List assigned licenses',
  items('licenses', ref('License')),
  {
    params: [byProject, q('status', string), q('search', string), ...page],
  },
);
operation(
  'GET',
  '/licenses/summary',
  'license:read',
  'Get license and activation counts',
  shape('summary', data),
  { params: [byProject] },
);
operation(
  'GET',
  '/licenses/:id',
  'license:read',
  'Get an assigned license and associated builds',
  record({ license: ref('License'), builds: array(data) }),
);
operation(
  'GET',
  '/licenses/:id/workspace',
  'license:read',
  'Get license and runtime history',
  record({
    license: ref('License'),
    activations: array(data),
    validations: array(data),
    events: array(data),
    installations: array(data),
  }),
);
operation(
  'GET',
  '/licenses/:id/activations',
  'license:read',
  'List recorded activations',
  items('activations', data),
);
operation(
  'GET',
  '/licenses/:id/validations',
  'license:read',
  'List recent validation events',
  items('validations', data),
);
operation(
  'GET',
  '/licenses/:id/security-events',
  'license:read',
  'List runtime security events',
  items('events', data),
);
operation(
  'GET',
  '/licenses/:id/recovery-installations',
  'license:read',
  'List recorded recovery installations',
  items('installations', data),
);
operation(
  'GET',
  '/projects/:id/licensing-settings',
  'project:read',
  'Get project licensing settings',
  record(
    {
      licensingEnabled: bool,
      defaultGracePeriodSeconds: count,
    },
    ['licensingEnabled'],
  ),
);

operation(
  'GET',
  '/billing',
  'billing:read',
  'Read Protect subscription and monthly usage',
  record({
    plan: string,
    status: string,
    currentPeriodEnd: nullable(time),
    limits: data,
    usage: { type: 'object', additionalProperties: { type: 'number' } },
    counts: data,
  }),
  { path: '/usage' },
);
operation(
  'GET',
  '/credits/balance',
  'billing:read',
  'Get recorded Protect credit balance',
  shape('balance', string),
);
operation(
  'GET',
  '/credits/transactions',
  'billing:read',
  'Page staff credit adjustments for this organization',
  items(
    'transactions',
    record({
      id: string,
      amount: string,
      previous_balance: string,
      new_balance: string,
      created_at: time,
    }),
  ),
  { params: page },
);
operation(
  'GET',
  '/audit',
  'security:read',
  'List recent organization audit events',
  items('entries', data),
  {
    params: [q('limit', { type: 'integer', minimum: 1, maximum: 200, default: 100 })],
  },
);

const eventStream = {
  ...string,
  description:
    'SSE status frames and heartbeat comments. Terminal states close the stream. Reconnect after 30 seconds.',
};
operation(
  'POST',
  '/sentinel/billing/checkout',
  'session',
  'Start configured Stripe Checkout for Sentinel',
  shape('url', { type: 'string', format: 'uri' }),
  {
    body: body(z.object({ plan: z.enum(['professional', 'enterprise']) })),
    params: [idempotency],
  },
);
operation(
  'GET',
  '/usage/history',
  'billing:read',
  'Page recorded Protect usage',
  items(
    'usage',
    record({
      id: string,
      metric: string,
      quantity: string,
      period: { type: 'string', format: 'date' },
      recorded_at: time,
    }),
  ),
  {
    params: [
      q('from', { type: 'string', format: 'date' }),
      q('to', { type: 'string', format: 'date' }),
      ...page,
    ],
  },
);
operation(
  'POST',
  '/builds/:id/retry',
  'build:start',
  'Queue one retry of a supported failed build',
  shape('build', ref('Build')),
  {
    status: 201,
    other: {
      200: {
        description: 'The previously queued retry',
        content: content(shape('build', ref('Build'))),
      },
    },
  },
);
operation(
  'GET',
  '/builds/:id/events',
  'build:read',
  'Stream Protect build status changes',
  eventStream,
  { contentType: 'text/event-stream' },
);
operation(
  'GET',
  '/sentinel/scans/:id/events',
  'sentinel:read',
  'Stream Sentinel scan status changes',
  eventStream,
  { contentType: 'text/event-stream' },
);

export function customerOpenApi() {
  const paths: Record<string, Record<string, unknown>> = {};
  for (const operation of customerOperations) {
    const path = operation.path.replace(/:([a-zA-Z]+)/g, '{$1}');
    const pathParams = Array.from(path.matchAll(/\{(\w+)\}/g), ([, name]): Parameter => ({
      name: name!,
      in: 'path',
      required: true,
      schema: uuid,
    }));
    const security =
      operation.access === 'public'
        ? []
        : operation.access === 'session'
          ? [{ dashboardSession: [] }]
          : [{ apiKey: [] }];
    paths[path] ??= {};
    paths[path][operation.method.toLowerCase()] = {
      operationId: `${operation.method.toLowerCase()}_${operation.path.slice(1).replace(/[^\w]+/g, '_')}`,
      summary: operation.summary,
      security,
      ...(operation.access.includes(':') ? { 'x-bastion-permission': operation.access } : {}),
      parameters: [...pathParams, ...(operation.params ?? [])],
      ...(operation.body
        ? {
            requestBody: {
              required:
                !operation.source.endsWith('/rotate') && !operation.source.endsWith('/complete'),
              content: operation.body,
            },
          }
        : {}),
      responses: {
        [operation.status ?? 200]: {
          description: operation.summary,
          headers: {
            'X-Request-Id': { schema: string },
            'X-Correlation-Id': { schema: string },
          },
          content: {
            [operation.contentType ?? 'application/json']: { schema: operation.response },
          },
        },
        ...operation.other,
        default: { description: 'Request failed', content: content(ref('Error')) },
      },
    };
  }
  return {
    openapi: '3.1.0',
    info: { title: 'Bastion Customer API', version: '1.0.0' },
    servers: [{ url: CUSTOMER_PREFIX }],
    paths,
    components: {
      securitySchemes: {
        apiKey: { type: 'http', scheme: 'bearer', bearerFormat: 'Bastion API key' },
        dashboardSession: { type: 'apiKey', in: 'cookie', name: 'session' },
      },
      schemas,
    },
  };
}
