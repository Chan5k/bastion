'use client';

import { Suspense, useEffect, useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { api } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { Card, PageHeader, Toggle, LockIcon } from '@/components/ui';

// Plan → protection-capability ladder. Mirrors PLAN_CAPABILITIES in
// @bastion/shared (kept inline so the client bundle doesn't pull the shared
// package). This only drives which toggles the UI enables; the API independently
// clamps every profile/build to the org's real plan, so it is never the security
// boundary. If you use runtime plan overrides, the server still enforces them.
type Plan = 'free' | 'developer' | 'pro' | 'team' | 'enterprise' | 'bastion_max';
type ProtectionCapability =
  | 'stringEncryption'
  | 'removeSourceMetadata'
  | 'identifierRenaming'
  | 'shrinkCode'
  | 'optimize'
  | 'shrinkResources'
  | 'repackageClasses'
  | 'controlFlow'
  | 'encryptAssets'
  | 'obfuscateResourceNames'
  | 'integrity'
  | 'buildDiversification'
  | 'virtualization'
  | 'minecraftAdvanced'
  | 'fingerprintMinimization'
  | 'aggressiveObfuscation'
  | 'beforeAfterAnalysis'
  | 'referenceGraphAnalysis'
  | 'controlFlowFlattening'
  | 'adaptiveControlFlow'
  | 'stringClassification'
  | 'wholeJarEncryption'
  | 'remoteLicenseHardening'
  | 'licenseTelemetry'
  | 'nativeAot';

// fingerprintMinimization is on EVERY plan (anti-attribution baseline), so it lives in FREE.
const CAP_FREE: ProtectionCapability[] = ['stringEncryption', 'fingerprintMinimization'];
const CAP_DEVELOPER: ProtectionCapability[] = [
  ...CAP_FREE,
  'removeSourceMetadata',
  'identifierRenaming',
  'shrinkCode',
  'optimize',
  'shrinkResources',
];
const CAP_PRO: ProtectionCapability[] = [
  ...CAP_DEVELOPER,
  'repackageClasses',
  'controlFlow',
  'encryptAssets',
  'obfuscateResourceNames',
  'integrity',
  'buildDiversification',
  'beforeAfterAnalysis',
  'licenseTelemetry',
];
const CAP_TEAM: ProtectionCapability[] = [
  ...CAP_PRO,
  'virtualization',
  'minecraftAdvanced',
  'referenceGraphAnalysis',
  'remoteLicenseHardening',
];
const CAP_ENTERPRISE: ProtectionCapability[] = [
  ...CAP_TEAM,
  'aggressiveObfuscation',
  'controlFlowFlattening',
  'wholeJarEncryption',
];
const CAP_BASTION_MAX: ProtectionCapability[] = [
  ...CAP_ENTERPRISE,
  'adaptiveControlFlow',
  'stringClassification',
  'nativeAot',
];

const PLAN_CAPS: Record<Plan, ProtectionCapability[]> = {
  free: CAP_FREE,
  developer: CAP_DEVELOPER,
  pro: CAP_PRO,
  team: CAP_TEAM,
  enterprise: CAP_ENTERPRISE,
  bastion_max: CAP_BASTION_MAX,
};

const planAllows = (plan: Plan, cap: ProtectionCapability): boolean =>
  (PLAN_CAPS[plan] ?? PLAN_CAPS.free).includes(cap);

/** Maps each editor toggle's config key to the plan capability that gates it. */
const CODE_CAP: Record<string, ProtectionCapability> = {
  identifierRenaming: 'identifierRenaming',
  repackageClasses: 'repackageClasses',
  aggressiveObfuscation: 'aggressiveObfuscation',
  shrinkCode: 'shrinkCode',
  optimize: 'optimize',
  controlFlowObfuscation: 'controlFlow',
  exceptionReturnObfuscation: 'controlFlow',
  controlFlowFlattening: 'controlFlowFlattening',
  virtualization: 'virtualization',
  stringEncryption: 'stringEncryption',
  removeSourceMetadata: 'removeSourceMetadata',
  buildDiversification: 'buildDiversification',
};

interface Profile {
  id: string;
  name: string;
  env: string;
  config: ProtectionConfig;
}
interface MinecraftCfg {
  platform: string;
  minecraftVersion: string | null;
  javaVersion: string | null;
  apiSafeMode: boolean;
  loadTest: boolean;
  renameEntryClasses?: boolean;
  renameRollback?: boolean;
  maxRenameRollbackAttempts?: number;
  controlFlowEngine?: 'existing' | 'advanced' | 'adaptive';
  referenceGraphAnalysis?: boolean;
  beforeAfterAnalysis?: boolean;
  resistanceBenchmark?: boolean;
  stringClassification?: boolean;
}
interface ProtectionConfig {
  preset: string;
  target?: string;
  minecraft?: MinecraftCfg;
  code: Record<string, boolean | VmMode | undefined>;
  resources: Record<string, boolean>;
  integrity: {
    signatureVerification: boolean;
    packageIdentityCheck: boolean;
    tamperDetection: boolean;
    onTamper: string;
    autoRecovery?: { enabled: boolean; cooldownSeconds: number; maxPerDay: number };
  };
  artifactFingerprintMinimization?: Record<string, boolean>;
  wholeJarEncryption?: { enabled: boolean; mode?: 'self_contained' | 'startup_agent' };
  remoteLicenseHardening?: { enabled: boolean; telemetry: boolean };
  nativeAot?: { enabled: boolean; sensitiveMethods?: string[]; nativeOnly?: boolean };
  targets: Array<{ id: string; kind: string; pattern: string; level: string }>;
  keepRules: string;
}

type VmMode = 'conservative' | 'balanced' | 'aggressive';

const DEFAULT_MC: MinecraftCfg = {
  platform: 'paper',
  minecraftVersion: null,
  javaVersion: null,
  apiSafeMode: true,
  loadTest: true,
  renameEntryClasses: false,
  renameRollback: false,
  maxRenameRollbackAttempts: 6,
  controlFlowEngine: 'existing',
  referenceGraphAnalysis: false,
  beforeAfterAnalysis: false,
  resistanceBenchmark: false,
  stringClassification: false,
};

// Mirrors MINECRAFT_PRESETS in @bastion/shared (code toggles only).
const MC_PRESETS: Record<string, Record<string, boolean | VmMode>> = {
  minecraft_safe: {
    identifierRenaming: true,
    repackageClasses: false,
    controlFlowObfuscation: false,
    virtualization: false,
    vmMode: 'conservative',
    stringEncryption: true,
    buildDiversification: false,
    aggressiveObfuscation: false,
  },
  minecraft_advanced: {
    identifierRenaming: true,
    repackageClasses: false,
    controlFlowObfuscation: true,
    virtualization: true,
    vmMode: 'balanced',
    stringEncryption: true,
    buildDiversification: true,
    aggressiveObfuscation: false,
  },
  minecraft_maximum: {
    identifierRenaming: true,
    repackageClasses: false,
    controlFlowObfuscation: true,
    virtualization: true,
    vmMode: 'aggressive',
    stringEncryption: true,
    buildDiversification: true,
    aggressiveObfuscation: false,
  },
};

const TARGETS: Array<[string, string, string]> = [
  ['android', 'Android', 'APK/AAB via R8'],
  ['jvm', 'JVM', 'Java/Kotlin jar or aar'],
  ['minecraft', 'Minecraft Plugin', 'Bukkit/Spigot/Paper — load-tested'],
];

const CODE_TOGGLES: Array<[string, string, string]> = [
  ['identifierRenaming', 'Identifier renaming', 'Rename packages, classes, methods and fields.'],
  ['repackageClasses', 'Repackage classes', 'Flatten the package hierarchy into one namespace.'],
  [
    'aggressiveObfuscation',
    'Application mode (obfuscate everything)',
    'Obfuscate class names too, keeping only entry points. For apps, not libraries.',
  ],
  ['shrinkCode', 'Code shrinking', 'Remove unreachable code (R8 shrinking).'],
  ['optimize', 'Optimization', 'Whole-program optimization passes.'],
  [
    'controlFlowObfuscation',
    'Control-flow transformation',
    'Heavier; scope to sensitive regions. Plan-gated.',
  ],
  [
    'exceptionReturnObfuscation',
    'Flow exception return',
    'Experimental: route returns through exception handlers. High runtime overhead; off by default.',
  ],
  [
    'controlFlowFlattening',
    'Control-flow flattening',
    'True state-machine flattening of eligible internal methods (verified, fail-closed). Heavier on the JIT; Enterprise+.',
  ],
  [
    'virtualization',
    'Code virtualization',
    'Translate eligible integer methods to a per-build polymorphic VM (MAXIMUM).',
  ],
  [
    'stringEncryption',
    'String protection',
    'Move selected string constants behind a decrypt-at-use accessor.',
  ],
  [
    'removeSourceMetadata',
    'Remove source metadata',
    'Strip file names and line numbers from traces.',
  ],
  [
    'buildDiversification',
    'Build diversification',
    'Emit a different obfuscation dictionary per build.',
  ],
];

// Code toggles that DON'T apply to Minecraft plugins, hidden when target =
// minecraft. Application mode is a standalone-app keep strategy (keep only a
// public static void main); the Minecraft pipeline ignores it entirely and uses
// its own descriptor-aware keeps instead, so showing it would be misleading.
const MINECRAFT_HIDDEN_CODE = new Set<string>(['aggressiveObfuscation']);

function ProfilesInner() {
  const search = useSearchParams();
  const projectId = search.get('projectId');
  const { data: projects } = useApi<{ projects: Array<{ id: string; name: string }> }>('/projects');
  const [pid, setPid] = useState(projectId ?? '');
  const activePid = pid || projects?.projects[0]?.id || '';
  const { data: profiles, refetch } = useApi<{ profiles: Profile[] }>(
    activePid ? `/projects/${activePid}/profiles` : null,
    [activePid],
  );
  const [selectedId, setSelectedId] = useState<string>('');
  const profile = profiles?.profiles.find((p) => p.id === selectedId) ?? profiles?.profiles[0];

  const [config, setConfig] = useState<ProtectionConfig | null>(null);
  const [saved, setSaved] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Protection settings are determined by the customer's PLAN and managed by
  // Bastion platform staff — regular users cannot hand-tune them. Only platform
  // admins can edit; the server enforces this regardless of the UI.
  const meData = useApi<{ isPlatformAdmin?: boolean; platformRole?: string }>('/auth/me');
  const isPlatformAdmin =
    meData.data?.isPlatformAdmin === true ||
    meData.data?.platformRole === 'owner' ||
    meData.data?.platformRole === 'admin';
  // Authoritative, override-aware capabilities for the ACTIVE org's plan (sent via
  // X-Org-Id by the api client). Falls back to the inline ladder until it loads.
  const planCaps = useApi<{ plan: Plan; capabilities: ProtectionCapability[] }>(
    '/me/plan-capabilities',
  );
  const currentPlan = (planCaps.data?.plan ?? 'free') as Plan;
  const effectiveCaps = planCaps.data?.capabilities;
  // A capability is available if the account is a platform admin, or the current
  // plan grants it (server-provided when available, else the inline ladder).
  const capAllowed = (cap: ProtectionCapability): boolean =>
    isPlatformAdmin || (effectiveCaps ? effectiveCaps.includes(cap) : planAllows(currentPlan, cap));

  useEffect(() => {
    if (profile) {
      setConfig(structuredClone(profile.config));
      setSelectedId(profile.id);
    }
  }, [profile?.id]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!config || !profile) {
    return (
      <div>
        <PageHeader
          title="Protection Profiles"
          description="Configure exactly what is protected and how strongly."
        />
        <Card className="state-message px-4 py-10 text-sm text-muted">
          Select a project with a profile.
        </Card>
      </div>
    );
  }

  const applyPreset = (preset: string) => {
    const presets: Record<string, Record<string, boolean>> = {
      standard: {
        controlFlowObfuscation: false,
        stringEncryption: false,
        buildDiversification: false,
      },
      strong: { controlFlowObfuscation: false, stringEncryption: true, buildDiversification: true },
      maximum: {
        controlFlowObfuscation: true,
        virtualization: true,
        stringEncryption: true,
        buildDiversification: true,
        aggressiveObfuscation: true,
      },
    };
    setConfig({
      ...config,
      preset,
      code: {
        ...config.code,
        ...(presets[preset] ?? {}),
        vmMode: preset === 'maximum' ? 'aggressive' : 'balanced',
      },
    });
  };

  const save = async () => {
    if (saving) return;
    setError(null);
    setSaving(true);
    try {
      await api(`/profiles/${profile.id}`, { method: 'PUT', json: { config } });
      setSaved(true);
      setTimeout(() => setSaved(false), 2000);
      await refetch();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="Protection Profiles"
        description="Configure protection, compatibility checks and runtime safeguards for each project."
        actions={
          <button className="btn btn-primary" onClick={save} disabled={saving}>
            {saving ? 'Saving…' : saved ? 'Saved' : 'Save profile'}
          </button>
        }
      />

      {saved && <span className="sr-only" role="status">Protection profile saved</span>}
      {!isPlatformAdmin && (
        <div className="mb-4 rounded-md border border-border bg-[var(--surface-2)] px-4 py-3 text-sm">
          <span className="font-medium capitalize">Your plan: {currentPlan}.</span>{' '}
          <span className="text-muted">
            You can tune the options your plan includes. Higher-tier options remain locked until you
            upgrade.
          </span>
        </div>
      )}

      <div className="mb-4 flex flex-wrap items-center gap-3">
        <select
          className="input max-w-xs"
          aria-label="Project"
          value={activePid}
          onChange={(e) => setPid(e.target.value)}
        >
          {projects?.projects.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </select>
        <select
          className="input max-w-xs"
          aria-label="Protection profile"
          value={selectedId}
          onChange={(e) => setSelectedId(e.target.value)}
        >
          {profiles?.profiles.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name} ({p.env})
            </option>
          ))}
        </select>
      </div>

      <h2 className="mb-3 text-base">Choose a target and preset</h2>
      <div className="mb-4">
        <div className="mb-1.5 text-xs uppercase tracking-wide text-muted">Protection target</div>
        <div className="flex gap-2">
          {TARGETS.map(([key, label, hint]) => (
            <button
              key={key}
              aria-pressed={(config.target ?? 'android') === key}
              onClick={() =>
                setConfig({
                  ...config,
                  target: key,
                  minecraft:
                    key === 'minecraft' ? (config.minecraft ?? DEFAULT_MC) : config.minecraft,
                })
              }
              className={`flex-1 rounded-md border p-3 text-left text-sm transition-colors ${
                (config.target ?? 'android') === key
                  ? 'border-accent bg-[var(--surface-2)]'
                  : 'border-border hover:border-[var(--muted)]'
              }`}
            >
              <div className="font-medium">{label}</div>
              <div className="mt-0.5 text-xs text-muted">{hint}</div>
            </button>
          ))}
        </div>
      </div>

      {config.target === 'minecraft' && (
        <MinecraftOptions
          config={config}
          setConfig={setConfig}
          advancedLocked={!capAllowed('minecraftAdvanced')}
          stringClassLocked={!capAllowed('stringClassification')}
          planLabel={currentPlan}
        />
      )}

      <h3 className="mb-2 text-sm text-muted">Protection preset</h3>
      {config.target === 'minecraft' ? (
        <div className="mb-4 flex gap-2">
          {(['minecraft_safe', 'minecraft_advanced', 'minecraft_maximum'] as const).map(
            (preset) => (
              <button
                key={preset}
                onClick={() =>
                  setConfig({
                    ...config,
                    preset: 'custom',
                    code: { ...config.code, ...MC_PRESETS[preset] },
                  })
                }
                className="flex-1 rounded-md border border-border p-3 text-left text-sm capitalize transition-colors hover:border-[var(--muted)]"
              >
                <div className="font-medium">{preset.replace('minecraft_', '')}</div>
                <div className="mt-0.5 text-xs text-muted">
                  {preset === 'minecraft_safe' && 'Rename + strings (conservative)'}
                  {preset === 'minecraft_advanced' && '+ control-flow + virtualization'}
                  {preset === 'minecraft_maximum' && '+ integrity, max internal'}
                </div>
              </button>
            ),
          )}
        </div>
      ) : (
        <div className="mb-4 flex gap-2">
          {['standard', 'strong', 'maximum', 'custom'].map((preset) => (
            <button
              key={preset}
              aria-pressed={config.preset === preset}
              onClick={() =>
                preset === 'custom' ? setConfig({ ...config, preset }) : applyPreset(preset)
              }
              className={`flex-1 rounded-md border p-3 text-left text-sm capitalize transition-colors ${
                config.preset === preset
                  ? 'border-accent bg-[var(--surface-2)]'
                  : 'border-border hover:border-[var(--muted)]'
              }`}
            >
              <div className="font-medium">{preset}</div>
              <div className="mt-0.5 text-xs text-muted">
                {preset === 'standard' && 'Rename + shrink'}
                {preset === 'strong' && '+ strings + diversify'}
                {preset === 'maximum' && '+ virtualization + integrity'}
                {preset === 'custom' && 'Full control'}
              </div>
            </button>
          ))}
        </div>
      )}

      <h2 className="mb-3 mt-6 text-base">Fine-tune protection</h2>
      <div className="grid items-start gap-4 lg:grid-cols-2">
        <Card className="p-4">
          <div className="mb-3 text-sm font-semibold">Code protection</div>
          <div className="space-y-1">
            {CODE_TOGGLES.filter(
              ([key]) => config.target !== 'minecraft' || !MINECRAFT_HIDDEN_CODE.has(key),
            ).map(([key, label, hint]) => {
              const cap = CODE_CAP[key];
              const locked = cap ? !capAllowed(cap) : false;
              return (
                <Toggle
                  key={key}
                  label={label}
                  hint={hint}
                  disabled={locked}
                  lockedNote={`Not included in the ${currentPlan} plan.`}
                  checked={!!config.code[key] && !locked}
                  onChange={(v) =>
                    setConfig({ ...config, preset: 'custom', code: { ...config.code, [key]: v } })
                  }
                />
              );
            })}
          </div>
          <label className="mt-4 block text-sm" htmlFor="vm-mode">
            <span className="font-medium">Polymorphic VM mode</span>
            <span className="mt-1 block text-xs text-muted">
              Controls which methods are considered for virtualization. Every selected method still
              passes bytecode checks.
            </span>
            <select
              id="vm-mode"
              className="input mt-2 w-full"
              value={
                typeof config.code.vmMode === 'string'
                  ? config.code.vmMode
                  : config.preset === 'maximum'
                    ? 'aggressive'
                    : 'balanced'
              }
              disabled={config.code.virtualization !== true || !capAllowed('virtualization')}
              onChange={(e) =>
                setConfig({
                  ...config,
                  preset: 'custom',
                  code: {
                    ...config.code,
                    vmMode: e.target.value as VmMode,
                  },
                })
              }
            >
              <option value="conservative">Conservative</option>
              <option value="balanced">Balanced</option>
              <option value="aggressive">Aggressive</option>
            </select>
          </label>
        </Card>

        <div className="space-y-4">
          <Card className="p-4">
            <div className="mb-3 text-sm font-semibold">Resources</div>
            <Toggle
              label="Shrink resources"
              hint="Remove unused resources."
              disabled={!capAllowed('shrinkResources')}
              lockedNote={`Not included in the ${currentPlan} plan.`}
              checked={!!config.resources.shrinkResources && capAllowed('shrinkResources')}
              onChange={(v) =>
                setConfig({ ...config, resources: { ...config.resources, shrinkResources: v } })
              }
            />
            <Toggle
              label="Obfuscate resource names"
              hint="Where the toolchain supports it safely."
              disabled={!capAllowed('obfuscateResourceNames')}
              lockedNote={`Not included in the ${currentPlan} plan.`}
              checked={
                !!config.resources.obfuscateResourceNames && capAllowed('obfuscateResourceNames')
              }
              onChange={(v) =>
                setConfig({
                  ...config,
                  resources: { ...config.resources, obfuscateResourceNames: v },
                })
              }
            />
            <Toggle
              label="Encrypt assets"
              hint="AES-encrypt embedded assets; read via BastionResources.load()."
              disabled={!capAllowed('encryptAssets')}
              lockedNote={`Not included in the ${currentPlan} plan.`}
              checked={!!config.resources.encryptAssets && capAllowed('encryptAssets')}
              onChange={(v) =>
                setConfig({ ...config, resources: { ...config.resources, encryptAssets: v } })
              }
            />
          </Card>

          {config.target === 'minecraft' && (
            <Card className="p-4">
              <div className="mb-3 text-sm font-semibold">Tier 3 hardening</div>
              <p className="mb-3 text-sm text-muted">
                Self-contained mode bundles the loader inside the protected plugin JAR. Customers
                only place that JAR in <code>plugins</code>. Bastion checks it on a real server
                before delivery. This mode requires a server JVM that permits dynamic agent
                attachment. A linked active license and access to Bastion at every startup are
                required to fetch the decryption key. Plugin descriptors and some early-load classes
                remain readable.
              </p>
              <Toggle
                label="Whole-jar loader protection"
                hint="Encrypt class payloads; startup requires an active license and online key retrieval."
                disabled={!capAllowed('wholeJarEncryption')}
                lockedNote={`Whole-jar loader protection is not included in the ${currentPlan} plan.`}
                checked={!!config.wholeJarEncryption?.enabled && capAllowed('wholeJarEncryption')}
                onChange={(v) =>
                  setConfig({
                    ...config,
                    wholeJarEncryption: {
                      enabled: v,
                      mode: config.wholeJarEncryption?.mode ?? 'self_contained',
                    },
                  })
                }
              />
              {config.wholeJarEncryption?.enabled && capAllowed('wholeJarEncryption') && (
                <label className="mt-3 block text-sm text-muted">
                  Loader mode
                  <select
                    className="input mt-1 w-full"
                    value={config.wholeJarEncryption.mode ?? 'self_contained'}
                    onChange={(e) =>
                      setConfig({
                        ...config,
                        wholeJarEncryption: {
                          enabled: true,
                          mode: e.target.value as 'self_contained' | 'startup_agent',
                        },
                      })
                    }
                  >
                    <option value="self_contained">Self-contained: one plugin JAR</option>
                    <option value="startup_agent">Startup agent: manual server setup</option>
                  </select>
                </label>
              )}
              <Toggle
                label="Remote activation and revocation"
                hint="Bind a stable server fingerprint, enforce activation limits, and honor signed remote revocation with offline grace. Team+."
                disabled={!capAllowed('remoteLicenseHardening')}
                lockedNote={`Remote licensing hardening is not included in the ${currentPlan} plan.`}
                checked={
                  !!config.remoteLicenseHardening?.enabled && capAllowed('remoteLicenseHardening')
                }
                onChange={(v) =>
                  setConfig({
                    ...config,
                    remoteLicenseHardening: {
                      ...(config.remoteLicenseHardening ?? { telemetry: false }),
                      enabled: v,
                    },
                  })
                }
              />
              <Toggle
                label="Privacy-respecting security telemetry"
                hint="Report signed activation, tamper, and integrity-mismatch events; only license id and server fingerprint are sent. Pro+."
                disabled={!capAllowed('licenseTelemetry')}
                lockedNote={`Security telemetry is not included in the ${currentPlan} plan.`}
                checked={
                  !!config.remoteLicenseHardening?.telemetry && capAllowed('licenseTelemetry')
                }
                onChange={(v) =>
                  setConfig({
                    ...config,
                    remoteLicenseHardening: {
                      ...(config.remoteLicenseHardening ?? { enabled: false }),
                      telemetry: v,
                    },
                  })
                }
              />
              <Toggle
                label="Native driver hardening"
                hint="Compile eligible pure integer methods into a JNI library. Requires gcc or clang on the build worker (or CC configured). Bastion MAX only."
                disabled={!capAllowed('nativeAot')}
                lockedNote={`Native driver hardening is only included in Bastion MAX.`}
                checked={!!config.nativeAot?.enabled && capAllowed('nativeAot')}
                onChange={(v) =>
                  setConfig({
                    ...config,
                    nativeAot: { ...(config.nativeAot ?? { sensitiveMethods: [] }), enabled: v },
                  })
                }
              />
              <Toggle
                label="Native-only methods"
                hint="Remove the Java fallback for lifted methods. The artifact then requires a matching native library on the build worker's OS and architecture."
                disabled={!capAllowed('nativeAot') || !config.nativeAot?.enabled}
                showUpgrade={!capAllowed('nativeAot')}
                lockedNote={
                  capAllowed('nativeAot')
                    ? 'Enable Native driver hardening first.'
                    : 'Native driver hardening is only included in Bastion MAX.'
                }
                checked={!!config.nativeAot?.nativeOnly}
                onChange={(v) =>
                  setConfig({
                    ...config,
                    nativeAot: {
                      ...(config.nativeAot ?? { enabled: false, sensitiveMethods: [] }),
                      nativeOnly: v,
                    },
                  })
                }
              />
            </Card>
          )}

          <Card className="p-4">
            <div className="mb-3 text-sm font-semibold">Integrity</div>
            <Toggle
              label="Signature verification"
              hint={
                config.target === 'minecraft'
                  ? "Verify the plugin jar's Ed25519-signed integrity manifest at runtime."
                  : 'Verify APK signature at runtime.'
              }
              disabled={!capAllowed('integrity')}
              lockedNote={`Integrity protection is not included in the ${currentPlan} plan.`}
              checked={!!config.integrity.signatureVerification && capAllowed('integrity')}
              onChange={(v) =>
                setConfig({
                  ...config,
                  integrity: { ...config.integrity, signatureVerification: v },
                })
              }
            />
            <Toggle
              label="Package identity check"
              hint="Verify package matches issued license product."
              disabled={!capAllowed('integrity')}
              lockedNote={`Integrity protection is not included in the ${currentPlan} plan.`}
              checked={!!config.integrity.packageIdentityCheck && capAllowed('integrity')}
              onChange={(v) =>
                setConfig({
                  ...config,
                  integrity: { ...config.integrity, packageIdentityCheck: v },
                })
              }
            />
            <Toggle
              label="Tamper detection"
              hint={
                config.target === 'minecraft'
                  ? 'Detect modified classes or resources in the jar.'
                  : 'Detect modified DEX/resources.'
              }
              disabled={!capAllowed('integrity')}
              lockedNote={`Integrity protection is not included in the ${currentPlan} plan.`}
              checked={!!config.integrity.tamperDetection && capAllowed('integrity')}
              onChange={(v) =>
                setConfig({ ...config, integrity: { ...config.integrity, tamperDetection: v } })
              }
            />
            {config.target === 'minecraft' && (
              <div className="mt-3 rounded-md border border-border p-3">
                <Toggle
                  label="Automatic recovery"
                  hint="If a signed integrity check fails, keep this plugin disabled while Bastion builds a clean replacement from the original upload. The server stays running; restart it to activate the replacement. Requires an active linked license and Paper load test."
                  disabled={!capAllowed('integrity')}
                  lockedNote={`Integrity protection is not included in the ${currentPlan} plan.`}
                  checked={!!config.integrity.autoRecovery?.enabled && capAllowed('integrity')}
                  onChange={(enabled) =>
                    setConfig({
                      ...config,
                      minecraft: enabled
                        ? { ...(config.minecraft ?? DEFAULT_MC), loadTest: true }
                        : config.minecraft,
                      integrity: {
                        ...config.integrity,
                        signatureVerification: enabled
                          ? true
                          : config.integrity.signatureVerification,
                        tamperDetection: enabled ? true : config.integrity.tamperDetection,
                        onTamper: enabled ? 'disable_licensing' : config.integrity.onTamper,
                        autoRecovery: {
                          ...config.integrity.autoRecovery,
                          enabled,
                          cooldownSeconds: config.integrity.autoRecovery?.cooldownSeconds ?? 3600,
                          maxPerDay: config.integrity.autoRecovery?.maxPerDay ?? 3,
                        },
                      },
                    })
                  }
                />
                {config.integrity.autoRecovery?.enabled && (
                  <div className="mt-3 grid gap-3 sm:grid-cols-2">
                    <label className="text-xs text-muted">
                      Cooldown between recoveries (seconds)
                      <input
                        className="input mt-1"
                        type="number"
                        min={300}
                        max={86400}
                        step={1}
                        value={config.integrity.autoRecovery.cooldownSeconds}
                        onChange={(e) =>
                          setConfig({
                            ...config,
                            integrity: {
                              ...config.integrity,
                              autoRecovery: {
                                ...config.integrity.autoRecovery!,
                                cooldownSeconds: Number(e.target.value),
                              },
                            },
                          })
                        }
                      />
                    </label>
                    <label className="text-xs text-muted">
                      Maximum automatic recoveries per day
                      <input
                        className="input mt-1"
                        type="number"
                        min={1}
                        max={10}
                        step={1}
                        value={config.integrity.autoRecovery.maxPerDay}
                        onChange={(e) =>
                          setConfig({
                            ...config,
                            integrity: {
                              ...config.integrity,
                              autoRecovery: {
                                ...config.integrity.autoRecovery!,
                                maxPerDay: Number(e.target.value),
                              },
                            },
                          })
                        }
                      />
                    </label>
                  </div>
                )}
              </div>
            )}
            <div className="mt-3">
              <label
                className="mb-1 block text-xs text-muted"
                htmlFor="field-app--app--profiles-page-tsx-1"
              >
                On tamper (never destructive)
              </label>
              <select
                className="input"
                disabled={!!config.integrity.autoRecovery?.enabled}
                value={String(config.integrity.onTamper ?? 'require_revalidation')}
                onChange={(e) =>
                  setConfig({
                    ...config,
                    integrity: { ...config.integrity, onTamper: e.target.value },
                  })
                }
                id="field-app--app--profiles-page-tsx-1"
              >
                <option value="warn">Warn</option>
                <option value="restrict_feature">Restrict feature</option>
                <option value="require_revalidation">Require revalidation</option>
                <option value="disable_licensing">Disable licensed functionality</option>
              </select>
              <div className="mt-1 text-xs text-muted">
                {config.integrity.autoRecovery?.enabled &&
                  'Automatic recovery requires Disable licensed functionality. '}
                Enforced at runtime: with tamper detection on, an onEnable guard is injected (with
                or without licensing) that verifies the jar against its signed manifest. Warn /
                Restrict feature keep the plugin running; Require revalidation and Disable licensed
                functionality refuse to enable it (never destructive).
              </div>
            </div>
          </Card>

          <Card className="p-4">
            <div className="mb-3 text-sm font-semibold">Anti-attribution</div>
            <Toggle
              label="Fingerprint minimization"
              hint="Strip build/debug/vendor metadata and neutralize protector markers (seed-derived runtime names, no bastion.* entries) so an analyst cannot tell which — or any — protector was used. Licensing/integrity metadata and ServiceLoader files are preserved."
              disabled={!capAllowed('fingerprintMinimization')}
              lockedNote={`Fingerprint minimization is not included in the ${currentPlan} plan.`}
              checked={
                !!config.artifactFingerprintMinimization?.enabled &&
                capAllowed('fingerprintMinimization')
              }
              onChange={(v) =>
                setConfig({
                  ...config,
                  artifactFingerprintMinimization: {
                    ...(config.artifactFingerprintMinimization ?? {}),
                    enabled: v,
                  },
                })
              }
            />
          </Card>
        </div>
      </div>

      <TargetEditor config={config} setConfig={setConfig} />

      <Card className="mt-4 p-4">
        <div className="mb-2 text-sm font-semibold">Keep rules (user)</div>
        <p className="mb-2 text-xs text-muted">
          Your rules are kept separate from generated and detected rules. Nothing is silently
          rewritten.
        </p>
        <textarea
          className="input mono h-40 resize-y text-xs"
          value={config.keepRules}
          onChange={(e) => setConfig({ ...config, keepRules: e.target.value })}
          placeholder="-keep class com.acme.api.** { *; }"
        />
      </Card>

      {error && <div className="error-state mt-3 text-sm text-[var(--danger)]">{error}</div>}
    </div>
  );
}

function MinecraftOptions({
  config,
  setConfig,
  advancedLocked = false,
  stringClassLocked = true,
  planLabel = 'free',
}: {
  config: ProtectionConfig;
  setConfig: (c: ProtectionConfig) => void;
  advancedLocked?: boolean;
  stringClassLocked?: boolean;
  planLabel?: string;
}) {
  const mc = config.minecraft ?? DEFAULT_MC;
  const set = (patch: Partial<MinecraftCfg>) =>
    setConfig({ ...config, minecraft: { ...mc, ...patch } });
  const lockNote = `Advanced protection is not included in the ${planLabel} plan.`;
  return (
    <Card className="mb-4 p-4">
      <div className="mb-3 text-sm font-semibold">Minecraft plugin options</div>
      <div className="grid gap-3 sm:grid-cols-3">
        <div>
          <label
            className="mb-1 block text-xs text-muted"
            htmlFor="field-app--app--profiles-page-tsx-2"
          >
            Platform
          </label>
          <select
            className="input"
            value={mc.platform}
            onChange={(e) => set({ platform: e.target.value })}
            id="field-app--app--profiles-page-tsx-2"
          >
            {['bukkit', 'spigot', 'paper', 'purpur'].map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label
            className="mb-1 block text-xs text-muted"
            htmlFor="field-app--app--profiles-page-tsx-3"
          >
            Minecraft version
          </label>
          <input
            className="input mono"
            value={mc.minecraftVersion ?? ''}
            onChange={(e) => set({ minecraftVersion: e.target.value || null })}
            placeholder="1.21"
            id="field-app--app--profiles-page-tsx-3"
          />
        </div>
        <div>
          <label
            className="mb-1 block text-xs text-muted"
            htmlFor="field-app--app--profiles-page-tsx-4"
          >
            Java version
          </label>
          <input
            className="input mono"
            value={mc.javaVersion ?? ''}
            onChange={(e) => set({ javaVersion: e.target.value || null })}
            placeholder="21"
            id="field-app--app--profiles-page-tsx-4"
          />
        </div>
      </div>
      <div className="mt-2">
        <Toggle
          label="Public API safe mode"
          hint="Keep cross-plugin public API stable. Off = maximum internal protection."
          checked={mc.apiSafeMode}
          onChange={(v) => set({ apiSafeMode: v })}
        />
        <Toggle
          label="Server load test (build gate)"
          hint="Boot an isolated server and require the plugin to reach ENABLED before shipping."
          checked={mc.loadTest}
          onChange={(v) => set({ loadTest: v })}
        />
        <Toggle
          label="Rename entry class (main / bootstrapper / loader)"
          hint="Also obfuscate the plugin's entry class name and rewrite plugin.yml to match. Requires the load test to validate; enable that too."
          disabled={advancedLocked}
          lockedNote={lockNote}
          checked={!!mc.renameEntryClasses && !advancedLocked}
          onChange={(v) => set({ renameEntryClasses: v })}
        />
        <Toggle
          label="Automatic rename rollback (§28)"
          hint="If the load test fails with a rename-correlated error, bisect the class renames to isolate the offending one(s), keep those original names, and ship a validated artifact — or fail closed. Requires the load test."
          disabled={advancedLocked}
          lockedNote={lockNote}
          checked={!!mc.renameRollback && !advancedLocked}
          onChange={(v) => set({ renameRollback: v })}
        />
        {mc.renameRollback && (
          <div className="ml-2 mt-1 flex items-center gap-2 px-2">
            <label className="text-xs text-muted" htmlFor="field-app--app--profiles-page-tsx-5">
              Max rollback rebuild attempts
            </label>
            <input
              type="number"
              min={0}
              max={32}
              className="input w-20 text-xs"
              value={mc.maxRenameRollbackAttempts ?? 6}
              onChange={(e) =>
                set({
                  maxRenameRollbackAttempts: Math.max(0, Math.min(32, Number(e.target.value) || 0)),
                })
              }
              id="field-app--app--profiles-page-tsx-5"
            />
          </div>
        )}

        <div className="mt-2 flex items-center gap-2 px-2">
          <label className="text-xs text-muted" htmlFor="field-app--app--profiles-page-tsx-6">
            Control-flow / IR engine
          </label>
          <select
            className="input w-40 text-xs"
            disabled={advancedLocked}
            title={advancedLocked ? lockNote : undefined}
            value={advancedLocked ? 'existing' : (mc.controlFlowEngine ?? 'existing')}
            onChange={(e) =>
              set({ controlFlowEngine: e.target.value as MinecraftCfg['controlFlowEngine'] })
            }
            id="field-app--app--profiles-page-tsx-6"
          >
            <option value="existing">existing (default)</option>
            <option value="advanced">advanced (IR when safe)</option>
            <option value="adaptive">adaptive (per method)</option>
          </select>
          {advancedLocked && (
            <span className="upgrade-chip">
              <LockIcon /> upgrade
            </span>
          )}
        </div>
        <p className="px-2 text-xs text-muted">
          `existing` is byte-for-byte today&apos;s behavior. `advanced`/`adaptive` route
          IR-representable methods through the SSA-style pipeline; unsupported methods fall back to
          the existing engine (fail-closed).
        </p>

        <Toggle
          label="Reference / reflection graph analysis"
          hint="Build the unified reference graph and reflection-aware rename-risk report. Analysis only — does not change the artifact."
          disabled={advancedLocked}
          lockedNote={lockNote}
          checked={!!mc.referenceGraphAnalysis && !advancedLocked}
          onChange={(v) => set({ referenceGraphAnalysis: v })}
        />
        <Toggle
          label="Before / after metric comparison"
          hint="Measure the input vs protected jar and report observed changes + transformation coverage. Analysis only."
          disabled={advancedLocked}
          lockedNote={lockNote}
          checked={!!mc.beforeAfterAnalysis && !advancedLocked}
          onChange={(v) => set({ beforeAfterAnalysis: v })}
        />
        <Toggle
          label="Contextual string classification"
          hint="Per-string intelligence (class names, URLs, config keys, Minecraft metadata) that tunes string handling per method. Analysis-informing; Bastion MAX exclusive."
          disabled={stringClassLocked}
          lockedNote={`Contextual string classification is a Bastion MAX exclusive; not included in the ${planLabel} plan.`}
          checked={!!mc.stringClassification && !stringClassLocked}
          onChange={(v) => set({ stringClassification: v })}
        />
      </div>
      <p className="mt-2 text-xs text-muted">
        The pipeline always keeps Minecraft-required entry points (main class,
        event/serialization/reflection targets) automatically — you don&apos;t need keep rules for
        those.
      </p>
    </Card>
  );
}

function TargetEditor({
  config,
  setConfig,
}: {
  config: ProtectionConfig;
  setConfig: (c: ProtectionConfig) => void;
}) {
  const [pattern, setPattern] = useState('');
  const [level, setLevel] = useState('maximum');
  const [kind, setKind] = useState('package');

  const add = () => {
    if (!pattern) return;
    setConfig({
      ...config,
      targets: [...config.targets, { id: crypto.randomUUID(), kind, pattern, level }],
    });
    setPattern('');
  };

  return (
    <Card className="mt-4 p-4">
      <div className="mb-1 text-sm font-semibold">Targeted protection</div>
      <p className="mb-3 text-xs text-muted">
        Mark sensitive packages/classes for stronger protection, e.g.{' '}
        <span className="mono">com.acme.payment.*</span>
      </p>
      <div className="mb-3 flex flex-wrap gap-2">
        <select className="input max-w-40" value={kind} onChange={(e) => setKind(e.target.value)}>
          {['package', 'class', 'method', 'field', 'module', 'file', 'annotation'].map((k) => (
            <option key={k}>{k}</option>
          ))}
        </select>
        <input
          className="input mono flex-1"
          value={pattern}
          onChange={(e) => setPattern(e.target.value)}
          placeholder="com.acme.payment.*"
        />
        <select className="input max-w-40" value={level} onChange={(e) => setLevel(e.target.value)}>
          <option value="normal">Normal</option>
          <option value="protected">Protected</option>
          <option value="maximum">Maximum protection</option>
        </select>
        <button className="btn" onClick={add}>
          Add
        </button>
      </div>
      <div className="space-y-1.5">
        {config.targets.map((t) => (
          <div
            key={t.id}
            className="flex items-center justify-between rounded-md border border-border px-3 py-1.5 text-sm"
          >
            <span className="mono text-xs">
              {t.kind}: {t.pattern}
            </span>
            <div className="flex items-center gap-2">
              <span className="text-xs capitalize text-muted">{t.level}</span>
              <button
                className="text-xs text-[var(--danger)]"
                onClick={() =>
                  setConfig({ ...config, targets: config.targets.filter((x) => x.id !== t.id) })
                }
              >
                Remove
              </button>
            </div>
          </div>
        ))}
      </div>
    </Card>
  );
}

export default function ProfilesPage() {
  return (
    <Suspense
      fallback={<div className="loading-state state-message text-sm text-muted">Loading…</div>}
    >
      <ProfilesInner />
    </Suspense>
  );
}
