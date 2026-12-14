import { LIBRARY_SIGNATURES } from './library-signatures.js';
import type {
  AnalysisResult,
  CompatRecommendation,
  DetectedLibrary,
  FileEntry,
  ProjectKind,
} from './types.js';

const norm = (p: string) => p.replace(/\\/g, '/').replace(/^\.?\//, '');
const base = (p: string) => norm(p).split('/').pop() ?? '';

function detectKind(paths: string[]): ProjectKind {
  const set = new Set(paths.map(base));
  if (paths.some((p) => norm(p).endsWith('.aab'))) return 'aab';
  if (paths.some((p) => norm(p).endsWith('.apk'))) return 'apk';
  if (paths.some((p) => norm(p).endsWith('.aar'))) return 'aar';
  if (paths.some((p) => norm(p).endsWith('.jar'))) return 'jar';
  const hasGradle =
    set.has('settings.gradle') ||
    set.has('settings.gradle.kts') ||
    set.has('build.gradle') ||
    set.has('build.gradle.kts');
  if (hasGradle) return 'gradle_source';
  return 'unknown';
}

function extract(re: RegExp, text: string): string | null {
  const m = re.exec(text);
  return m?.[1] ?? null;
}

/**
 * Analyze an Android project from a flat file listing.
 *
 * This is intentionally a *static* analyzer: it never executes Gradle. The
 * worker performs the real build in isolation; this drives the upload preview,
 * targeting browser and compatibility recommendations.
 */
export async function analyzeProject(entries: FileEntry[]): Promise<AnalysisResult> {
  const paths = entries.map((e) => norm(e.path));
  const kind = detectKind(paths);
  const notes: string[] = [];

  const result: AnalysisResult = {
    kind,
    modules: [],
    applicationIds: [],
    gradleVersion: null,
    androidGradlePlugin: null,
    compileSdk: null,
    minSdk: null,
    targetSdk: null,
    buildVariants: ['debug', 'release'],
    languages: [],
    usesCompose: false,
    hasNativeLibraries: paths.some((p) => /\.so$/.test(p) || /\/jniLibs\//.test(p) || /\/cpp\//.test(p)),
    reflectionHeavy: false,
    libraries: [],
    recommendations: [],
    notes,
  };

  if (kind === 'apk' || kind === 'aab') {
    notes.push(
      `Uploaded a prebuilt ${kind.toUpperCase()}. Structural analysis is limited to the artifact; source-level targeting is unavailable for binary uploads.`,
    );
    return result;
  }
  if (kind === 'jar' || kind === 'aar') {
    notes.push(
      `Uploaded a ${kind.toUpperCase()} library. It will be protected directly with R8 (identifier obfuscation, shrinking) and string encryption.`,
    );
    return result;
  }
  if (kind === 'unknown') {
    notes.push('No Gradle project files were found at the expected locations.');
    return result;
  }

  // --- module discovery: directories containing a build.gradle(.kts) ---------
  const moduleSet = new Set<string>();
  for (const p of paths) {
    const b = base(p);
    if (b === 'build.gradle' || b === 'build.gradle.kts') {
      const dir = norm(p).slice(0, -(b.length + 1));
      moduleSet.add(dir === '' ? '.' : dir);
    }
  }
  result.modules = [...moduleSet].filter((m) => m !== '.').sort();
  if (result.modules.length === 0) result.modules = ['app'];

  const byPath = new Map(entries.map((e) => [norm(e.path), e]));
  const readIf = async (predicate: (p: string) => boolean): Promise<string[]> => {
    const out: string[] = [];
    for (const [p, e] of byPath) if (predicate(p)) out.push(await e.read());
    return out;
  };

  // --- gradle wrapper version ------------------------------------------------
  const wrapperProps = await readIf((p) => p.endsWith('gradle/wrapper/gradle-wrapper.properties'));
  if (wrapperProps[0]) {
    result.gradleVersion = extract(/gradle-([\d.]+)-(?:all|bin)\.zip/, wrapperProps[0]);
  }

  // --- gradle build files ----------------------------------------------------
  const buildFiles = await readIf((p) => /(^|\/)build\.gradle(\.kts)?$/.test(p));
  const settingsFiles = await readIf((p) => /(^|\/)settings\.gradle(\.kts)?$/.test(p));
  const libsToml = await readIf((p) => p.endsWith('gradle/libs.versions.toml'));
  const allBuildText = [...buildFiles, ...settingsFiles, ...libsToml].join('\n');

  result.androidGradlePlugin =
    extract(/com\.android\.tools\.build:gradle:([\d.]+)/, allBuildText) ??
    extract(/agp\s*=\s*"([\d.]+)"/, allBuildText) ??
    extract(/id\(["']com\.android\.application["']\)\s*version\s*["']([\d.]+)["']/, allBuildText);

  const num = (re: RegExp) => {
    const v = extract(re, allBuildText);
    return v ? Number.parseInt(v, 10) : null;
  };
  result.compileSdk = num(/compileSdk(?:Version)?\s*[=(]?\s*(\d+)/);
  result.minSdk = num(/minSdk(?:Version)?\s*[=(]?\s*(\d+)/);
  result.targetSdk = num(/targetSdk(?:Version)?\s*[=(]?\s*(\d+)/);

  for (const m of allBuildText.matchAll(/applicationId\s*[=(]?\s*["']([\w.]+)["']/g)) {
    if (m[1]) result.applicationIds.push(m[1]);
  }
  result.applicationIds = [...new Set(result.applicationIds)];

  // --- manifest fallback for package name ------------------------------------
  if (result.applicationIds.length === 0) {
    const manifests = await readIf((p) => p.endsWith('AndroidManifest.xml'));
    for (const man of manifests) {
      const pkg = extract(/package\s*=\s*"([\w.]+)"/, man);
      if (pkg) result.applicationIds.push(pkg);
    }
    result.applicationIds = [...new Set(result.applicationIds)];
  }

  // --- flavor / variant discovery -------------------------------------------
  const flavors = new Set<string>();
  for (const m of allBuildText.matchAll(/create\("([\w]+)"\)|(\w+)\s*\{\s*dimension/g)) {
    const f = m[1] ?? m[2];
    if (f && !['release', 'debug', 'main', 'test'].includes(f)) flavors.add(f);
  }
  if (flavors.size > 0) {
    result.buildVariants = [...flavors].flatMap((f) => [`${f}Debug`, `${f}Release`]);
  }

  // --- languages / compose ---------------------------------------------------
  result.languages.push(...detectLanguages(paths));
  result.usesCompose =
    /androidx\.compose/.test(allBuildText) || paths.some((p) => /@Composable/.test(base(p)));

  // --- library detection -----------------------------------------------------
  const { libraries, recommendations } = detectLibraries(allBuildText);
  result.libraries = libraries;
  result.recommendations = recommendations;
  if (result.usesCompose && !libraries.some((l) => l.id === 'compose')) {
    result.libraries.push({
      id: 'compose',
      displayName: 'Jetpack Compose',
      evidence: 'compose dependency detected',
      category: 'ui',
    });
  }

  // --- reflection heuristic (source scan of a sample) ------------------------
  const sources = await readIf(
    (p) => (/\.(kt|java)$/.test(p) && p.includes('/src/')),
  );
  const reflectionHits = sources.filter((s) =>
    /Class\.forName|\.getDeclaredMethod|\.getDeclaredField|::class\.java\.getMethod|newInstance\(/.test(s),
  ).length;
  result.reflectionHeavy = reflectionHits > 0;
  if (result.reflectionHeavy) {
    result.recommendations.push({
      library: 'reflection',
      severity: 'warning',
      message: `Reflection was detected in ${reflectionHits} source file(s). Reflectively-accessed classes/members must be kept, or renaming will break them at runtime.`,
      suggestedKeepRules: ['# Review reflective access and add targeted -keep rules.'],
    });
  }

  return result;
}

function detectLanguages(paths: string[]): Array<'kotlin' | 'java'> {
  const langs = new Set<'kotlin' | 'java'>();
  for (const p of paths) {
    if (/\.kt$/.test(p)) langs.add('kotlin');
    if (/\.java$/.test(p)) langs.add('java');
  }
  return [...langs];
}

function detectLibraries(buildText: string): {
  libraries: DetectedLibrary[];
  recommendations: CompatRecommendation[];
} {
  const libraries: DetectedLibrary[] = [];
  const recommendations: CompatRecommendation[] = [];
  const lower = buildText.toLowerCase();
  for (const sig of LIBRARY_SIGNATURES) {
    const hit = sig.coordinates.find((c) => lower.includes(c.toLowerCase()));
    if (!hit) continue;
    libraries.push({
      id: sig.id,
      displayName: sig.displayName,
      evidence: hit,
      category: sig.category,
    });
    if (sig.recommendation) {
      recommendations.push({ library: sig.displayName, ...sig.recommendation });
    }
  }
  return { libraries, recommendations };
}
