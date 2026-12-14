export type ProjectKind = 'gradle_source' | 'apk' | 'aab' | 'jar' | 'aar' | 'unknown';

export interface DetectedLibrary {
  id: string;
  displayName: string;
  /** Where we saw it (dependency coordinate, manifest, file). */
  evidence: string;
  category: 'network' | 'serialization' | 'di' | 'db' | 'ui' | 'firebase' | 'async' | 'native' | 'other';
}

export interface CompatRecommendation {
  library: string;
  severity: 'info' | 'warning';
  message: string;
  /** Suggested keep rule(s), if any. Never auto-applied without user consent. */
  suggestedKeepRules: string[];
}

export interface AnalysisResult {
  kind: ProjectKind;
  /** e.g. app, feature-login… */
  modules: string[];
  applicationIds: string[];
  gradleVersion: string | null;
  androidGradlePlugin: string | null;
  compileSdk: number | null;
  minSdk: number | null;
  targetSdk: number | null;
  buildVariants: string[];
  languages: Array<'kotlin' | 'java'>;
  usesCompose: boolean;
  hasNativeLibraries: boolean;
  reflectionHeavy: boolean;
  libraries: DetectedLibrary[];
  recommendations: CompatRecommendation[];
  /** Non-fatal notes surfaced to the user during analysis. */
  notes: string[];
}

/** Abstract file listing so the analyzer works on both extracted dirs and zip entries. */
export interface FileEntry {
  /** Forward-slash relative path. */
  path: string;
  size: number;
  /** Reader for text content; only called for files the analyzer cares about. */
  read: () => Promise<string>;
}
