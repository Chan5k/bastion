import { describe, expect, it } from 'vitest';
import { analyzeProject } from './analyze.js';
import type { FileEntry } from './types.js';

const file = (path: string, content = '', size?: number): FileEntry => ({
  path,
  size: size ?? content.length,
  read: async () => content,
});

const gradleProject = (): FileEntry[] => [
  file('settings.gradle.kts', 'include(":app")'),
  file(
    'gradle/wrapper/gradle-wrapper.properties',
    'distributionUrl=https\\://services.gradle.org/distributions/gradle-8.7-bin.zip',
  ),
  file(
    'build.gradle.kts',
    `plugins { id("com.android.application") version "8.4.0" apply false }`,
  ),
  file(
    'app/build.gradle.kts',
    `
    android {
      compileSdk = 34
      defaultConfig {
        applicationId = "com.acme.app"
        minSdk = 24
        targetSdk = 34
      }
    }
    dependencies {
      implementation("com.squareup.retrofit2:retrofit:2.11.0")
      implementation("com.google.code.gson:gson:2.11.0")
      implementation("com.google.dagger:hilt-android:2.51")
      implementation("androidx.compose.ui:ui:1.6.0")
    }
    `,
  ),
  file('app/src/main/AndroidManifest.xml', '<manifest package="com.acme.app"/>'),
  file(
    'app/src/main/java/com/acme/app/Main.kt',
    'fun boot() { val c = Class.forName("com.acme.Secret") }',
  ),
];

describe('analyzeProject', () => {
  it('detects a Gradle Kotlin project with SDK levels and app id', async () => {
    const r = await analyzeProject(gradleProject());
    expect(r.kind).toBe('gradle_source');
    expect(r.gradleVersion).toBe('8.7');
    expect(r.androidGradlePlugin).toBe('8.4.0');
    expect(r.compileSdk).toBe(34);
    expect(r.minSdk).toBe(24);
    expect(r.targetSdk).toBe(34);
    expect(r.applicationIds).toContain('com.acme.app');
    expect(r.modules).toContain('app');
    expect(r.languages).toContain('kotlin');
  });

  it('detects libraries and produces review recommendations (not auto-applied)', async () => {
    const r = await analyzeProject(gradleProject());
    const ids = r.libraries.map((l) => l.id);
    expect(ids).toEqual(expect.arrayContaining(['retrofit', 'gson', 'hilt', 'compose']));
    const gson = r.recommendations.find((x) => x.library === 'Gson');
    expect(gson?.severity).toBe('warning');
  });

  it('flags reflection-heavy code', async () => {
    const r = await analyzeProject(gradleProject());
    expect(r.reflectionHeavy).toBe(true);
    expect(r.recommendations.some((x) => x.library === 'reflection')).toBe(true);
  });

  it('classifies apk / aab uploads with limited analysis', async () => {
    expect((await analyzeProject([file('app-release.apk', '', 1024)])).kind).toBe('apk');
    expect((await analyzeProject([file('app-release.aab', '', 1024)])).kind).toBe('aab');
  });

  it('returns unknown for non-Android uploads', async () => {
    const r = await analyzeProject([file('readme.txt', 'hello')]);
    expect(r.kind).toBe('unknown');
  });
});
