import { describe, expect, it } from 'vitest';
import { parseJavaMajorVersion, detectHostJavaVersion } from './jdk-provisioner.js';

describe('JDK Provisioner', () => {
  it('parses various Java version string formats into major version integers', () => {
    expect(parseJavaMajorVersion('17.0.10')).toBe(17);
    expect(parseJavaMajorVersion('21.0.2')).toBe(21);
    expect(parseJavaMajorVersion('1.8.0_382')).toBe(8);
    expect(parseJavaMajorVersion('1.7.0_80')).toBe(7);
    expect(parseJavaMajorVersion('22-ea')).toBe(22);
    expect(parseJavaMajorVersion('23')).toBe(23);
    expect(parseJavaMajorVersion('openjdk version "21.0.1" 2023-10-17 LTS')).toBe(21);
    expect(parseJavaMajorVersion('java version "17.0.9" 2023-10-17')).toBe(17);
    expect(parseJavaMajorVersion('java version "1.8.0_202"')).toBe(8);
    expect(parseJavaMajorVersion(null)).toBeNull();
    expect(parseJavaMajorVersion('')).toBeNull();
  });

  it('detects host Java major version successfully', async () => {
    const hostMajor = await detectHostJavaVersion();
    expect(hostMajor).toBeTypeOf('number');
    expect(hostMajor).toBeGreaterThanOrEqual(8);
  });
});
