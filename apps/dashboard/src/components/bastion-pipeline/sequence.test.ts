import { describe, expect, it } from 'vitest';
import { cycleDuration, stageAt, stageStart, stages } from './sequence';

describe('pipeline presentation clock', () => {
  it('keeps the full story within the requested 12–20 seconds', () => {
    expect(cycleDuration).toBeGreaterThanOrEqual(12_000);
    expect(cycleDuration).toBeLessThanOrEqual(20_000);
  });

  it('visits every stage without gaps and handles exact boundaries', () => {
    stages.forEach((stage, index) => {
      expect(stageAt(stageStart(index))).toBe(index);
      expect(stageAt(stageStart(index) + stage.duration - 1)).toBe(index);
    });
    expect(stageAt(cycleDuration)).toBe(0);
    expect(stageAt(cycleDuration * 3 + stageStart(6))).toBe(6);
  });

  it('always rejects before recovering, verifies before delivering', () => {
    const labels = stages.map((stage) => stage.label);
    expect(labels.indexOf('Reject')).toBeLessThan(labels.indexOf('Recover'));
    expect(labels.indexOf('Recover')).toBeLessThan(labels.indexOf('Verify'));
    expect(labels.indexOf('Verify')).toBeLessThan(labels.indexOf('Deliver'));
  });
});
