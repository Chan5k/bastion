import { expect, it } from 'vitest';
import { selectedProduct, workspacePath } from './products';
it('accepts only fixed product destinations and preserves legacy Protect default', () => {
  expect(workspacePath('sentinel')).toBe('/sentinel');
  expect(workspacePath('protect')).toBe('/overview');
  for (const value of [
    null,
    undefined,
    'https://evil.test',
    '//evil.test',
    '/sentinel',
    'SENTINEL',
  ]) {
    expect(selectedProduct(value)).toBe('protect');
    expect(workspacePath(value)).toBe('/overview');
  }
});
