export type WorkspaceProduct = 'protect' | 'sentinel';
/** Fixed routes only: never navigate to an arbitrary caller-provided return URL. */
export const selectedProduct = (value: unknown): WorkspaceProduct =>
  value === 'sentinel' ? 'sentinel' : 'protect';
export const workspacePath = (value: unknown) =>
  selectedProduct(value) === 'sentinel' ? '/sentinel' : '/overview';
