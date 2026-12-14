/** Development HTTP is an explicit build-time policy, never a production escape hatch. */
export function recoveryLocalHttpAllowed(env: Record<string, string | undefined>): boolean {
  return (env.NODE_ENV === 'development' || env.NODE_ENV === 'test') &&
    env.BASTION_RECOVERY_ALLOW_LOCAL_HTTP === '1';
}

export function recoveryTransportAllowed(value: string, allowLocalHttp = false): boolean {
  try {
    const url = new URL(value);
    if (url.username || url.password || url.hash) return false;
    return url.protocol === 'https:' || (allowLocalHttp && url.protocol === 'http:' &&
      (url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]'));
  } catch {
    return false;
  }
}
