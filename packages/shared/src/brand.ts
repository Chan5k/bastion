/**
 * Corporate identity. Preserve the legacy PRODUCT export and CLI slug so
 * existing integrations, configuration directories and user agents stay compatible.
 */
export const PRODUCT = {
  name: process.env.PRODUCT_NAME ?? 'Bastion',
  /** Lowercase slug used for CLI binary, config dirs, user agents. */
  slug: (process.env.PRODUCT_NAME ?? 'Bastion').toLowerCase(),
  tagline: 'Secure the Code. Protect the Application.',
  /** Short claim used in the UI. Deliberately avoids "uncrackable" language. */
  positioning:
    'Application security and cybersecurity. Java protection with Bastion Protect; vulnerability intelligence with Bastion Sentinel beta.',
} as const;

export const USER_AGENT = `${PRODUCT.slug}-cli/0.1.0`;
