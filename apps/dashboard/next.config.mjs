/** @type {import('next').NextConfig} */
const apiUrl = process.env.NEXT_PUBLIC_API_URL ?? 'http://localhost:4000';
const nextConfig = {
  // Allow isolated release verification while the normal development server runs.
  distDir: process.env.BASTION_NEXT_DIST_DIR ?? '.next',
  reactStrictMode: true,
  // The shared workspace uses NodeNext .js specifiers for its TypeScript source.
  // Resolve only the modules needed by the public catalog, without copying plan data.
  turbopack: {
    resolveAlias: Object.fromEntries(
      ['billing', 'plan-protection', 'protection'].map((name) => [
        `./${name}.js`,
        `../../packages/shared/src/${name}.ts`,
      ]),
    ),
  },
  // Proxy API calls so the dashboard and API share an origin in dev (cookies).
  async rewrites() {
    return [{ source: '/api/:path*', destination: `${apiUrl}/:path*` }];
  },
};
export default nextConfig;
