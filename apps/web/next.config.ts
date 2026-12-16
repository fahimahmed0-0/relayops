import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  // Prevent Webpack/Turbopack from bundling PGlite's WASM/data binaries into server chunks
  serverExternalPackages: ['@electric-sql/pglite'],
  transpilePackages: ['@relayops/core'],
};

export default nextConfig;
