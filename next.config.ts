import type { NextConfig } from "next";
import path from 'path';
import { createRequire } from 'module';

const requireFromProject = createRequire(path.join(process.cwd(), 'package.json'));
// Resolve the declared package exports instead of guessing a sibling checkout
// path. This works for Vercel's .sentinel-engine package and local worktrees.
const resolvedAstInspector = requireFromProject.resolve('@sentinel/core-scanner/ast_inspector');
const resolvedSbom = requireFromProject.resolve('@sentinel/core-scanner/sbom');

function commonPath(paths: string[]): string {
  let root = path.resolve(paths[0]);
  for (const candidate of paths.slice(1).map((item) => path.resolve(item))) {
    while (path.relative(root, candidate).startsWith('..') || path.isAbsolute(path.relative(root, candidate))) {
      const parent = path.dirname(root);
      if (parent === root) return process.cwd();
      root = parent;
    }
  }
  return root;
}
const turbopackRoot = commonPath([process.cwd(), path.dirname(resolvedAstInspector), path.dirname(resolvedSbom)]);


const toRelativeAlias = (absPath: string) => {
  const rel = path.relative(process.cwd(), absPath).replace(/\\/g, '/');
  return rel.startsWith('.') ? rel : `./${rel}`;
};

const nextConfig: NextConfig = {
  serverExternalPackages: ['better-sqlite3'],
  turbopack: {
    root: turbopackRoot,
    resolveAlias: {
      '@sentinel/core-scanner/ast_inspector': toRelativeAlias(resolvedAstInspector),
      '@sentinel/core-scanner/sbom': toRelativeAlias(resolvedSbom),
    }
  },
  webpack: (config) => {
    config.resolve.alias = {
      ...config.resolve.alias,
      '@sentinel/core-scanner/ast_inspector': resolvedAstInspector,
      '@sentinel/core-scanner/sbom': resolvedSbom,
    };
    return config;
  },
  images: {
    remotePatterns: [
      { protocol: 'https', hostname: 'avatars.githubusercontent.com' },
      { protocol: 'https', hostname: 'github.com' },
      { protocol: 'https', hostname: '*.githubusercontent.com' },
    ],
  },
  async headers() {
    return [
      {
        source: '/(.*)',
        headers: [
          { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains; preload' },
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'X-Frame-Options', value: 'SAMEORIGIN' },
          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
          { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
        ],
      },
    ];
  },
};

export default nextConfig;

