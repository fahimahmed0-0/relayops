import type { AuditSnapshotKey } from '../schemas';

export interface AuditSnapshotFixture {
  id: AuditSnapshotKey;
  title: string;
  targetUrl: string;
  repoOwner: string;
  repoName: string;
  headSha: string;
  headBranch: string;
  mockUrlResponses: {
    html: string;
    headers: Record<string, string>;
    chunks: Record<string, string>;
    dotEnvBody?: string;
    corsReflect?: boolean;
  };
  files: Record<string, string>;
  mockNpmResponses: Record<string, { status: number; body?: unknown }>;
  mockOsvBatchResponse: { results: Array<{ vulns?: Array<{ id: string }> }> };
  mockOsvVulns?: Record<string, unknown>;
}

export const AUDIT_SNAPSHOT_FIXTURES: Record<AuditSnapshotKey, AuditSnapshotFixture> = {
  leaked_bundle_saas: {
    id: 'leaked_bundle_saas',
    title: 'AI SaaS Landing App leaking OpenAI key, /.env & CORS reflection',
    targetUrl: 'https://vibe-saas-demo.example.com/',
    repoOwner: 'demo-builder',
    repoName: 'vibe-saas-app',
    headSha: 'f100000000000000000000000000000000000001',
    headBranch: 'main',
    mockUrlResponses: {
      html: [
        '<!doctype html><html><head><title>VibeSaaS</title></head><body>',
        '<script src="/_next/static/chunks/app-main.js"></script>',
        '</body></html>',
      ].join(''),
      headers: { 'Content-Type': 'text/html' },
      chunks: {
        'https://vibe-saas-demo.example.com/_next/static/chunks/app-main.js':
          'export const cfg = { key: "sk-proj-DEMO1234567890abcdefghijklmnop" };',
      },
      dotEnvBody: 'DATABASE_URL=postgres://admin:secret@db.internal:5432/prod\nOPENAI_API_KEY=sk-proj-demo\n',
      corsReflect: true,
    },
    files: {
      'package.json': JSON.stringify(
        {
          name: 'vibe-saas-app',
          version: '1.0.0',
          dependencies: { next: '15.2.0', react: '19.0.0' },
        },
        null,
        2,
      ),
      'next.config.ts': [
        "import type { NextConfig } from 'next';",
        'const nextConfig: NextConfig = {',
        '  reactStrictMode: true,',
        '};',
        'export default nextConfig;',
        '',
      ].join('\n'),
      'src/app/api/webhooks/stripe/route.ts': [
        "import { NextResponse } from 'next/server';",
        'export async function POST(req: Request) {',
        '  const body = await req.json();',
        '  return NextResponse.json({ paid: true, id: body.id });',
        '}',
        '',
      ].join('\n'),
    },
    mockNpmResponses: {
      next: { status: 200, body: { name: 'next', version: '15.2.0' } },
      react: { status: 200, body: { name: 'react', version: '19.0.0' } },
    },
    mockOsvBatchResponse: { results: [{ vulns: [] }, { vulns: [] }] },
  },

  vulnerable_slopsquat_repo: {
    id: 'vulnerable_slopsquat_repo',
    title: 'Repo with AI-hallucinated npm package, lodash CVE & workflow PR_target risk',
    targetUrl: 'https://repo-risk-demo.example.com/',
    repoOwner: 'demo-builder',
    repoName: 'slop-checkout-api',
    headSha: 'f200000000000000000000000000000000000002',
    headBranch: 'main',
    mockUrlResponses: {
      html: [
        '<!doctype html><html><head><title>Checkout API</title>',
        '<meta property="og:title" content="Checkout API">',
        '<meta property="og:image" content="/og.png">',
        '</head><body><main>OK</main></body></html>',
      ].join(''),
      headers: {
        'Content-Type': 'text/html',
        'Strict-Transport-Security': 'max-age=63072000',
        'Content-Security-Policy': "default-src 'self'",
        'X-Frame-Options': 'DENY',
        'X-Content-Type-Options': 'nosniff',
      },
      chunks: {},
    },
    files: {
      'package.json': JSON.stringify(
        {
          name: 'slop-checkout-api',
          version: '1.0.0',
          dependencies: {
            lodash: '4.17.20',
            'ai-fast-jwt-helper-404': '^1.0.0',
          },
        },
        null,
        2,
      ),
      '.github/workflows/pr-check.yml': [
        'name: PR Check',
        'on: [pull_request_target]',
        'jobs:',
        '  test:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@v4',
        '        with:',
        '          ref: ${{ github.event.pull_request.head.sha }}',
        '      - run: echo "Title=${{ github.event.pull_request.title }}"',
        '',
      ].join('\n'),
      'src/runner.ts': [
        "import { exec } from 'node:child_process';",
        'export function runUserTool(cmd: string) {',
        '  return exec(`npm run ${cmd}`);',
        '}',
        '',
      ].join('\n'),
    },
    mockNpmResponses: {
      lodash: { status: 200, body: { name: 'lodash', version: '4.17.21' } },
      'ai-fast-jwt-helper-404': { status: 404, body: { error: 'Not found' } },
    },
    mockOsvBatchResponse: {
      results: [{ vulns: [{ id: 'GHSA-29mw-wpgm-hmr9' }] }],
    },
    mockOsvVulns: {
      'GHSA-29mw-wpgm-hmr9': {
        id: 'GHSA-29mw-wpgm-hmr9',
        summary: 'Regular Expression Denial of Service (ReDoS) in lodash',
        aliases: ['CVE-2020-28500'],
        database_specific: { severity: 'HIGH' },
      },
    },
  },

  clean_hardened_app: {
    id: 'clean_hardened_app',
    title: 'Production-hardened Next.js app (Strict headers, verified webhooks, clean OSV)',
    targetUrl: 'https://hardened-demo.example.com/',
    repoOwner: 'fahimahmed0-0',
    repoName: 'hardened-starter',
    headSha: 'f300000000000000000000000000000000000003',
    headBranch: 'main',
    mockUrlResponses: {
      html: [
        '<!doctype html><html><head><title>Hardened App</title>',
        '<meta property="og:title" content="Hardened App">',
        '<meta property="og:image" content="https://hardened-demo.example.com/og.png">',
        '</head><body><script src="/_next/static/chunks/main.js"></script></body></html>',
      ].join(''),
      headers: {
        'Content-Type': 'text/html',
        'Strict-Transport-Security': 'max-age=63072000; includeSubDomains',
        'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'",
        'X-Frame-Options': 'DENY',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'strict-origin-when-cross-origin',
      },
      chunks: {
        'https://hardened-demo.example.com/_next/static/chunks/main.js':
          'export const app = { name: "Hardened", publicKey: "pk_live_safe_client_only" };',
      },
    },
    files: {
      'package.json': JSON.stringify(
        {
          name: 'hardened-starter',
          version: '1.0.0',
          dependencies: { zod: '^4.6.7' },
        },
        null,
        2,
      ),
      'package-lock.json': '{"lockfileVersion":3}',
      'src/app/api/webhooks/github/route.ts': [
        "import crypto from 'node:crypto';",
        'export async function POST(req: Request) {',
        "  const sig = req.headers.get('x-hub-signature-256') ?? '';",
        "  const expected = crypto.createHmac('sha256', process.env.GITHUB_WEBHOOK_SECRET ?? '').update(await req.text()).digest('hex');",
        '  return new Response(sig && expected ? "ok" : "unauthorized", { status: 200 });',
        '}',
        '',
      ].join('\n'),
    },
    mockNpmResponses: {
      zod: { status: 200, body: { name: 'zod', version: '4.6.7' } },
    },
    mockOsvBatchResponse: { results: [{ vulns: [] }] },
  },
};
