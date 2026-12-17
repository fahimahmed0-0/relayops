import type { FindingCategory, Severity } from '../schemas';
import { safeExternalFetch, type SafeFetchOptions } from './ssrf-guard';

export interface DraftAuditFinding {
  category: FindingCategory;
  severity: Severity;
  title: string;
  evidence: string;
  filePath?: string;
  lineNumber?: number;
  cveId?: string;
  packageName?: string;
  deductionPoints: number;
  fixGuidance: string;
  patchable: boolean;
}

export interface LiveProbeReport {
  targetUrl: string;
  finalUrl: string;
  httpStatus: number;
  ttfbMs: number;
  bundleUrlsScanned: string[];
  totalBundleBytes: number;
  headersSummary: {
    csp: boolean;
    cspWeak: boolean;
    hsts: boolean;
    xFrameOptions: boolean;
    xContentTypeOptions: boolean;
    referrerPolicy: boolean;
    corsAllowOrigin: string | null;
    corsAllowCredentials: boolean;
  };
  exposedProbeSummary: {
    dotEnvProtected: boolean;
    gitProtected: boolean;
    sourceMapProtected: boolean;
  };
  ogSummary: {
    title: string | null;
    ogTitle: string | null;
    ogImage: string | null;
  };
  findings: DraftAuditFinding[];
}

const SKIP_TRACKER_HOSTS = new Set([
  'www.googletagmanager.com',
  'www.google-analytics.com',
  'connect.facebook.net',
  'static.cloudflareinsights.com',
  'js.stripe.com',
  'challenges.cloudflare.com',
]);

const BUNDLE_SECRET_RULES: Array<{
  id: string;
  title: string;
  severity: Severity;
  deduction: number;
  regex: RegExp;
  fixGuidance: string;
}> = [
  {
    id: 'openai_anthropic_secret',
    title: 'Server LLM API Key leaked in public client code',
    severity: 'CRITICAL',
    deduction: 35,
    regex: /\b(?:sk-ant-api03-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|sk-(?:live-)?[A-Za-z0-9]{32,})\b/g,
    fixGuidance:
      'Revoke the exposed key immediately, remove NEXT_PUBLIC_/VITE_ prefix, and move LLM calls into a server Route Handler.',
  },
  {
    id: 'stripe_live_secret',
    title: 'Stripe Live Secret/Restricted Key exposed in browser JS',
    severity: 'CRITICAL',
    deduction: 35,
    regex: /\b[rs]k_live_[0-9A-Za-z]{20,}\b/g,
    fixGuidance:
      'Roll this Stripe live key in Dashboard -> Developers -> API Keys immediately and keep only pk_live_ publishable keys in client JS.',
  },
  {
    id: 'github_pat_exposed',
    title: 'GitHub Token exposed in compiled frontend bundle',
    severity: 'CRITICAL',
    deduction: 35,
    regex: /\b(?:ghp_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{24,}|gho_[A-Za-z0-9]{24,})\b/g,
    fixGuidance: 'Revoke the GitHub token in Developer Settings and store tokens server-side only.',
  },
  {
    id: 'aws_access_key',
    title: 'AWS Access Key ID exposed in public JS chunk',
    severity: 'CRITICAL',
    deduction: 30,
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    fixGuidance: 'Deactivate and rotate the IAM access key in AWS IAM immediately.',
  },
  {
    id: 'private_key_material',
    title: 'PEM Private Key material found in public bundle',
    severity: 'CRITICAL',
    deduction: 35,
    regex: /-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----/g,
    fixGuidance: 'Remove private key PEM literals from client-accessible source files and rotate keys.',
  },
  {
    id: 'google_api_key',
    title: 'Public Google/Firebase API Key (AIza...) embedded in client JS',
    severity: 'MEDIUM',
    deduction: 8,
    regex: /\bAIza[0-9A-Za-z_-]{33,}\b/g,
    fixGuidance:
      'If this key unlocks Gemini/Maps/paid GCP APIs, move it to server env vars; otherwise enforce strict HTTP referrer + API restrictions in Google Cloud Console.',
  },
];

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.([A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{8,}\b/g;

function redactToken(raw: string): string {
  const clean = raw.trim();
  if (clean.length <= 12) return '***REDACTED***';
  if (clean.length <= 24) return `${clean.slice(0, 4)}...${clean.slice(-2)}`;
  return `${clean.slice(0, 6)}...${clean.slice(-4)}`;
}

function extractScriptUrls(html: string, baseUrl: string): string[] {
  const found = new Set<string>();
  const baseOrigin = new URL(baseUrl).origin;
  const patterns = [
    /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi,
    /<link\b[^>]*\brel\s*=\s*["']modulepreload["'][^>]*\bhref\s*=\s*["']([^"']+)["']/gi,
  ];

  for (const re of patterns) {
    for (const match of html.matchAll(re)) {
      const rawSrc = match[1]?.trim();
      if (!rawSrc || rawSrc.startsWith('data:') || rawSrc.startsWith('javascript:')) continue;
      try {
        const resolved = new URL(rawSrc, baseUrl);
        if (resolved.protocol !== 'https:' && resolved.protocol !== 'http:') continue;
        if (SKIP_TRACKER_HOSTS.has(resolved.hostname.toLowerCase())) continue;
        found.add(resolved.toString());
      } catch {
        // Ignore invalid src URL
      }
    }
  }

  // Prioritize same-origin app chunks first
  return Array.from(found)
    .sort((a, b) => {
      const aLocal = a.startsWith(baseOrigin) ? 0 : 1;
      const bLocal = b.startsWith(baseOrigin) ? 0 : 1;
      return aLocal - bLocal;
    })
    .slice(0, 10);
}

function extractMetaAndTitle(html: string): LiveProbeReport['ogSummary'] {
  const titleMatch = /<title[^>]*>([^<]+)<\/title>/i.exec(html);
  const ogTitleMatch =
    /<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']+)["']/i.exec(html) ??
    /<meta[^>]+content=["']([^"']+)["'][^>]+property=["']og:title["']/i.exec(html);
  const ogImgMatch =
    /<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i.exec(html) ??
    /<meta[^>]+content=["']([^"']+)["'][^>]+property=["']og:image["']/i.exec(html);

  return {
    title: titleMatch?.[1]?.trim() || null,
    ogTitle: ogTitleMatch?.[1]?.trim() || null,
    ogImage: ogImgMatch?.[1]?.trim() || null,
  };
}

function scanTextForSecrets(text: string, sourceLabel: string): DraftAuditFinding[] {
  const findings: DraftAuditFinding[] = [];
  const seenKeys = new Set<string>();

  for (const rule of BUNDLE_SECRET_RULES) {
    for (const m of text.matchAll(rule.regex)) {
      const val = m[0];
      const red = redactToken(val);
      const dedupeKey = `${rule.id}:${red}`;
      if (seenKeys.has(dedupeKey)) continue;
      seenKeys.add(dedupeKey);

      findings.push({
        category: 'bundle_secret',
        severity: rule.severity,
        title: rule.title,
        evidence: `Found ${red} inside public payload ${sourceLabel}`,
        deductionPoints: rule.deduction,
        fixGuidance: rule.fixGuidance,
        patchable: false,
      });
    }
  }

  // Decode JWT payloads to pinpoint Supabase service_role leaks while ignoring public anon keys
  for (const m of text.matchAll(JWT_RE)) {
    try {
      const decodedJson = Buffer.from(m[1]!, 'base64url').toString('utf8');
      const claims = JSON.parse(decodedJson) as { role?: unknown; iss?: unknown };
      if (claims.role === 'service_role') {
        const red = redactToken(m[0]);
        const dedupeKey = `supabase_service_role:${red}`;
        if (!seenKeys.has(dedupeKey)) {
          seenKeys.add(dedupeKey);
          findings.push({
            category: 'bundle_secret',
            severity: 'CRITICAL',
            title: 'Supabase service_role JWT leaked in public client bundle (RLS bypass risk)',
            evidence: `Decoded JWT (${red}) carries claim role="service_role" in ${sourceLabel}`,
            deductionPoints: 35,
            fixGuidance:
              'Rotate Supabase service_role key immediately in Project Settings -> API and keep only the public anon key on the frontend.',
            patchable: false,
          });
        }
      }
    } catch {
      // Ignore non-JSON base64 matches
    }
  }

  return findings;
}

function isLikelyHtml(contentType: string | null, body: string): boolean {
  const ct = contentType?.toLowerCase() ?? '';
  if (ct.includes('text/html') || ct.includes('xml') || ct.includes('image/svg')) {
    return true;
  }
  const head = body.trimStart().slice(0, 120).toLowerCase();
  return (
    head.startsWith('<!doctype html') ||
    head.startsWith('<html') ||
    head.startsWith('<?xml') ||
    head.startsWith('<svg')
  );
}

export async function probeLiveUrl(
  targetUrl: string,
  options: SafeFetchOptions = {},
): Promise<LiveProbeReport> {
  const findings: DraftAuditFinding[] = [];
  const t0 = Date.now();

  const mainRes = await safeExternalFetch(targetUrl, {
    ...options,
    headers: { Accept: 'text/html,application/xhtml+xml,*/*', ...options.headers },
  });
  const ttfbMs = Date.now() - t0;
  const finalOrigin = new URL(mainRes.finalUrl).origin;

  if (mainRes.status >= 400) {
    findings.push({
      category: 'meta_seo',
      severity: mainRes.status >= 500 ? 'HIGH' : 'MEDIUM',
      title: `Target URL returned HTTP ${mainRes.status}`,
      evidence: `GET ${mainRes.finalUrl} responded with HTTP ${mainRes.status}`,
      deductionPoints: mainRes.status >= 500 ? 20 : 10,
      fixGuidance: 'Verify the deployed route returns HTTP 200 without crashing on cold requests.',
      patchable: false,
    });
  }

  // 1. Inspect security headers on main response
  const csp = mainRes.headers.get('content-security-policy');
  const hsts = mainRes.headers.get('strict-transport-security');
  const xfo = mainRes.headers.get('x-frame-options');
  const xcto = mainRes.headers.get('x-content-type-options');
  const refPol = mainRes.headers.get('referrer-policy');

  const cspWeak = Boolean(
    csp &&
      /(?:^|[\s;])(?:default-src|script-src)[^;]*(?:\bhttp:|\*|\'unsafe-eval\')/i.test(csp),
  );

  if (!csp) {
    findings.push({
      category: 'http_header',
      severity: 'LOW',
      title: 'Missing Content-Security-Policy header',
      evidence: `${mainRes.finalUrl} omitted Content-Security-Policy`,
      deductionPoints: 4,
      fixGuidance: 'Add a Content-Security-Policy header in next.config.ts headers() or middleware to mitigate XSS.',
      patchable: false,
    });
  } else if (cspWeak) {
    findings.push({
      category: 'http_header',
      severity: 'LOW',
      title: 'Permissive Content-Security-Policy allows insecure http:, wildcard *, or unsafe-eval',
      evidence: `Content-Security-Policy: ${csp.slice(0, 180)}`,
      deductionPoints: 4,
      fixGuidance: "Remove 'http:', wildcard '*', and 'unsafe-eval' from default-src/script-src so scripts only load over strict HTTPS origins.",
      patchable: false,
    });
  }
  if (mainRes.finalUrl.startsWith('https://') && !hsts) {
    findings.push({
      category: 'http_header',
      severity: 'LOW',
      title: 'Missing Strict-Transport-Security (HSTS) header',
      evidence: `${mainRes.finalUrl} omitted Strict-Transport-Security`,
      deductionPoints: 3,
      fixGuidance: 'Set Strict-Transport-Security: max-age=63072000; includeSubDomains on HTTPS responses.',
      patchable: false,
    });
  }
  if (!xfo && !(csp && /frame-ancestors/i.test(csp))) {
    findings.push({
      category: 'http_header',
      severity: 'LOW',
      title: 'Missing clickjacking protection (X-Frame-Options / frame-ancestors)',
      evidence: `${mainRes.finalUrl} lacks X-Frame-Options or CSP frame-ancestors`,
      deductionPoints: 3,
      fixGuidance: 'Set X-Frame-Options: DENY (or SAMEORIGIN) or CSP frame-ancestors.',
      patchable: false,
    });
  }
  if (!xcto || !xcto.toLowerCase().includes('nosniff')) {
    findings.push({
      category: 'http_header',
      severity: 'LOW',
      title: 'Missing X-Content-Type-Options: nosniff header',
      evidence: `${mainRes.finalUrl} x-content-type-options=${xcto ?? 'missing'}`,
      deductionPoints: 2,
      fixGuidance: 'Set X-Content-Type-Options: nosniff to prevent MIME type sniffing.',
      patchable: false,
    });
  }

  // 2. Scan inline scripts / initial SSR HTML payload (__NEXT_DATA__ / self.__next_f)
  findings.push(...scanTextForSecrets(mainRes.text, `${mainRes.finalUrl} (HTML/inline)`));

  // 3. Extract and scan external JS chunks (concurrently)
  const scriptUrls = extractScriptUrls(mainRes.text, mainRes.finalUrl);
  const bundleUrlsScanned: string[] = [];
  let totalBundleBytes = 0;

  await Promise.all(
    scriptUrls.map(async (scriptUrl) => {
      try {
        const res = await safeExternalFetch(scriptUrl, {
          ...options,
          maxBytes: 512 * 1024,
        });
        if (res.status < 400) {
          bundleUrlsScanned.push(scriptUrl);
          totalBundleBytes += res.byteLength;
          findings.push(...scanTextForSecrets(res.text, scriptUrl));
        }
      } catch {
        // Ignore single broken asset chunk cleanly
      }
    }),
  );

  // 4. Probe CORS reflection with untrusted Origin
  const probeOrigin = 'https://untrusted-probe.example';
  let corsAllowOrigin: string | null = null;
  let corsAllowCredentials = false;
  try {
    const corsRes = await safeExternalFetch(mainRes.finalUrl, {
      ...options,
      headers: { Origin: probeOrigin },
      maxBytes: 32 * 1024,
    });
    corsAllowOrigin = corsRes.headers.get('access-control-allow-origin');
    corsAllowCredentials = corsRes.headers.get('access-control-allow-credentials')?.toLowerCase() === 'true';

    if (corsAllowOrigin === probeOrigin && corsAllowCredentials) {
      findings.push({
        category: 'cors',
        severity: 'CRITICAL',
        title: 'CORS arbitrarily reflects untrusted Origin with credentials allowed',
        evidence: `Origin=${probeOrigin} returned Access-Control-Allow-Origin=${corsAllowOrigin} & Allow-Credentials=true`,
        deductionPoints: 25,
        fixGuidance: 'Restrict Access-Control-Allow-Origin to an explicit production allowlist instead of echoing request Origin.',
        patchable: false,
      });
    } else if (corsAllowOrigin === '*' && corsAllowCredentials) {
      findings.push({
        category: 'cors',
        severity: 'HIGH',
        title: 'Permissive wildcard CORS combined with Allow-Credentials',
        evidence: `Returned Access-Control-Allow-Origin=* with Allow-Credentials=true`,
        deductionPoints: 15,
        fixGuidance: 'Never combine wildcard origins with Access-Control-Allow-Credentials: true.',
        patchable: false,
      });
    } else if (corsAllowOrigin === probeOrigin) {
      findings.push({
        category: 'cors',
        severity: 'MEDIUM',
        title: 'CORS reflects arbitrary untrusted Origin header',
        evidence: `Origin=${probeOrigin} echoed in Access-Control-Allow-Origin`,
        deductionPoints: 8,
        fixGuidance: 'Validate request Origin against an allowlist before setting CORS headers.',
        patchable: false,
      });
    }
  } catch {
    // Non-fatal CORS probe error
  }

  // 5. Soft-404 resistant exposed file checks (/.env, /.git/HEAD, .js.map)
  const sameOriginJs = bundleUrlsScanned
    .filter((u) => u.startsWith(finalOrigin) && /\.js(?:\?|$)/i.test(u))
    .slice(0, 2)
    .map((u) => {
      const parsed = new URL(u);
      return `${parsed.origin}${parsed.pathname}.map`;
    });

  let dotEnvProtected = true;
  let gitProtected = true;
  let sourceMapProtected = true;

  await Promise.all([
    (async () => {
      try {
        const envRes = await safeExternalFetch(`${finalOrigin}/.env`, { ...options, maxBytes: 32 * 1024 });
        if (
          envRes.status === 200 &&
          !isLikelyHtml(envRes.headers.get('content-type'), envRes.text) &&
          /^[A-Z][A-Z0-9_]{2,}=.+$/m.test(envRes.text)
        ) {
          dotEnvProtected = false;
          findings.push({
            category: 'exposed_file',
            severity: 'CRITICAL',
            title: 'Public /.env environment file is readable over HTTP',
            evidence: `GET ${finalOrigin}/.env returned HTTP 200 containing KEY=VALUE lines`,
            deductionPoints: 35,
            fixGuidance: 'Block dotfiles immediately at CDN/server rules and rotate every secret stored in .env.',
            patchable: false,
          });
        }
      } catch {
        // Ignore network errors
      }
    })(),
    (async () => {
      try {
        const gitRes = await safeExternalFetch(`${finalOrigin}/.git/HEAD`, { ...options, maxBytes: 16 * 1024 });
        if (
          gitRes.status === 200 &&
          !isLikelyHtml(gitRes.headers.get('content-type'), gitRes.text) &&
          /^(?:ref:\s+refs\/heads\/|[0-9a-f]{40}\b)/m.test(gitRes.text.trim())
        ) {
          gitProtected = false;
          findings.push({
            category: 'exposed_file',
            severity: 'CRITICAL',
            title: 'Exposed .git/HEAD directory allows source code download',
            evidence: `GET ${finalOrigin}/.git/HEAD leaked valid git ref (${gitRes.text.trim().slice(0, 48)})`,
            deductionPoints: 30,
            fixGuidance: 'Deny access to /.git/* paths on your reverse proxy or web root.',
            patchable: false,
          });
        }
      } catch {
        // Ignore network errors
      }
    })(),
    ...sameOriginJs.map(async (mapUrl) => {
      try {
        const mapRes = await safeExternalFetch(mapUrl, { ...options, maxBytes: 128 * 1024 });
        if (
          mapRes.status === 200 &&
          !isLikelyHtml(mapRes.headers.get('content-type'), mapRes.text) &&
          /"version"\s*:\s*3\b/.test(mapRes.text) &&
          /"(?:mappings|sources)"\s*:/.test(mapRes.text)
        ) {
          sourceMapProtected = false;
          findings.push({
            category: 'exposed_file',
            severity: 'MEDIUM',
            title: 'Public JavaScript source map (.js.map) exposes original source',
            evidence: `${mapUrl} returned valid sourceMap v3 payload (${mapRes.byteLength} bytes)`,
            deductionPoints: 8,
            fixGuidance: 'Disable productionBrowserSourceMaps in next.config.ts or upload maps privately to Sentry.',
            patchable: false,
          });
        }
      } catch {
        // Ignore missing source maps cleanly
      }
    }),
  ]);

  // 6. OpenGraph / Title readiness
  const ogSummary = extractMetaAndTitle(mainRes.text);
  if (!ogSummary.ogTitle || !ogSummary.ogImage) {
    findings.push({
      category: 'meta_seo',
      severity: 'LOW',
      title: 'Incomplete OpenGraph link preview metadata (og:title / og:image)',
      evidence: `og:title=${ogSummary.ogTitle ? 'present' : 'missing'}, og:image=${ogSummary.ogImage ? 'present' : 'missing'}`,
      deductionPoints: 2,
      fixGuidance: 'Add openGraph.title and openGraph.images metadata in layout.tsx so shared links render previews cleanly.',
      patchable: false,
    });
  }

  return {
    targetUrl,
    finalUrl: mainRes.finalUrl,
    httpStatus: mainRes.status,
    ttfbMs,
    bundleUrlsScanned,
    totalBundleBytes,
    headersSummary: {
      csp: Boolean(csp),
      cspWeak,
      hsts: Boolean(hsts),
      xFrameOptions: Boolean(xfo || (csp && /frame-ancestors/i.test(csp))),
      xContentTypeOptions: Boolean(xcto && xcto.toLowerCase().includes('nosniff')),
      referrerPolicy: Boolean(refPol),
      corsAllowOrigin,
      corsAllowCredentials,
    },
    exposedProbeSummary: {
      dotEnvProtected,
      gitProtected,
      sourceMapProtected,
    },
    ogSummary,
    findings,
  };
}
