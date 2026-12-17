import ts from 'typescript';
import type { DraftAuditFinding } from './live-prober';

const TS_JS_RE = /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i;
const TEST_FILE_RE = /(?:^|\/)(?:tests?|__tests__|fixtures?)\/|\.(?:test|spec|fixtures?)\./i;
const API_ROUTE_RE = /(?:^|\/)(?:app\/api\/.+\/route|pages\/api\/.+|routes?\/.+webhook.*)\.(?:ts|tsx|js|jsx|mjs)$/i;
const WORKFLOW_YML_RE = /^\.github\/workflows\/.+\.(?:ya?ml)$/i;

const LITERAL_SECRET_PATTERNS: Array<{ id: string; title: string; regex: RegExp }> = [
  {
    id: 'openai_anthropic_secret',
    title: 'Hardcoded LLM API secret in source literal',
    regex: /\b(?:sk-ant-api03-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|sk-(?:live-)?[A-Za-z0-9]{32,})\b/,
  },
  {
    id: 'stripe_live_secret',
    title: 'Hardcoded Stripe live secret key in source literal',
    regex: /\b[rs]k_live_[0-9A-Za-z]{20,}\b/,
  },
  {
    id: 'github_pat_literal',
    title: 'Hardcoded GitHub token in source literal',
    regex: /\b(?:ghp_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{24,}|gho_[A-Za-z0-9]{24,})\b/,
  },
  {
    id: 'aws_access_key',
    title: 'Hardcoded AWS access key in source literal',
    regex: /\bAKIA[0-9A-Z]{16}\b/,
  },
  {
    id: 'pem_private_key',
    title: 'Hardcoded PEM private key literal in source',
    regex: /-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----/,
  },
];

const AUTH_VERIFICATION_MARKERS = [
  'timingSafeEqual',
  'verifyWebhookSignature',
  'verifyGitHubWebhookSignature',
  'webhooks.constructEvent',
  'verifyWebhook',
  'x-hub-signature',
  'stripe-signature',
  'svix-signature',
  'x-relayops-signature',
  'signatureHeader',
  'WebhookAuthError',
  'hmac',
  'sha256',
  'authorization',
  'CRON_SECRET',
  'WEBHOOK_HMAC_SECRET',
  'GITHUB_WEBHOOK_SECRET',
  'getSession',
  'getServerSession',
  'currentUser',
  'requireAuth',
];

function getScriptKind(filePath: string): ts.ScriptKind {
  const lower = filePath.toLowerCase();
  if (lower.endsWith('.tsx')) return ts.ScriptKind.TSX;
  if (lower.endsWith('.jsx')) return ts.ScriptKind.JSX;
  if (lower.endsWith('.js') || lower.endsWith('.mjs') || lower.endsWith('.cjs')) {
    return ts.ScriptKind.JS;
  }
  return ts.ScriptKind.TS;
}

function getLineNumber(sf: ts.SourceFile, node: ts.Node): number {
  return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
}

function importsChildProcess(sf: ts.SourceFile): { hasModule: boolean; importedExecNames: Set<string> } {
  let hasModule = false;
  const importedExecNames = new Set<string>();

  for (const stmt of sf.statements) {
    if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) continue;
    const mod = stmt.moduleSpecifier.text;
    if (mod === 'child_process' || mod === 'node:child_process') {
      hasModule = true;
      const named = stmt.importClause?.namedBindings;
      if (named && ts.isNamedImports(named)) {
        for (const el of named.elements) {
          const orig = el.propertyName?.text ?? el.name.text;
          if (orig === 'exec' || orig === 'execSync') {
            importedExecNames.add(el.name.text);
          }
        }
      }
      if (stmt.importClause?.name) {
        importedExecNames.add(stmt.importClause.name.text);
      }
    }
  }

  return { hasModule, importedExecNames };
}

function isStaticStringLiteral(node: ts.Expression | undefined): boolean {
  if (!node) return false;
  return ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node);
}

function auditWorkflowYaml(filePath: string, content: string): DraftAuditFinding[] {
  const findings: DraftAuditFinding[] = [];
  const hasPrTarget = /\bpull_request_target\b/.test(content);
  const checksOutPrHead =
    /github\.event\.pull_request\.head\.(?:sha|ref)/.test(content) &&
    /actions\/checkout/i.test(content);

  if (hasPrTarget && checksOutPrHead) {
    findings.push({
      category: 'workflow_risk',
      severity: 'CRITICAL',
      title: 'Dangerous GitHub Workflow pull_request_target with untrusted PR head checkout',
      evidence: `${filePath} runs pull_request_target and checks out github.event.pull_request.head`,
      filePath,
      lineNumber: 1,
      deductionPoints: 30,
      fixGuidance:
        'Use standard pull_request trigger for untrusted forks or avoid checking out untrusted PR head refs inside privileged pull_request_target jobs.',
      patchable: false,
    });
  }

  const lines = content.split(/\r?\n/);
  const exprRe =
    /\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|head_commit\.message|review\.body)[^}]*\}\}/;
  for (let i = 0; i < lines.length; i += 1) {
    if (exprRe.test(lines[i]!)) {
      findings.push({
        category: 'workflow_risk',
        severity: 'HIGH',
        title: 'Untrusted GitHub event payload interpolated directly in workflow shell',
        evidence: `${filePath}:${i + 1} -> ${lines[i]!.trim().slice(0, 120)}`,
        filePath,
        lineNumber: i + 1,
        deductionPoints: 18,
        fixGuidance:
          'Pass untrusted github.event values via an env: variable and reference "$VAR" cleanly instead of inline ${{ ... }} interpolation.',
        patchable: false,
      });
      break;
    }
  }

  return findings;
}

export function auditRepoFilesWithAst(
  files: Array<{ filePath: string; content: string }>,
): { scannedFiles: number; findings: DraftAuditFinding[] } {
  const findings: DraftAuditFinding[] = [];
  let scannedFiles = 0;
  let silentCatchCount = 0;

  for (const file of files) {
    const cleanPath = file.filePath.replace(/\\/g, '/').replace(/^(?:\.\/|\/)+/, '');

    if (WORKFLOW_YML_RE.test(cleanPath)) {
      scannedFiles += 1;
      findings.push(...auditWorkflowYaml(cleanPath, file.content));
      continue;
    }

    if (!TS_JS_RE.test(cleanPath)) continue;
    scannedFiles += 1;

    const sf = ts.createSourceFile(cleanPath, file.content, ts.ScriptTarget.Latest, true, getScriptKind(cleanPath));
    const { hasModule: usesChildProcess, importedExecNames } = importsChildProcess(sf);
    const isTestFile = TEST_FILE_RE.test(cleanPath);

    let hasMutationExport = false;
    let mutationLine = 1;

    // Check API/Webhook export presence cleanly
    for (const stmt of sf.statements) {
      const modifiers = ts.canHaveModifiers(stmt) ? ts.getModifiers(stmt) : undefined;
      const isExported = Boolean(modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));
      if (!isExported) continue;

      if (ts.isFunctionDeclaration(stmt) && stmt.name) {
        if (['POST', 'PUT', 'DELETE', 'PATCH'].includes(stmt.name.text)) {
          hasMutationExport = true;
          mutationLine = getLineNumber(sf, stmt);
        }
      } else if (ts.isVariableStatement(stmt)) {
        for (const decl of stmt.declarationList.declarations) {
          if (ts.isIdentifier(decl.name) && ['POST', 'PUT', 'DELETE', 'PATCH'].includes(decl.name.text)) {
            hasMutationExport = true;
            mutationLine = getLineNumber(sf, stmt);
          }
        }
      }
    }

    if (hasMutationExport && API_ROUTE_RE.test(cleanPath) && cleanPath.toLowerCase().includes('webhook')) {
      const lowerSrc = file.content.toLowerCase();
      const hasVerification = AUTH_VERIFICATION_MARKERS.some((marker) =>
        lowerSrc.includes(marker.toLowerCase()),
      );
      if (!hasVerification) {
        findings.push({
          category: 'ast_security',
          severity: 'HIGH',
          title: 'Webhook POST route appears to lack HMAC signature / auth verification',
          evidence: `${cleanPath}:${mutationLine} exports mutating webhook handler without signature verification markers`,
          filePath: cleanPath,
          lineNumber: mutationLine,
          deductionPoints: 20,
          fixGuidance:
            'Verify X-Hub-Signature-256 / Stripe-Signature using crypto.timingSafeEqual against raw request body before parsing or mutating state.',
          patchable: false,
        });
      }
    }

    const walk = (node: ts.Node): void => {
      // 1. Direct eval(...) call
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'eval') {
        const ln = getLineNumber(sf, node);
        findings.push({
          category: 'ast_security',
          severity: 'HIGH',
          title: 'Dynamic code execution via eval()',
          evidence: `${cleanPath}:${ln} -> ${node.getText(sf).slice(0, 100)}`,
          filePath: cleanPath,
          lineNumber: ln,
          deductionPoints: 18,
          fixGuidance: 'Replace eval() with safe JSON parsing or deterministic data lookups.',
          patchable: false,
        });
      }

      // 2. new Function(...) dynamic code generation
      if (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'Function') {
        const ln = getLineNumber(sf, node);
        findings.push({
          category: 'ast_security',
          severity: 'HIGH',
          title: 'Dynamic code construction via new Function()',
          evidence: `${cleanPath}:${ln} -> ${node.getText(sf).slice(0, 100)}`,
          filePath: cleanPath,
          lineNumber: ln,
          deductionPoints: 18,
          fixGuidance: 'Avoid runtime code compilation with new Function().',
          patchable: false,
        });
      }

      // 3. child_process command execution with dynamic template/var (never triggers on RegExp.exec)
      if (usesChildProcess && ts.isCallExpression(node)) {
        const callee = node.expression;
        let isShellExec = false;
        if (ts.isIdentifier(callee) && importedExecNames.has(callee.text)) {
          isShellExec = true;
        } else if (
          ts.isPropertyAccessExpression(callee) &&
          (callee.name.text === 'exec' || callee.name.text === 'execSync') &&
          ts.isIdentifier(callee.expression) &&
          importedExecNames.has(callee.expression.text)
        ) {
          isShellExec = true;
        }

        if (isShellExec && !isStaticStringLiteral(node.arguments[0])) {
          const ln = getLineNumber(sf, node);
          findings.push({
            category: 'ast_security',
            severity: 'CRITICAL',
            title: 'Dynamic shell execution via child_process.exec() (command injection sink)',
            evidence: `${cleanPath}:${ln} -> ${node.getText(sf).slice(0, 100)}`,
            filePath: cleanPath,
            lineNumber: ln,
            deductionPoints: 25,
            fixGuidance: 'Switch from shell exec() string interpolation to execFile() / spawn() with argument arrays and shell: false.',
            patchable: false,
          });
        }
      }

      // 4. Template interpolation inside sql.raw(`...${userInput}...`)
      if (
        ts.isCallExpression(node) &&
        ts.isPropertyAccessExpression(node.expression) &&
        node.expression.name.text === 'raw' &&
        node.expression.expression.getText(sf) === 'sql' &&
        node.arguments[0] &&
        ts.isTemplateExpression(node.arguments[0])
      ) {
        const ln = getLineNumber(sf, node);
        findings.push({
          category: 'ast_security',
          severity: 'CRITICAL',
          title: 'Interpolated template inside sql.raw() (SQL injection risk)',
          evidence: `${cleanPath}:${ln} -> ${node.getText(sf).slice(0, 100)}`,
          filePath: cleanPath,
          lineNumber: ln,
          deductionPoints: 25,
          fixGuidance: 'Use parameterized sql`... ${param}` tagged queries instead of sql.raw template interpolation.',
          patchable: false,
        });
      }

      // 5. React dangerouslySetInnerHTML & DOM innerHTML/outerHTML assignment sinks
      if (ts.isJsxAttribute(node) && node.name.getText(sf) === 'dangerouslySetInnerHTML') {
        const ln = getLineNumber(sf, node);
        findings.push({
          category: 'ast_security',
          severity: 'MEDIUM',
          title: 'Unescaped HTML injection sink (dangerouslySetInnerHTML)',
          evidence: `${cleanPath}:${ln} uses dangerouslySetInnerHTML`,
          filePath: cleanPath,
          lineNumber: ln,
          deductionPoints: 8,
          fixGuidance: 'Render structured React JSX nodes or sanitize HTML with DOMPurify before passing to dangerouslySetInnerHTML.',
          patchable: false,
        });
      }

      if (
        ts.isBinaryExpression(node) &&
        node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
        ts.isPropertyAccessExpression(node.left) &&
        (node.left.name.text === 'innerHTML' || node.left.name.text === 'outerHTML') &&
        !isStaticStringLiteral(node.right)
      ) {
        const ln = getLineNumber(sf, node);
        findings.push({
          category: 'ast_security',
          severity: 'MEDIUM',
          title: `Dynamic DOM XSS assignment (.${node.left.name.text} = ...)`,
          evidence: `${cleanPath}:${ln} -> ${node.getText(sf).slice(0, 100)}`,
          filePath: cleanPath,
          lineNumber: ln,
          deductionPoints: 10,
          fixGuidance: 'Use textContent/createElement or sanitize HTML via DOMPurify before assigning innerHTML.',
          patchable: false,
        });
      }

      // 6. Empty catch {} blocks (strictly ignores non-empty blocks & regex/comments; capped noise)
      if (ts.isCatchClause(node) && node.block.statements.length === 0 && !isTestFile && silentCatchCount < 2) {
        silentCatchCount += 1;
        const ln = getLineNumber(sf, node);
        findings.push({
          category: 'ast_security',
          severity: 'LOW',
          title: 'Silent empty catch {} block swallows runtime errors',
          evidence: `${cleanPath}:${ln} has an empty catch block`,
          filePath: cleanPath,
          lineNumber: ln,
          deductionPoints: 2,
          fixGuidance: 'Handle, log, or rethrow the caught failure explicitly so runtime bugs fail visibly.',
          patchable: false,
        });
      }

      // 7. Hardcoded secret string literals ONLY (explicitly skips RegularExpressionLiteral & test files)
      if (!isTestFile && (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node))) {
        const text = node.text;
        for (const pat of LITERAL_SECRET_PATTERNS) {
          const match = pat.regex.exec(text);
          if (match) {
            const ln = getLineNumber(sf, node);
            const raw = match[0];
            const redacted = raw.length <= 20 ? `${raw.slice(0, 4)}...${raw.slice(-2)}` : `${raw.slice(0, 6)}...${raw.slice(-4)}`;
            findings.push({
              category: 'ast_security',
              severity: 'CRITICAL',
              title: pat.title,
              evidence: `${cleanPath}:${ln} contains hardcoded literal (${redacted})`,
              filePath: cleanPath,
              lineNumber: ln,
              deductionPoints: 30,
              fixGuidance: 'Move the credential out of source code into environment variables and rotate the exposed key.',
              patchable: false,
            });
            break;
          }
        }
      }

      ts.forEachChild(node, walk);
    };

    walk(sf);
  }

  return { scannedFiles, findings };
}
