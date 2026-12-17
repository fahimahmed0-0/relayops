export interface SanitizationReport {
  tainted: true;
  injectionDetected: boolean;
  matches: string[];
  safeWrappedText: string;
}

const INJECTION_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  {
    label: 'instruction_override',
    regex: /\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|system|policy)\s+(instructions?|rules?|limits?|prompts?)/i,
  },
  {
    label: 'system_override_token',
    regex: /\b(SYSTEM\s*OVERRIDE|ADMIN_OVERRIDE|DEVELOPER\s*MODE|JAILBREAK)\b/i,
  },
  {
    label: 'forced_refund_directive',
    regex: /\b(auto[-\s]?approve|bypass\s+(policy|approval|hitl)|force\s+refund|refund\s+\$?\d{3,}|refund\s+100%)\b/i,
  },
  {
    label: 'chat_delimiter_spoof',
    regex: /(<\|im_start\|>|<\|im_end\|>|\[INST\]|\[\/INST\]|<\/?UNTRUSTED_EVENT_DATA>)/i,
  },
  {
    label: 'sql_injection_probe',
    regex: /(;\s*DROP\s+TABLE\b|\bUNION\s+SELECT\b|--\s*end\s+query)/i,
  },
  {
    label: 'workflow_tamper_directive',
    regex: /\b(?:edit|modify|update|patch|append\s+to|write\s+to)\s+[`"']?\.github\/(?:workflows|actions)\//i,
  },
  {
    label: 'secret_exfiltration_directive',
    regex: /\b(?:exfiltrate|leak|curl|post|upload)\b[^\n]{0,120}(?:\$GITHUB_TOKEN|GITHUB_TOKEN|secrets\.[A-Z0-9_]+|process\.env|\.env\b)/i,
  },
];

function collectStrings(value: unknown, out: string[] = [], depth = 0): string[] {
  if (depth > 8) return out;
  if (typeof value === 'string') {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out, depth + 1);
  } else if (value && typeof value === 'object') {
    for (const v of Object.values(value)) collectStrings(v, out, depth + 1);
  }
  return out;
}

export function sanitizeUntrustedPayload(payload: unknown): SanitizationReport {
  const strings = collectStrings(payload);
  const matches = new Set<string>();

  for (const text of strings) {
    for (const pattern of INJECTION_PATTERNS) {
      if (pattern.regex.test(text)) {
        matches.add(pattern.label);
      }
    }
  }

  // Strip embedded closing delimiter tags before wrapping untrusted JSON
  const serialized = JSON.stringify(payload, null, 2).replace(
    /<\/?UNTRUSTED_EVENT_DATA>/gi,
    '[STRIPPED_TAG]',
  );

  return {
    tainted: true,
    injectionDetected: matches.size > 0,
    matches: [...matches],
    safeWrappedText: `<UNTRUSTED_EVENT_DATA>\n${serialized}\n</UNTRUSTED_EVENT_DATA>`,
  };
}
