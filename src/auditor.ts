import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium" | "low";

export interface HeaderFinding {
  file: string;
  line: number;
  rule: string;
  severity: Severity;
  message: string;
  fix: string;
}

export interface HeaderReport {
  scannedFiles: number;
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  findings: HeaderFinding[];
}

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".venv", "__pycache__", ".next"]);
const TARGET_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".json", ".toml", ".conf", ".py", ".yaml", ".yml"]);

export function lintHeadersContent(content: string, fileLabel = "server.ts"): HeaderFinding[] {
  const findings: HeaderFinding[] = [];
  const lines = content.split(/\r?\n/);

  const hasWildcardOrigin =
    /Access-Control-Allow-Origin['":\s=]+['"]?\*['"]?/i.test(content) ||
    /\borigin\s*:\s*(?:['"]\*['"]|true\b)/.test(content) ||
    /\ballow_origins\s*=\s*\[\s*['"]\*['"]\s*\]/.test(content);
  const hasCredentialsTrue =
    /Access-Control-Allow-Credentials['":\s=]+['"]?true['"]?/i.test(content) ||
    /\b(?:credentials|allow_credentials)\s*[:=]\s*true\b/i.test(content);

  if (hasWildcardOrigin && hasCredentialsTrue) {
    findings.push({
      file: fileLabel,
      line: 1,
      rule: "HDR001-CORS-WILDCARD-CREDENTIALS",
      severity: "critical",
      message: "Wildcard/permissive CORS origin combined with credentials: true exposes authenticated endpoints to cross-origin attacks.",
      fix: "Use an explicit allowlist of trusted origins when credentials are enabled.",
    });
  }

  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#")) return;

    if (
      /Access-Control-Allow-Origin/i.test(raw) &&
      /(?:req\.headers\.origin|req\.get\(['"]origin['"]\)|\$http_origin|request\.headers\.get\(['"]origin['"]\))/i.test(raw)
    ) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "HDR002-CORS-REFLECT-ORIGIN",
        severity: "critical",
        message: "CORS header directly reflects untrusted request Origin header without allowlist validation.",
        fix: "Validate the incoming Origin against a strict static allowlist before echoing it.",
      });
    }

    if (/Content-Security-Policy/i.test(raw) && /'unsafe-inline'/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "HDR003-CSP-UNSAFE-INLINE",
        severity: "high",
        message: "Content-Security-Policy allows 'unsafe-inline', weakening XSS protection.",
        fix: "Replace 'unsafe-inline' with cryptographic nonces ('nonce-...') or SHA-256 hashes.",
      });
    }

    if (/Content-Security-Policy/i.test(raw) && /'unsafe-eval'/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "HDR004-CSP-UNSAFE-EVAL",
        severity: "high",
        message: "Content-Security-Policy allows 'unsafe-eval', enabling dynamic code execution via eval()/Function().",
        fix: "Remove 'unsafe-eval' and eliminate runtime eval() dependencies.",
      });
    }

    const hstsMatch = raw.match(/Strict-Transport-Security[^;\n]*max-age=(\d+)/i);
    if (hstsMatch && Number(hstsMatch[1]) < 15552000) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "HDR005-HSTS-SHORT-MAX-AGE",
        severity: "medium",
        message: `HSTS max-age=${hstsMatch[1]} is below the recommended 6-month (15552000s) minimum.`,
        fix: "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
      });
    }

    if (/\bX-Powered-By\b/i.test(raw) && !/disable|remove|delete|off|false/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "HDR006-X-POWERED-BY-EXPOSED",
        severity: "low",
        message: "X-Powered-By header exposes server/framework stack fingerprint.",
        fix: "Disable X-Powered-By (e.g. app.disable('x-powered-by') or poweredByHeader: false).",
      });
    }

    if (/Set-Cookie/i.test(raw) && (!/HttpOnly/i.test(raw) || !/Secure/i.test(raw))) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "HDR007-COOKIE-MISSING-FLAGS",
        severity: "high",
        message: "Set-Cookie header is missing HttpOnly and/or Secure attribute.",
        fix: "Append '; HttpOnly; Secure; SameSite=Lax' to session and auth cookies.",
      });
    }

    if (/(?:Access-Control-Allow-Origin|origin|allow_origins)[^\n]*['"]null['"]/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "HDR008-CORS-NULL-ORIGIN",
        severity: "high",
        message: 'CORS allows "null" origin, which can be spoofed via sandboxed iframes.',
        fix: 'Remove "null" from allowed CORS origins.',
      });
    }

    if (/frame-ancestors[^;\n]*\*/i.test(raw) || /X-Frame-Options['":,\s=]+['"]?ALLOWALL/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "HDR009-CLICKJACKING-FRAME-WILDCARD",
        severity: "high",
        message: "Permissive frame-ancestors * or X-Frame-Options ALLOWALL exposes the app to clickjacking.",
        fix: "Set frame-ancestors 'self' (or 'none') and X-Frame-Options: DENY.",
      });
    }

    if (/Referrer-Policy['":,\s=]+['"]?unsafe-url/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "HDR010-REFERRER-UNSAFE-URL",
        severity: "medium",
        message: "Referrer-Policy: unsafe-url leaks full URL paths and query tokens to third-party origins.",
        fix: "Use Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
      });
    }
  });

  return findings;
}

export function buildReport(findings: HeaderFinding[], scannedFiles: number): HeaderReport {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) bySeverity[f.severity]++;
  return { scannedFiles, totalFindings: findings.length, bySeverity, findings };
}

export function auditPath(targetPath: string): HeaderReport {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  const files: string[] = [];

  if (stat.isFile()) {
    files.push(abs);
  } else {
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (SKIP_DIRS.has(entry.name)) continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (
          entry.isFile() &&
          (TARGET_EXTS.has(path.extname(entry.name).toLowerCase()) || entry.name === "_headers")
        ) {
          files.push(full);
        }
      }
    };
    walk(abs);
  }

  const baseDir = stat.isDirectory() ? abs : path.dirname(abs);
  const findings: HeaderFinding[] = [];
  for (const fp of files.sort()) {
    const rel = path.relative(baseDir, fp) || path.basename(fp);
    findings.push(...lintHeadersContent(fs.readFileSync(fp, "utf8"), rel));
  }
  return buildReport(findings, files.length);
}

export function buildDemoReport(): HeaderReport {
  const demoServer = `app.use(cors({ origin: "*", credentials: true }));
res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
res.setHeader("Content-Security-Policy", "default-src 'self' 'unsafe-inline' 'unsafe-eval'");
res.setHeader("Strict-Transport-Security", "max-age=3600");
res.setHeader("Set-Cookie", "sid=abc123; Path=/");
`;
  return buildReport(lintHeadersContent(demoServer, "src/server.ts"), 1);
}
