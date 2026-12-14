import { describe, expect, it } from "vitest";
import { buildDemoReport, lintHeadersContent } from "../src/auditor.js";
import { renderSarif } from "../src/reporter.js";

describe("corslint", () => {
  it("catches wildcard+credentials, origin reflection, unsafe CSP, short HSTS, and weak cookies", () => {
    const rep = buildDemoReport();
    const rules = new Set(rep.findings.map((f) => f.rule));
    expect(rules.has("HDR001-CORS-WILDCARD-CREDENTIALS")).toBe(true);
    expect(rules.has("HDR002-CORS-REFLECT-ORIGIN")).toBe(true);
    expect(rules.has("HDR003-CSP-UNSAFE-INLINE")).toBe(true);
    expect(rules.has("HDR004-CSP-UNSAFE-EVAL")).toBe(true);
    expect(rules.has("HDR005-HSTS-SHORT-MAX-AGE")).toBe(true);
    expect(rules.has("HDR007-COOKIE-MISSING-FLAGS")).toBe(true);
    const sarif = JSON.parse(renderSarif(rep));
    expect(sarif.version).toBe("2.1.0");
  });

  it("catches null CORS origin and exposed X-Powered-By", () => {
    const findings = lintHeadersContent(
      'res.setHeader("Access-Control-Allow-Origin", "null");\nres.setHeader("X-Powered-By", "Express");\n',
      "app.ts"
    );
    expect(findings.some((f) => f.rule === "HDR008-CORS-NULL-ORIGIN")).toBe(true);
    expect(findings.some((f) => f.rule === "HDR006-X-POWERED-BY-EXPOSED")).toBe(true);
  });
});
