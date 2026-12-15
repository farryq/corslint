import { describe, expect, it } from "vitest";
import { lintHeadersContent } from "../src/auditor.js";

describe("corslint v0.5.0 clickjacking & referrer rules", () => {
  it("flags frame-ancestors * and Referrer-Policy: unsafe-url", () => {
    const src = `res.setHeader("Content-Security-Policy", "frame-ancestors *");\nres.setHeader("Referrer-Policy", "unsafe-url");\n`;
    const findings = lintHeadersContent(src, "server.ts");
    expect(findings.some((f) => f.rule === "HDR009-CLICKJACKING-FRAME-WILDCARD")).toBe(true);
    expect(findings.some((f) => f.rule === "HDR010-REFERRER-UNSAFE-URL")).toBe(true);
  });
});
