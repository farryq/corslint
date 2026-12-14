import type { HeaderFinding, HeaderReport, Severity } from "./auditor.js";

const SEV_ICON: Record<Severity, string> = {
  critical: "[CRIT]",
  high: "[HIGH]",
  medium: "[MED ]",
  low: "[LOW ]",
};

export function renderTerminal(report: HeaderReport): string {
  const lines = [
    `corslint — ${report.scannedFiles} file(s), ${report.totalFindings} finding(s)`,
    `  critical=${report.bySeverity.critical}  high=${report.bySeverity.high}  medium=${report.bySeverity.medium}  low=${report.bySeverity.low}`,
    "",
  ];
  if (report.findings.length === 0) {
    lines.push("OK: No CORS, CSP, or HTTP security header issues found.");
    return lines.join("\n");
  }
  for (const f of report.findings) {
    lines.push(`${SEV_ICON[f.severity]} ${f.rule}  ${f.file}:${f.line}`);
    lines.push(`       ${f.message}`);
    lines.push(`       Fix: ${f.fix}`);
  }
  return lines.join("\n");
}

export function renderSarif(report: HeaderReport): string {
  const levelMap: Record<Severity, "error" | "warning" | "note"> = {
    critical: "error",
    high: "error",
    medium: "warning",
    low: "note",
  };
  return JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "corslint",
              version: "0.4.0",
              informationUri: "https://github.com/farryq/corslint",
            },
          },
          results: report.findings.map((f: HeaderFinding) => ({
            ruleId: f.rule,
            level: levelMap[f.severity],
            message: { text: `${f.message} Fix: ${f.fix}` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: f.file },
                  region: { startLine: Math.max(1, f.line) },
                },
              },
            ],
          })),
        },
      ],
    },
    null,
    2
  );
}

export function renderMarkdown(report: HeaderReport): string {
  const header = [
    `### corslint Audit Summary`,
    `- **Files scanned**: ${report.scannedFiles}`,
    `- **Findings**: ${report.totalFindings} (critical: ${report.bySeverity.critical}, high: ${report.bySeverity.high}, medium: ${report.bySeverity.medium}, low: ${report.bySeverity.low})`,
    "",
  ];
  if (report.findings.length === 0) {
    header.push("✅ No issues found.");
    return header.join("\n");
  }
  header.push("| Severity | Rule | Location | Message |");
  header.push("| :--- | :--- | :--- | :--- |");
  for (const f of report.findings) {
    header.push(`| **${f.severity.toUpperCase()}** | \`${f.rule}\` | \`${f.file}:${f.line}\` | ${f.message.replace(/\|/g, "\\|")} |`);
  }
  return header.join("\n");
}
