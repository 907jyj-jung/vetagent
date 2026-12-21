import { RULE_CATALOG } from "./rules.js";
function toSarifLevel(sev) {
    if (sev === "CRITICAL" || sev === "HIGH")
        return "error";
    if (sev === "MEDIUM")
        return "warning";
    return "note";
}
function toSecuritySeverity(sev) {
    switch (sev) {
        case "CRITICAL":
            return "9.5";
        case "HIGH":
            return "7.5";
        case "MEDIUM":
            return "5.0";
        case "LOW":
            return "2.5";
        case "INFO":
            return "1.0";
    }
}
const VERY_HIGH_PRECISION_RULES = new Set(["VET-001", "VET-004", "VET-010", "VET-011", "VET-012", "VET-013"]);
/**
 * Exports an AuditReport as OASIS SARIF 2.1.0 JSON compatible with GitHub Code Scanning.
 */
export function exportSarif(report) {
    const rules = Object.values(RULE_CATALOG).map((r) => ({
        id: r.id,
        name: r.title,
        shortDescription: { text: r.title },
        fullDescription: { text: r.description },
        helpUri: `https://github.com/907jyj-jung/vetagent#${r.id.toLowerCase()}`,
        help: { text: r.remediation },
        defaultConfiguration: {
            level: toSarifLevel(r.severity),
        },
        properties: {
            tags: ["security", "ai-agent", r.category, r.owaspLlm, r.cwe],
            severity: r.severity,
            precision: VERY_HIGH_PRECISION_RULES.has(r.id) ? "very-high" : "high",
            "security-severity": toSecuritySeverity(r.severity),
        },
    }));
    const results = report.findings.map((f) => ({
        ruleId: f.ruleId,
        level: toSarifLevel(f.severity),
        message: {
            text: f.decodedPayload ? `${f.evidence} Decoded payload: ${f.decodedPayload}` : f.evidence,
        },
        locations: [
            {
                physicalLocation: {
                    artifactLocation: { uri: f.file },
                    region: {
                        startLine: Math.max(1, f.line),
                        snippet: { text: f.snippet },
                    },
                },
            },
        ],
        properties: {
            surface: f.surface,
            severity: f.severity,
            owaspLlm: f.owaspLlm,
            cwe: f.cwe,
            "security-severity": toSecuritySeverity(f.severity),
        },
    }));
    return {
        $schema: "https://json.schemastore.org/sarif-2.1.0.json",
        version: "2.1.0",
        runs: [
            {
                tool: {
                    driver: {
                        name: "vetagent",
                        version: report.engineVersion,
                        informationUri: "https://github.com/907jyj-jung/vetagent",
                        rules,
                    },
                },
                results,
            },
        ],
    };
}
