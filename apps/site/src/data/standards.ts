import type { Shape } from "../components/Glyph.astro";

/**
 * How many entries of each list have at least one rule, counted in src/opensecurityaudit/core/registry.py
 * for version 1.2.1 on December 23, 2026. It says that something is checked, not that all of it is found.
 */
export const lists = [
  { name: "OWASP Top 10", edition: "2025", about: "Web applications", covered: 10 },
  { name: "OWASP API Security", edition: "2023", about: "APIs", covered: 8 },
  { name: "OWASP LLM Applications", edition: "2026", about: "Apps with AI inside", covered: 7 },
  { name: "OWASP CI/CD Risks", edition: "1.0", about: "Build pipelines", covered: 7 },
  { name: "OWASP Agentic Applications", edition: "2026", about: "AI agents", covered: 5 },
] as const;

export const numbers = [
  { value: 180, label: "rules, each tied to an OWASP risk" },
  { value: 94, label: "kinds of weakness (CWE)" },
  { value: 92, label: "OWASP ASVS 5.0 requirements touched" },
] as const;

/** Checked on December 23, 2026: PCI DSS 4.0.1, ISO/IEC 27001:2022, NIST SP 800-218 version 1.1, Regulation (EU) 2024/2847. */
export const rulesOfOthers: readonly { name: string; asks: string; where: string; gives: string; icon: Shape }[] = [
  { name: "PCI DSS 4.0.1", asks: "Review custom code before release", where: "6.2.3", gives: "Audit report", icon: "file" },
  { name: "ISO 27001:2022", asks: "Secure coding and security testing", where: "A.8.28, A.8.29", gives: "Audit report", icon: "file" },
  { name: "NIST SSDF 1.1", asks: "Analyze code to find weaknesses", where: "PW.7", gives: "SARIF results", icon: "code" },
  { name: "EU Cyber Resilience Act", asks: "List the parts of your software", where: "Annex I, Part II", gives: "CycloneDX SBOM", icon: "list" },
];
