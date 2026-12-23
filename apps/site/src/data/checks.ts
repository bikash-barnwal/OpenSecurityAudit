/** The examples are titles and severities of real rules, from src/opensecurityaudit/core/registry.py. */
export const checks = [
  { title: "Your own code", examples: [{ name: "Outside input is part of the SQL text", severity: "critical" }, { name: "Token signature is not checked", severity: "critical" }] },
  { title: "Packages", examples: [{ name: "Package version with a flaw that attackers use", severity: "critical" }, { name: "Package name looks like a popular one", severity: "high" }] },
  { title: "Secrets", examples: [{ name: "Private key in the repository", severity: "critical" }, { name: "Secret in the Git history", severity: "high" }] },
  { title: "Pipelines", examples: [{ name: "Privileged workflow runs a stranger’s code", severity: "critical" }, { name: "Job token can write to everything", severity: "medium" }] },
  { title: "Cloud and containers", examples: [{ name: "Storage open to the public", severity: "high" }, { name: "Cloud role trusts any GitHub repository", severity: "critical" }] },
  { title: "AI tools", examples: [{ name: "AI coding agent hook runs a command", severity: "high" }, { name: "Hidden or hostile instructions for an AI agent", severity: "high" }] },
] as const;

export const languages = {
  full: ["Python", "JavaScript", "TypeScript"],
  partial: ["Go", "Java", "PHP", "Ruby", "C#"],
} as const;
