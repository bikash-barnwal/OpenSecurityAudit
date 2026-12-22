export const checks = [
  { title: "Your own code", text: "Injection, unsafe file access, weak login checks, broken encryption. Python, JavaScript and TypeScript are followed across files." },
  { title: "Packages", text: "Known flaws, hostile packages and unsafe lockfiles in eight package systems." },
  { title: "Secrets", text: "Keys, passwords and tokens, also in old commits if you ask for it. They are masked in every report." },
  { title: "Pipelines", text: "GitHub Actions and GitLab jobs that let strangers run code or read secrets." },
  { title: "Cloud and containers", text: "Docker, Kubernetes, Terraform and nginx settings that open too much." },
  { title: "AI tools", text: "Agent hooks, MCP servers and prompts that can turn an assistant against you." },
] as const;

export const languages = {
  full: ["Python", "JavaScript", "TypeScript"],
  partial: ["Go", "Java", "PHP", "Ruby", "C#"],
} as const;
