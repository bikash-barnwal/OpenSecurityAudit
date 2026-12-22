export const product = {
  name: "OpenSecurityAudit",
  title: "OpenSecurityAudit: find security flaws in your code",
  description:
    "Scans your code for security flaws on your own machine. The code is never uploaded, changed or run.",
  owner: "Bikash Prasad Barnwal",
  repository: "https://github.com/bikash-barnwal/OpenSecurityAudit",
  wordmark: "OPEN SECURITY CODE",
  email: "bikashprasadbarnwal@gmail.com",
} as const;

export const accessLink = `mailto:${product.email}?subject=${encodeURIComponent("Early access to OpenSecurityAudit")}`;

export const sections = [
  { id: "how", label: "How it works" },
  { id: "start", label: "Start" },
  { id: "package", label: "npm package" },
  { id: "checks", label: "Checks" },
  { id: "results", label: "Results" },
  { id: "versions", label: "Versions" },
] as const;
