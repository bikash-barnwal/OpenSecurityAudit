export const product = {
  name: "OpenSecurityAudit",
  title: "OpenSecurityAudit: find security flaws in your code",
  description:
    "Scans your code for security flaws on your own machine. The code is never uploaded, changed or run.",
  owner: "Bikash Prasad Barnwal",
  repository: "https://github.com/bikash-barnwal/OpenSecurityAudit",
  package: "https://www.npmjs.com/package/opensecurityaudit",
  wordmark: "OpenSecurityAudit",
  email: "bikashprasadbarnwal@gmail.com",
} as const;

export const sections = [
  { id: "report", label: "The report" },
  { id: "how", label: "Try to break it" },
  { id: "video", label: "Video" },
  { id: "checks", label: "Checks" },
  { id: "results", label: "Results" },
  { id: "standards", label: "Standards" },
  { id: "start", label: "Install" },
  { id: "versions", label: "Versions" },
] as const;
