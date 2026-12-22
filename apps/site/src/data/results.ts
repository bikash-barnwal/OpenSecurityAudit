/** From docs/RESULTS.md, measured on December 22, 2026 with the Real-Vuln-Benchmark. */
export const results = [
  { set: "Python, 13 classic apps", right: 85, found: 24 },
  { set: "Python, 40 AI-written apps", right: 88, found: 26 },
  { set: "JavaScript, 12 classic apps", right: 52, found: 11 },
  { set: "JavaScript, 26 AI-written apps", right: 58, found: 17 },
] as const;

export const limits = [
  "Most flaws in a real application are not found, by this tool or by any other scanner in the comparison. Use it next to a review by a person.",
  "About half of the findings marked “possible” are wrong. That is why they are kept apart from strong evidence.",
  "It can’t know your business rules, such as who may see which invoice.",
  "It runs on Linux and on Windows with WSL 2. macOS hasn’t been tested.",
] as const;
