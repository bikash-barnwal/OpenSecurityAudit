/** From docs/RESULTS.md, measured on December 23, 2026 with the Real-Vuln-Benchmark. */
export const results = [
  { set: "Python, 26 classic apps", right: 86, found: 19 },
  { set: "Python, 40 AI-written apps", right: 89, found: 29 },
  { set: "JavaScript, 17 classic apps", right: 63, found: 13 },
  { set: "JavaScript, 57 AI-written apps", right: 64, found: 16 },
] as const;

export const limits = [
  "Most flaws in a real application are not found. In Java it finds very few. Use it next to a review by a person.",
  "Most findings marked “possible” didn’t match a known flaw: 6 of 10 in Python, 7 of 10 in JavaScript. That is why they are kept apart from strong evidence.",
  "It can’t know your business rules, such as who may see which invoice.",
  "It runs on Linux and on Windows with WSL 2. macOS hasn’t been tested.",
] as const;
