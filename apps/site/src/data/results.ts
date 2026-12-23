/** From docs/RESULTS.md, measured on December 23, 2026 with the Real-Vuln-Benchmark. */
export const results = [
  { set: "Python, 26 classic apps", right: 86, found: 19 },
  { set: "Python, 40 AI-written apps", right: 89, found: 29 },
  { set: "JavaScript, 17 classic apps", right: 63, found: 13 },
  { set: "JavaScript, 57 AI-written apps", right: 64, found: 16 },
] as const;

export const limits = [
  { icon: "hidden", title: "Misses most flaws", text: "Have a person review too." },
  { icon: "alert", title: "“Possible” is a question", text: "6 to 7 of 10 don’t match a known flaw." },
  { icon: "person", title: "Can’t know your rules", text: "Such as who may see which invoice." },
  { icon: "laptop", title: "Linux and WSL 2", text: "Not tested on macOS. Finds little in Java." },
] as const;
