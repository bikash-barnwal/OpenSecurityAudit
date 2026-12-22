export const steps = [
  { title: "You start it", text: "One command in your project folder. No account and no key." },
  { title: "It checks your machine", text: "It needs Linux, or Windows with WSL 2. If something is missing, it tells you what." },
  { title: "The sandbox closes", text: "The scanner locks itself in, then tries to break out. If it can reach the network or write to your code, the scan stops." },
  { title: "Your code is read", text: "It is read once, never run and never changed. A digest before and after proves that." },
  { title: "The report opens", text: "Each finding shows the place, the reason, the way to fix it, and how sure the tool is." },
] as const;
