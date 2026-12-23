export const film = {
  file: "/video/explainer.mp4",
  poster: "/video/poster.jpg",
  captions: "/video/explainer.vtt",
  length: "1:49",
  /** Seconds, from the timing of the narration. */
  chapters: [
    { title: "The problem", text: "One line leaks every customer", at: 0 },
    { title: "The scan", text: "Locked in, then it reads", at: 33 },
    { title: "The report", text: "What to fix first", at: 67 },
    { title: "The fix", text: "One line changed, trick blocked", at: 81 },
  ],
} as const;
