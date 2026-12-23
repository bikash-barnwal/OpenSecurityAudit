/** Taken from examples/report, the scan of a sample app that has flaws on purpose. */
export interface Finding {
  id: string;
  title: string;
  severity: "Critical" | "High";
  certainty: "Strong evidence" | "Possible";
  file: string;
  firstLine: number;
  flawedLine: number;
  code: readonly string[];
  impact: string;
  fix: string;
  check?: string;
}

export const findings: readonly Finding[] = [
  {
    id: "SEC-003",
    title: "Outside input is part of the SQL text",
    severity: "Critical",
    certainty: "Strong evidence",
    file: "api/app.py",
    firstLine: 24,
    flawedLine: 26,
    code: ["@app.route(\"/user\")", "def user():", "    cursor.execute(\"SELECT * FROM users WHERE id = \" + request.args[\"id\"])", "    return \"ok\""],
    impact: "The attacker reads or changes data across the database.",
    fix: "Pass the value as a parameter and never join it into the text.",
    check: "Send a single quote. The answer has to be a normal result or a clean 400, not a database error.",
  },
  {
    id: "SEC-001",
    title: "Token signature is not checked",
    severity: "Critical",
    certainty: "Strong evidence",
    file: "api/app.py",
    firstLine: 93,
    flawedLine: 95,
    code: ["@app.route(\"/token\")", "def token():", "    return jwt.decode(request.args[\"t\"], options={\"verify_signature\": False})"],
    impact: "Anyone can write their own token and log in as any user.",
    fix: "Use the verifying function, with a fixed algorithm and your key.",
    check: "Change one letter in a token. The answer has to be 401.",
  },
  {
    id: "SEC-002",
    title: "Privileged workflow runs a stranger’s code",
    severity: "Critical",
    certainty: "Strong evidence",
    file: ".github/workflows/review.yml",
    firstLine: 7,
    flawedLine: 10,
    code: ["    steps:", "      - uses: actions/checkout@v5", "        with:", "          ref: ${{ github.event.pull_request.head.sha }}"],
    impact: "A pull request from anyone can steal the secrets and change the repository.",
    fix: "Use the pull_request trigger for everything that runs the change.",
    check: "Open a test pull request from a fork that prints the names of its variables. No secret may be there.",
  },
  {
    id: "SEC-004",
    title: "Outside input reaches a shell command",
    severity: "Critical",
    certainty: "Strong evidence",
    file: "api/app.py",
    firstLine: 30,
    flawedLine: 32,
    code: ["@app.route(\"/ping\")", "def ping():", "    return subprocess.check_output(\"ping -c 1 \" + request.args[\"host\"], shell=True)"],
    impact: "The attacker runs commands on the server with the application’s rights.",
    fix: "Pass a fixed program and an argument list without a shell.",
  },
  {
    id: "SEC-023",
    title: "Route changes data without a login check",
    severity: "High",
    certainty: "Possible",
    file: "api/app.py",
    firstLine: 45,
    flawedLine: 46,
    code: ["@app.route(\"/load\", methods=[\"POST\"])", "def load():", "    return str(pickle.loads(request.data))"],
    impact: "The tool sees no login check here, but one may exist outside this code.",
    fix: "Confirm whether a gateway, shared middleware or a database policy enforces this. If not, define the rule and where it belongs.",
  },
];

export const report = {
  total: 43,
  seconds: 8.7,
  counts: [
    { name: "critical", value: 7 },
    { name: "high", value: 16 },
    { name: "medium", value: 14 },
    { name: "low", value: 6 },
  ],
  digest: "d15d7861e782ef1c0a1794031fa8b2546b0e7948cabf20eeb3e2ecf03eef935f",
} as const;
