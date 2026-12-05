# Code Scanner

**Find security problems in your code with Claude, without paying for Claude to read every file.**

Code Scanner is an [MCP](https://modelcontextprotocol.io) server. It runs **9 security scanners on your own computer**, merges their results into one short, ranked list, and gives that list to Claude (or any AI app that supports MCP). Claude then looks closely only at the problems that matter.

> **Tested on [OWASP Juice Shop](https://github.com/juice-shop/juice-shop)** (1,498 files, about 1 million tokens of code): the full scan took 66 seconds on a laptop, and the summary Claude read was about **1,100 tokens**.

---

## Why use it?

When you ask an AI to "check my code for security problems", it has to **read your files**. On a big project that uses a lot of tokens (and money), it's slow, and the AI can still miss things.

Code Scanner does the reading **on your computer, for free**:

| Without Code Scanner | With Code Scanner |
|---|---|
| The AI reads your files | Scanners read your files locally (0 tokens) |
| Can cost hundreds of thousands of tokens | The AI gets a short list (about 1,000–2,000 tokens) |
| The AI reads whole files | The AI sees ~15 lines around each problem |
| Every scan starts from zero | Only changed files are scanned again (seconds) |
| Same false alarms every time | False alarms you dismiss stay hidden |

## What it finds

| Problem | Examples | Scanners used |
|---|---|---|
| **Dangerous code** | SQL injection, command injection, `eval`, XSS, path traversal, SSRF, unsafe pickle/YAML, weak crypto | Semgrep, Bandit (Python), gosec (Go) |
| **AI / LLM risks** | AI output run as code or shell commands, MCP tools that run shell commands, `trust_remote_code=True`, unsafe `torch.load` | Code Scanner's own rules |
| **Leaked secrets** | API keys, tokens, passwords, private keys | Gitleaks, TruffleHog, Semgrep |
| **Vulnerable libraries** | Old packages with known CVEs, plus the version to upgrade to | OSV-Scanner, Trivy |
| **Risky infrastructure** | Public S3 buckets, SSH open to the internet, containers running as root | Trivy, Checkov |
| **Sensitive files** | `.env`, `id_rsa`, `*.pem`, Terraform state, credential files | Code Scanner |
| **Places to check by hand** | Web routes with no login check, "get record by id" routes (IDOR), admin actions | Code Scanner's risk map |

---

## Get started

Works on **macOS and Linux**. On Windows, use [WSL](https://learn.microsoft.com/windows/wsl/install).

### Step 1: Install uv

[uv](https://docs.astral.sh/uv/) installs Code Scanner and the right Python version for you.

```bash
# macOS
brew install uv

# macOS or Linux
curl -LsSf https://astral.sh/uv/install.sh | sh
```

### Step 2: Install Code Scanner

```bash
uv tool install -p 3.13 git+https://github.com/mzaincodes/code-scanner.git
```

This already includes **Semgrep**, **Bandit** and Code Scanner's own checks, so it works right away.

### Step 3 (recommended): Add the other scanners

More scanners find more problems. Code Scanner uses whichever ones are installed and skips the rest.

```bash
brew install gitleaks trufflehog osv-scanner trivy gosec
uv tool install -p 3.12 checkov
```

No Homebrew? Each tool has a download on its GitHub releases page. Then check what's installed:

```bash
code-scanner doctor
```

### Step 4: Connect it to your AI app

**Claude Code:** run this once, and it works in every project:

```bash
claude mcp add --scope user code-scanner -- code-scanner serve
```

Run `claude mcp list` to check. You should see `code-scanner: ✔ Connected`.

**Claude Desktop, Cursor and other MCP apps:** add this to the app's MCP settings file. For Claude Desktop on macOS, that's `~/Library/Application Support/Claude/claude_desktop_config.json`. For Cursor, it's `~/.cursor/mcp.json`. Then restart the app.

```json
{
  "mcpServers": {
    "code-scanner": {
      "command": "/full/path/to/code-scanner",
      "args": ["serve", "--project", "/full/path/to/your/project"]
    }
  }
}
```

Run `which code-scanner` to get the full path for `"command"`.

---

## How to use it

Open your project in Claude and ask in plain words:

- *"Scan this project for security problems."*
- *"Explain the worst one and fix it."*
- *"Show me the risky parts of the code and check them for missing login checks."*
- *"F-3a9c1d is a false alarm, the input is already checked. Dismiss it."*
- *"Scan again."* (only changed files are checked)

In Claude Code you can also type **`/mcp__code-scanner__scan-and-review`** for a full guided review.

### What happens behind the scenes

```
You: "Scan this project for security problems"
  │
  ▼
Claude ──► Code Scanner (on your computer)
             1. finds your code files (skips node_modules, build folders, etc.)
             2. skips files that haven't changed since last time
             3. runs all installed scanners in parallel
             4. merges duplicates, ranks by danger, hides secrets
        ◄── a short ranked list
  │
  ▼
Claude: "Found 3 critical problems. The worst is SQL injection in
         app.py line 24, reachable from the /user route. Want me to fix it?"
```

### The tools Claude gets

| Tool | What it does |
|---|---|
| `scan` | Scans the project and returns a short ranked summary |
| `list_findings` | Lists problems, filtered by severity, type, folder or scanner |
| `show_finding` | Shows one problem: the code around it, why it's dangerous, how to fix it |
| `risk_map` | Points to the functions most worth checking by hand (outside input + dangerous actions) |
| `dismiss_finding` | Hides a false alarm and saves the reason, so your team sees it too |

---

## Try it on a demo app

Code Scanner can create a small app with **28 security bugs planted on purpose** (Python, JavaScript, Go, Docker, Terraform, Kubernetes). All its secrets are fake.

```bash
code-scanner demo ~/codescan-demo
code-scanner scan ~/codescan-demo
code-scanner risk-map ~/codescan-demo
```

The answer key is in `~/codescan-demo/PLANTED_BUGS.md`. Then open Claude Code in that folder and ask: *"Scan this project for security problems and explain the top 5."*

> The very first scan takes a few minutes, because Trivy downloads its vulnerability database and Semgrep downloads its rules. After that, a full scan takes seconds.

---

## Use it from the terminal

You don't need an AI app to use it:

| Command | What it does |
|---|---|
| `code-scanner scan [folder]` | Scan and show a summary. `--all` re-scans everything. `--min-severity medium` shows more |
| `code-scanner list [folder]` | List all problems. Filters: `--kind secret`, `--category sql-injection`, `--file-prefix src/` |
| `code-scanner show F-xxxxxx` | One problem in detail. `--whole-function` shows the whole function |
| `code-scanner risk-map [folder]` | Functions worth checking by hand |
| `code-scanner dismiss F-xxxxxx --reason "..."` | Hide a false alarm. `--rule` hides everything from that rule |
| `code-scanner doctor` | Show which scanners are installed and how to install the rest |
| `code-scanner demo [folder]` | Create the demo app |
| `code-scanner init` | Create a settings file with every option explained |
| `code-scanner update-rules` | Download the latest Semgrep rules now |

**In CI:** `code-scanner scan --all --fail-on high --sarif results.sarif` fails the build when high or critical problems are found. It also writes a SARIF file that you can upload to GitHub code scanning.

---

## Settings (optional)

Code Scanner keeps its data in a `.codescan/` folder inside your project:

| File | What it is | Commit to git? |
|---|---|---|
| `cache.db` | Saved results, so repeat scans are fast | No (ignored automatically) |
| `baseline.yml` | False alarms you dismissed, with reasons | Yes, so your team shares it |
| `config.yml` | Your settings (run `code-scanner init` to create it) | Yes |

Example `config.yml`:

```yaml
skip:                     # folders/files to ignore (same style as .gitignore)
  - legacy/
  - "**/*.generated.ts"
min_severity: high        # lowest level shown in summaries: critical | high | medium | low
engines:                  # turn scanners on or off
  trufflehog: false
semgrep_profile: standard # fast | standard | deep
semgrep_rules: [p/django] # extra Semgrep rule packs or your own rule files
budget_tokens: 2000       # max size of each reply to the AI
```

---

## Common questions

**Does my code leave my computer?**
No. All scanning happens on your machine. OSV-Scanner sends only library **names and versions** (never code) to Google's free vulnerability database. TruffleHog runs with live checking **turned off**, so found secrets are never sent anywhere.

**Will Claude see my passwords?**
No. Secrets are masked everywhere (`AKIA****`), only masked values are saved, and private keys are never shown.

**Can a bad repository trick Claude through code comments?**
Code snippets are clearly marked as untrusted data, and Claude is told never to follow instructions found inside them.

**Does it find every security problem?**
No tool does. Scanners are great at known patterns: injection, leaked keys, old libraries, bad configs. They're weak at logic mistakes like *"can one user see another user's data?"*. That's what `risk_map` is for: it shows Claude the few places worth checking by hand. For important apps, still get a professional security review.

**A scanner isn't installed. Will it still work?**
Yes. It uses the scanners you have and tells you what's missing. Run `code-scanner doctor`.

**Is it free?**
Yes. Code Scanner and all the scanners it uses are free. Semgrep's ready-made rules are free for scanning your own code. Read their license before building a paid product on top of them.

**How do I update or remove it?**

```bash
# update
uv tool install --force -p 3.13 git+https://github.com/mzaincodes/code-scanner.git

# remove
claude mcp remove code-scanner -s user
uv tool uninstall code-scanner
```

---

## Contributing

```bash
git clone https://github.com/mzaincodes/code-scanner.git
cd code-scanner
uv sync
uv run pytest -m "not integration"   # fast unit tests
uv run pytest                        # all tests, including real scanner runs and the MCP server
```

Each scanner is one small "engine" class in `src/code_scanner/engines/`. To add a scanner:
1. Say which files it should look at.
2. Run the tool.
3. Turn its output into the shared `Finding` format.
4. Add it to `all_engines()`.

Caching, merging, ranking, secret masking and the MCP tools then work for it automatically.

## License

[MIT](LICENSE)
