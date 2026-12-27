It is also on [Agensi](https://www.agensi.io/skills/job-ready-github-repo-review), free to use.

# Job-Ready Repo Review

An agent skill that reviews a GitHub repository the way a recruiter and a technical interviewer would, before you put the link on your CV.

It works with agents that support the [SKILL.md](SKILL.md) format, such as Claude Code, Codex CLI and Cursor. The check script also runs on its own.

## What it checks

- Leaked keys and passwords, old commits included
- Saved personal data, such as chat history or user files
- README commands that point to files in another folder
- README claims and results that the code does not back up
- Duplicate files, caches and other clutter
- Missing requirements, license, tests and `.gitignore`

## Use it with an agent

Copy this folder into your agent's skills folder. For Claude Code:

```bash
git clone https://github.com/Metoolok/job-ready-repo-review.git ~/.claude/skills/job-ready-repo-review
```

Then ask: *"Review this repo before I put it on my CV."*

## Use only the script

You need Python 3.10+ and git. There is nothing to install.

```bash
python scripts/repo_check.py /path/to/your/repo
```

Add `--json` for machine-readable output, or `--no-history` to skip old commits.

Example output, shortened, with the project name changed:

```text
house-prices: 12 tracked files, 1.3 MB, 6 commits, history scanned

== VERIFY ==
- claims: README reports results: R² Score: ~0.93. Compare with these files.  [models/metrics.json]

== CONSIDER ==
- readme: No screenshot, video or demo link.  [README.md]
- project: No LICENSE file. Without one, others may not reuse the code.
```

In this case `metrics.json` said 0.889, so the README had to be corrected.

## Limits

- The key search uses patterns. It can miss a secret or flag a harmless string.
- Import and dependency checks cover Python only. The other checks work for any language.
- The script only reads. It never runs the project, changes a file or uses the network.

## Testing

Tested on eight repositories, including Flask, Requests, Express and nanoGPT.

## License

[MIT](LICENSE)
