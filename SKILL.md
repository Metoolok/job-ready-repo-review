---
name: job-ready-repo-review
description: Reviews a GitHub repository the way a recruiter and a technical interviewer would, before the user puts it on a CV or sends it with an application. Checks for leaked keys (old commits included), saved personal data, setup commands that do not work, README claims the code does not back up, and clutter, then gives a short prioritized fix list and likely interview questions. Use when the user asks to review, clean up or prepare a repo, project or portfolio for a job, internship, CV, resume or recruiter, or asks whether a repo is ready to share.
license: MIT
version: 1.0.0
tags: [github, portfolio, code-review, career, readme]
---

# Job-ready repo review

A recruiter spends a minute on the README. An interviewer opens two or three files and asks about them. Review the repository for both, and report only what would change their opinion.

## Steps

1. **Get the repository.** Use the local path. For a GitHub link, clone the whole history (no `--depth`), because old commits are part of the check. Do not run the project's code yet.

2. **Run the checker.** It needs Python 3.10+ and git, installs nothing, changes nothing and makes no network calls.

   ```bash
   python scripts/repo_check.py PATH
   ```

   Its findings are leads, not verdicts. Open every file it names before you repeat a finding. Drop the ones that are wrong, such as example keys in documentation.

3. **Read it as a recruiter.** Look only at the README and the file list, then answer:
   - What does the project do, and for whom? If you cannot tell from the first two sentences, that is a finding.
   - Is there something to see: a screenshot, a demo link, a result?
   - What did this person do themselves? Group work, tutorials and forks should say so.

4. **Read it as an interviewer.** Open the entry point and the one or two files with the main logic.
   - **Claims against code.** List each concrete claim in the README ("asynchronous", "real-time", "93% accuracy", "production ready") and find the line or result file that supports it. Mark it *supported*, *overstated* or *not found*. For the claims the checker lists under VERIFY, compare the exact numbers.
   - **Setup.** Follow the README commands on paper, folder by folder. Run them only if the user agrees.
   - **One real bug or weak decision** in the main logic, with file and line. Confirm it by tracing the code or with a small test. If you cannot find one, say so instead of inventing one.

5. **Write the report** in the user's language, in the format below.

6. **Offer to fix it.** Wait for a yes, then make the changes in a new branch. Follow the rules at the end.

## Report format

```
# Repo review: <name>

**Verdict:** Ready to share / Share after the "Fix first" items / Not ready yet
<one sentence with the main reason>

## Fix first
1. <problem>: `file:line`. <why it matters to the reader>. <the exact fix or command>

## Claims
| README says | Evidence | Result |

## Then fix
<up to 5 items, one line each>

## What already works
<2 or 3 specific strengths, each with a file>

## Questions you may get
<3 questions an interviewer could ask about this code, each with the file it comes from>
```

- Put at most 5 items under "Fix first": secrets, personal data, broken setup, false claims.
- Give a time estimate only if the user asks.
- Do not give a score out of 10 and do not predict whether the user will be hired.
- Leave out style opinions (naming, line length, framework choice) unless they hide a bug.

## Fixing: rules

- **A leaked key must be revoked first**, by the user, on the provider's site. Removing it from the code is not enough: anyone may have copied it. Never print the full key.
- **Files that are tracked although `.gitignore` lists them:** `git rm -r --cached <path>` keeps the local copy and stops tracking it.
- **Old commits still hold deleted files.** Explain this. Rewriting history (`git filter-repo`) changes every commit and needs a force push, so do it only after the user has agreed to exactly that and has a backup.
- **README:** correct a claim to match the evidence. Never invent a result, screenshot, user count or feature to fill a gap. If a number is missing, tell the user how to produce it.
- Do not push, publish or make a repository public or private without a clear yes.

## Limits

- The key search uses patterns. It can miss a secret or flag a harmless string, so "nothing found" is not proof.
- Import and dependency checks cover Python only. Everything else works for any language.
- It does not run the project unless the user agrees, so "setup looks right" is not the same as "it runs".
