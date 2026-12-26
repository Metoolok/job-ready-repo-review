#!/usr/bin/env python3
"""Collect facts about a git repository before a recruiter or interviewer sees it.

Read-only: never writes to the repository, never runs its code, never uses the
network. Secret values are masked in the output.

Usage:
    python repo_check.py PATH [--json] [--no-history]
"""
import argparse
import ast
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import defaultdict

MAX_TEXT = 1_000_000          # skip text scanning above 1 MB
BIG_FILE = 10 * 1024 * 1024   # GitHub warns at 50 MB; 10 MB is already slow to clone
HISTORY_LIMIT = 200_000_000   # stop reading history output after ~200 MB

SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}")),
    ("OpenAI/Anthropic key", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{32,}")),
    ("Slack token", re.compile(r"\bxox[abprs]-[0-9A-Za-z\-]{20,}")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}")),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY")),
]
ASSIGNED = re.compile(
    r"""(?ix)\b([a-z0-9_]*(?:api_?key|secret|token|passwd|password)[a-z0-9_]*)\b
        ["']?\s*[:=]\s*["']([^"'\s]{12,})["']""")
ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")
PLACEHOLDER = re.compile(
    r"(?i)your|example|change.?me|placeholder|dummy|sample|xxx|<.*>|\.\.\.|\$\{|\{\{|^\*+$"
    r"|_here$|buraya|^(?:test|none|null|true|false)$")

JUNK = [
    ("Python cache", re.compile(r"(^|/)__pycache__/|\.py[co]$")),
    ("virtual environment", re.compile(r"(^|/)(?:\.?venv|env)/(?:bin|lib|Lib|Scripts|pyvenv\.cfg)")),
    ("node_modules", re.compile(r"(^|/)node_modules/")),
    ("editor or OS files", re.compile(r"(^|/)(?:\.idea|\.vscode)/|(^|/)(?:\.DS_Store|Thumbs\.db)$")),
    ("notebook checkpoints", re.compile(r"(^|/)\.ipynb_checkpoints/")),
    ("temp or log files", re.compile(r"(^|/)(?:te?mp|logs?)/|\.(?:log|tmp|bak|swp)$")),
]
ENV_FILE = re.compile(r"(^|/)\.env(?:\.[A-Za-z0-9_-]+)?$")
ENV_TEMPLATE = re.compile(r"\.env\.(?:example|sample|template|dist)$")
DATA_FILE = re.compile(
    r"(?i)(^|/)[^/]*(?:context|history|session|user|users|chat|message|messages|contacts?|customers?)"
    r"[^/]*\.(?:json|jsonl|csv|db|sqlite3?)$")
PERSONAL_KEYS = re.compile(
    r"(?i)\"(?:[a-z_]*(?:history|weight|height|age|birth\w*|phone|email|address|city|todo\w*|"
    r"password|user_?name|full_?name)[a-z_]*)\"\s*:")
EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
TEXT_EXT = {".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".kt", ".go", ".rs", ".rb", ".php",
            ".c", ".h", ".cpp", ".cs", ".swift", ".sh", ".ps1", ".sql", ".html", ".css", ".vue",
            ".json", ".jsonl", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".env",
            ".properties", ".md", ".txt", ".rst", ".csv", ".ipynb", ".xml", ".tf", ".gradle", ""}
CODE_EXT = {".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".kt", ".go", ".rs", ".rb", ".php",
            ".c", ".cpp", ".cs", ".swift", ".ipynb"}
# import name -> name on PyPI, only where they differ
PYPI = {"cv2": "opencv-python", "PIL": "pillow", "sklearn": "scikit-learn", "yaml": "pyyaml",
        "bs4": "beautifulsoup4", "dotenv": "python-dotenv", "skimage": "scikit-image",
        "fitz": "pymupdf", "serial": "pyserial", "jwt": "pyjwt", "docx": "python-docx",
        "dateutil": "python-dateutil", "Crypto": "pycryptodome", "telegram": "python-telegram-bot"}


EXAMPLE_PATH = re.compile(r"(?i)(^|/)(?:docs?|tests?|spec|fixtures?|examples?|samples?)/|(^|/)test_[^/]*$")
METRIC = re.compile(
    r"(?i)\b(accuracy|precision|recall|f1|r2|r²|auc|mae|rmse|mse|map|iou|wer|eer|bleu|loss|speed-?up|latency|"
    r"doğruluk|başarı)\b[^\n]{0,30}?(\d+(?:[.,]\d+)?\s*%|%\s*\d+(?:[.,]\d+)?|\d+[.,]\d+)(?![\d.,]*\d|\s*(?:confidence|CI\b|güven))")
RESULT_FILE = re.compile(r"(?i)(?:^|/)[^/]*(?:metric|result|score|eval|report|benchmark)[^/]*(?:/[^/]+)?\.(?:json|csv|txt|md|ya?ml)$")


def git(repo, *args):
    r = subprocess.run(["git", "-C", repo, "-c", "core.quotepath=off", *args],
                       capture_output=True, text=True, errors="replace")
    return r.stdout if r.returncode == 0 else ""


def mask(value):
    return f"{value[:4]}…({len(value)} chars)"


def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


class Report:
    def __init__(self):
        self.items = []

    def add(self, level, area, text, files=()):
        self.items.append({"level": level, "area": area, "text": text, "files": list(files)})


def list_files(repo):
    out = git(repo, "ls-files", "-z")
    return [f for f in out.split("\0") if f and os.path.isfile(os.path.join(repo, f))]


def read_text(repo, rel, limit=MAX_TEXT):
    path = os.path.join(repo, rel)
    ext = os.path.splitext(rel)[1].lower()
    if os.path.islink(path) or os.path.getsize(path) > limit:
        return None
    if ext not in TEXT_EXT and not os.path.basename(rel).startswith((".env", "Dockerfile")):
        return None
    with open(path, "rb") as fh:
        raw = fh.read()
    if b"\0" in raw[:4096]:
        return None
    return raw.decode("utf-8", errors="replace")


def find_secrets(text, env=False):
    hits = []
    for label, pat in SECRET_PATTERNS:
        for m in pat.finditer(text):
            if not PLACEHOLDER.search(m.group(0)):
                hits.append((label, mask(m.group(0)), m.start()))
    for m in ASSIGNED.finditer(text):
        value = m.group(2)
        # need digits and letters: skips prose, paths and variable names
        if (not PLACEHOLDER.search(value) and re.search(r"\d", value)
                and re.search(r"[A-Za-z]", value) and not re.search(r"[/\\]", value)):
            hits.append((f"value assigned to {m.group(1)}", mask(value), m.start(2)))
    if env:
        for line in text.splitlines():
            m = ENV_LINE.match(line)
            if not m:
                continue
            value = m.group(2).strip("'\"")
            if (re.search(r"(?i)key|secret|token|pass", m.group(1)) and len(value) >= 8
                    and not PLACEHOLDER.search(value)):
                hits.append((f"value of {m.group(1)}", mask(value), 0))
    seen, unique = set(), []
    for label, masked, pos in hits:
        if masked not in seen:
            seen.add(masked)
            unique.append((label, masked, pos))
    return unique


def check_secrets(repo, files, rep):
    for f in files:
        text = read_text(repo, f)
        if text is None:
            continue
        is_env = bool(ENV_FILE.search(f)) and not ENV_TEMPLATE.search(f)
        hits = find_secrets(text, env=is_env)
        for label, masked, pos in hits[:5]:
            line = text.count("\n", 0, pos) + 1
            if EXAMPLE_PATH.search(f):
                rep.add("CONSIDER", "secrets", f"Possible {label}: {masked}. Docs or test folder, "
                        "so probably an example value.", [f"{f}:{line}"])
            else:
                rep.add("FIX FIRST", "secrets", f"Possible {label}: {masked}", [f"{f}:{line}"])
        if is_env and not hits:
            rep.add("CONSIDER" if EXAMPLE_PATH.search(f) else "FIX", "secrets", "A .env file is tracked. No real-looking value found, but "
                    "track a .env.example instead.", [f])


def check_history(repo, rep):
    """Scan added lines in all commits; report secrets that are no longer in the tree."""
    current = set()
    for item in rep.items:
        m = re.search(r": (\S{4}…\(\d+ chars\))", item["text"])
        if m:
            current.add(m.group(1))
    proc = subprocess.Popen(
        ["git", "-C", repo, "-c", "core.quotepath=off", "log", "--all", "-p", "--no-color",
         "--no-ext-diff", "--no-textconv", "--unified=0", "--format=@@commit %h",
         "--", ".", ":(exclude,glob)**/node_modules/**", ":(exclude,glob)**/site-packages/**",
         ":(exclude)*.lock", ":(exclude)*package-lock.json"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    commit, name, read, found, complete = "", "", 0, {}, True
    for raw in proc.stdout:
        read += len(raw)
        if read > HISTORY_LIMIT:
            complete = False
            proc.kill()
            break
        if len(raw) > 20_000:
            continue
        line = raw.decode("utf-8", errors="replace").rstrip("\n")
        if line.startswith("@@commit "):
            commit = line[9:]
        elif line.startswith("+++ "):
            name = line[6:] if line.startswith("+++ b/") else ""
        elif line.startswith("+"):
            env = bool(ENV_FILE.search(name)) and not ENV_TEMPLATE.search(name)
            for label, masked, _ in find_secrets(line[1:], env=env):
                if masked not in current:
                    found.setdefault(masked, (label, name, commit))
    proc.stdout.close()
    proc.wait()
    for masked, (label, name, commit) in list(found.items())[:10]:
        rep.add("CONSIDER" if EXAMPLE_PATH.search(name) else "FIX FIRST", "secrets",
                f"Possible {label} in old commit {commit}: {masked}. Deleting the file does not "
                "remove it from history.", [name])
    return complete


def check_junk(repo, files, rep):
    ignored = set(filter(None, git(repo, "ls-files", "-ci", "--exclude-standard", "-z").split("\0")))
    taken = set()
    for label, pat in JUNK:
        hit = [f for f in files if f not in taken and pat.search(f)]
        if hit:
            taken.update(hit)
            size = sum(os.path.getsize(os.path.join(repo, f)) for f in hit)
            note = ""
            if any(f in ignored for f in hit):
                note = (" .gitignore already lists them, but they were committed before that, "
                        "so git still tracks them.")
            rep.add("FIX", "clutter", f"{len(hit)} tracked file(s), {size/1e6:.1f} MB: {label}.{note}",
                    hit[:3])
    groups = defaultdict(list)
    for f in files:
        p = os.path.join(repo, f)
        if not os.path.islink(p) and os.path.getsize(p) > 1024:
            groups[os.path.getsize(p)].append(f)
    for same in groups.values():
        if len(same) < 2:
            continue
        by_hash = defaultdict(list)
        for f in same:
            with open(os.path.join(repo, f), "rb") as fh:
                by_hash[hashlib.sha256(fh.read()).hexdigest()].append(f)
        for dup in by_hash.values():
            if len(dup) > 1:
                size = os.path.getsize(os.path.join(repo, dup[0])) * (len(dup) - 1)
                rep.add("FIX", "clutter", f"The same file is stored {len(dup)} times "
                        f"({size/1e6:.1f} MB of copies).", dup[:3])
    for f in files:
        size = os.path.getsize(os.path.join(repo, f))
        if size > BIG_FILE:
            rep.add("FIX", "clutter", f"Large file: {size/1e6:.0f} MB.", [f])


def check_personal(repo, files, rep):
    for f in files:
        if not DATA_FILE.search(f):
            continue
        text = read_text(repo, f)
        if text is None:
            if f.lower().endswith((".db", ".sqlite", ".sqlite3")):
                rep.add("FIX", "personal data", "A database file is tracked. Open it and check "
                        "what it holds.", [f])
            continue
        keys = sorted({k.split('"')[1] for k in PERSONAL_KEYS.findall(text)})
        if keys:
            rep.add("FIX FIRST", "personal data", "Looks like saved user data. Keys: "
                    + ", ".join(keys[:8]) + ". Read it before anyone else does.", [f])
        elif EMAIL.search(text):
            rep.add("FIX", "personal data", "Contains e-mail addresses.", [f])


def check_readme(repo, files, rep):
    readme = next((f for f in files if re.fullmatch(r"(?i)readme(\.\w+)?", f)), None)
    if not readme:
        rep.add("FIX FIRST", "readme", "No README in the top folder.")
        return
    text = read_text(repo, readme) or ""
    if len(text.split()) < 60:
        rep.add("FIX", "readme", f"Very short: {len(text.split())} words.", [readme])
    if readme.lower().endswith(".md"):
        plain = re.sub(r"```.*?```", "", text, flags=re.S)
        if not re.search(r"^#{1,3} \S|^\S.*\n[=-]{3,}\s*$|<h[1-3]", plain, re.M):
            rep.add("FIX", "readme", "No Markdown headings, so it shows as one block of text.", [readme])
        commands = re.search(r"^\s*(?:\$ )?(?:git clone|pip3? install|npm (?:i|install|run)|docker |"
                             r"python3? |yarn |streamlit run|cargo |go run)", plain, re.M)
        if commands:
            rep.add("FIX", "readme", "Commands are not in a ``` code block, so line breaks collapse "
                    "and lines starting with # turn into headings.", [readme])
    if not re.search(r"!\[|<img|<video|user-attachments/assets|youtu\.?be|\.gif", text, re.I):
        rep.add("CONSIDER", "readme", "No screenshot, video or demo link.", [readme])
    if not re.search(r"(?i)install|setup|getting started|usage|quick ?start|kurulum|docker", text):
        rep.add("FIX", "readme", "No instructions for running the project.", [readme])

    # commands that point at files which are not where the README says
    base = os.path.dirname(readme)
    claims = []
    for line in text.splitlines():
        for m in METRIC.finditer(line):
            claims.append(re.sub(r"[*_`#|>\s]+", " ", m.group(0)).strip())
    if claims:
        proof = [f for f in files if RESULT_FILE.search(f)]
        rep.add("VERIFY", "claims", "README reports results: " + "; ".join(dict.fromkeys(claims[:5]))
                + (". Compare with these files." if proof else ". No result file is tracked to back them up."),
                proof[:5])
    dirs = {base}
    for d in re.findall(r"^\s*(?:\$ )?cd\s+([\w./-]+)", text, re.M):
        dirs.add(d.strip("./"))
    top = git(repo, "rev-parse", "--show-toplevel").strip()
    names = {os.path.basename(top)} | {
        re.sub(r"\.git$", "", u.rstrip("/").split("/")[-1])
        for u in re.findall(r"git clone\s+(\S+)", text)}
    dirs = {"" if d in names else re.sub(r"^(?:%s)/" % "|".join(map(re.escape, names)), "", d)
            for d in dirs}
    wanted = []
    if re.search(r"docker build\b[^\n]*\s\.\s*$", text, re.M) and not re.search(
            r"docker build[^\n]*(?:-f|--file)", text):
        wanted.append(("docker build", "Dockerfile"))
    wanted += [("pip install -r", m) for m in re.findall(r"pip3? install -r\s+([\w./-]+)", text)]
    wanted += [("python", m) for m in re.findall(r"^\s*(?:\$ )?python3?\s+([\w./-]+\.py)", text, re.M)]
    wanted += [("streamlit run", m) for m in re.findall(r"streamlit run\s+([\w./-]+\.py)", text)]
    fileset = set(files)
    for cmd, target in dict.fromkeys(wanted):
        target = re.sub(r"^\./", "", target)
        if any(os.path.normpath(os.path.join(d, target)) in fileset for d in dirs):
            continue
        else_where = [f for f in files if os.path.basename(f) == os.path.basename(target)]
        where = f" It is at {else_where[0]}." if else_where else " No such file is tracked."
        rep.add("FIX FIRST", "setup", f"README says `{cmd}` with {target}, but it is not in the folder "
                f"the README leaves you in.{where}", [readme])
    # relative links
    broken = []
    for link in re.findall(r"\]\((?!https?:|#|mailto:|<)([^)\s]+)", text):
        rel = os.path.normpath(os.path.join(base, link.split("#")[0].lstrip("/")))
        if link.split("#")[0] and not os.path.exists(os.path.join(repo, rel)):
            broken.append(link)
    if broken:
        rep.add("FIX", "readme", f"{len(broken)} link(s) to missing files.", broken[:3])


def check_python(repo, files, rep):
    py = [f for f in files if f.endswith(".py")]
    if not py:
        return
    local = {os.path.splitext(os.path.basename(f))[0] for f in py}
    local |= {part for f in py for part in os.path.dirname(f).split("/") if part}
    imports = defaultdict(set)
    for f in py:
        text = read_text(repo, f)
        if text is None:
            continue
        try:
            tree = ast.parse(text)
        except SyntaxError as err:
            rep.add("FIX", "setup", f"Does not parse with Python {sys.version_info.major}."
                    f"{sys.version_info.minor} (line {err.lineno}).", [f])
            continue
        except ValueError:
            continue
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for n in names:
                imports[n.split(".")[0]].add(f)
    std = getattr(sys, "stdlib_module_names", set())
    if not std:   # Python older than 3.10 cannot tell standard modules apart
        return
    third = {n for n in imports if n not in std and n not in local}
    reqs = [f for f in files if re.search(r"(^|/)requirements[^/]*\.txt$", f)]
    others = [f for f in files if os.path.basename(f) in
              ("pyproject.toml", "setup.py", "Pipfile", "environment.yml", "environment.yaml")]
    if not reqs and not others:
        if third:
            rep.add("FIX FIRST", "setup", "No requirements.txt or pyproject.toml. Third-party imports: "
                    + ", ".join(sorted(third)[:12]) + ".")
        return
    if reqs and not others:
        declared, loose = set(), []
        readme_text = " ".join(read_text(repo, f) or "" for f in files
                               if re.fullmatch(r"(?i)readme(\.\w+)?", os.path.basename(f)))
        separate = " ".join(re.findall(r"pip3? install\s+([^\n`]+)", readme_text + "\n" + "\n".join(
            read_text(repo, f) or "" for f in reqs)))
        declared |= {norm(w) for w in re.findall(r"(?<![\w-])[A-Za-z][\w.\-]*", separate)}
        for f in reqs:
            for line in (read_text(repo, f) or "").splitlines():
                line = line.split("#")[0].strip()
                m = re.match(r"([A-Za-z0-9][\w.\-]*)(?:\[[^\]]*\])?\s*(.*)", line)
                if not m or line.startswith("-"):
                    continue
                declared.add(norm(m.group(1)))
                if not m.group(2):
                    loose.append(m.group(1))
        missing = sorted(n for n in third if norm(PYPI.get(n, n)) not in declared and norm(n) not in declared)
        if missing:
            rep.add("FIX", "setup", "Imported but not in requirements (check: a package can have "
                    "another install name, or come with another one): " + ", ".join(missing[:10]) + ".", reqs)
        if loose:
            rep.add("CONSIDER", "setup", f"{len(loose)} dependency(ies) without a version: "
                    + ", ".join(loose[:8]) + ".", reqs)


def check_project(repo, files, rep):
    if not any(re.fullmatch(r"(?i)(?:licen[cs]e|copying)(?:\.\w+)?", f) for f in files):
        rep.add("CONSIDER", "project", "No LICENSE file. Without one, others may not reuse the code.")
    code = [f for f in files if os.path.splitext(f)[1] in CODE_EXT]
    if code and not any(re.search(r"(?i)(^|/)(?:tests?|__tests__|spec)/|(^|/)test_[^/]*\.py$|"
                                  r"_test\.(?:py|go)$|\.(?:test|spec)\.[jt]sx?$|Tests?\.(?:java|cs|kt)$", f)
                        for f in files):
        rep.add("CONSIDER", "project", "No tests found.")
    if ".gitignore" not in {os.path.basename(f) for f in files}:
        rep.add("FIX", "project", "No .gitignore.")
    msgs = [m for m in git(repo, "log", "-n", "200", "--format=%s").splitlines() if m]
    weak = [m for m in msgs if re.fullmatch(
        r"(?i)\W*(?:update|updates|updated|fix|fixes|fixed|wip|test|asd+f*|commit|changes?|final\d*|"
        r"\.+|first commit|add files via upload|(?:update|create) \S+)\W*", m)]
    if len(msgs) >= 3 and len(weak) * 2 > len(msgs):
        rep.add("CONSIDER", "project", f"{len(weak)} of the last {len(msgs)} commit messages say little, "
                f"for example \"{weak[0]}\".")


def main():
    ap = argparse.ArgumentParser(description="Read-only check of a git repository.")
    ap.add_argument("path")
    ap.add_argument("--json", action="store_true", help="print JSON")
    ap.add_argument("--no-history", action="store_true", help="skip old commits")
    args = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    top = git(args.path, "rev-parse", "--show-toplevel").strip()
    if not top:
        sys.exit("Not a git repository (or git is not installed): " + args.path)
    files = list_files(top)
    if not files:
        sys.exit("The repository has no tracked files.")
    rep = Report()
    check_secrets(top, files, rep)
    complete = None
    if not args.no_history:
        complete = check_history(top, rep)
    check_personal(top, files, rep)
    check_readme(top, files, rep)
    check_python(top, files, rep)
    check_junk(top, files, rep)
    check_project(top, files, rep)

    order = {"FIX FIRST": 0, "VERIFY": 1, "FIX": 2, "CONSIDER": 3}
    rep.items.sort(key=lambda i: order[i["level"]])
    shallow = git(top, "rev-parse", "--is-shallow-repository").strip() == "true"
    history = ("skipped" if complete is None else
               "partly scanned (very large)" if not complete else
               "partly scanned (shallow clone)" if shallow else "scanned")
    size = sum(os.path.getsize(os.path.join(top, f)) for f in files)
    info = {"repository": os.path.basename(top), "tracked_files": len(files),
            "size_mb": round(size / 1e6, 1),
            "commits": int(git(top, "rev-list", "--count", "HEAD").strip() or 0),
            "history": history, "findings": rep.items}
    if args.json:
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return
    print(f"{info['repository']}: {len(files)} tracked files, {info['size_mb']} MB, "
          f"{info['commits']} commits, history {history}")
    level = None
    for i in rep.items:
        if i["level"] != level:
            level = i["level"]
            print(f"\n== {level} ==")
        where = f"  [{', '.join(i['files'])}]" if i["files"] else ""
        print(f"- {i['area']}: {i['text']}{where}")
    if not rep.items:
        print("\nNothing found by the automatic checks.")


if __name__ == "__main__":
    main()
