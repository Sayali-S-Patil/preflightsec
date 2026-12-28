"""Look for secrets in every commit, including ones deleted from the current files."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import threading
from pathlib import Path

from .rules import ScanResult
from .secrets import find_secrets

TIME_LIMIT = 90
_FLUSH_AT = 1_000_000
_ENV_FILE = re.compile(r"(?:^|/)\.env(?!.*(?:example|sample|template))[^/]*$")
_EXCLUDE = ["package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "*.min.js", "*.map", "*.svg"]


def find_git(root: Path) -> str | None:
    """Find git, but never one planted inside the scanned project or current folder."""
    candidates = [shutil.which("git")]
    if os.name == "nt":
        candidates.append(str(Path(os.environ.get("ProgramFiles", ""), "Git", "cmd", "git.exe")))
        desktop = Path(os.environ.get("LOCALAPPDATA", ""), "GitHubDesktop")
        candidates += sorted(map(str, desktop.glob("app-*/resources/app/git/cmd/git.exe")), reverse=True)
    for candidate in candidates:
        if not candidate or not Path(candidate).is_file():
            continue
        path = Path(candidate).resolve()
        if not path.is_relative_to(root) and path.parent != Path.cwd():
            return str(path)
    return None


def scan_history(root: Path, result: ScanResult, is_test_path: re.Pattern[str], time_limit: float = TIME_LIMIT) -> None:
    if not any((folder / ".git").exists() for folder in (root, *root.parents)):
        result.not_checked.append("Git history (this folder is not in a git repository).")
        return
    git = find_git(root)
    if not git:
        result.not_checked.append("Git history (git is not installed on this computer).")
        return

    # A scanned repository's own config must not be able to start programs or network requests.
    command = [git, "--no-pager", "-C", str(root), "-c", "core.fsmonitor=false", "-c", "core.quotepath=false",
               "log", "--all", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-show-signature",
               "--no-renames", "--src-prefix=a/", "--dst-prefix=b/", "--format=%x01%h", "--", ".",
               *(f":(exclude,glob)**/{name}" for name in _EXCLUDE)]
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env |= {"GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"}

    seen: set[tuple[str, str]] = set()
    commits = 0
    commit = path = ""
    added: list[str] = []
    size = 0

    def flush() -> None:
        nonlocal added, size
        text, added, size = "".join(added), [], 0
        for secret in find_secrets(text):
            key = (secret.name, secret.redacted)
            if key not in seen:
                seen.add(key)
                result.add("secret-in-git", f"{path} in commit {commit}", f"{secret.name}: {secret.redacted}",
                           severity="low" if is_test_path.search(path) else secret.severity)

    timed_out = threading.Event()
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, encoding="utf-8", errors="replace", env=env)
    errors: list[str] = []
    reader = threading.Thread(target=lambda: errors.append(process.stderr.read()), daemon=True)
    reader.start()

    def stop() -> None:
        timed_out.set()
        process.kill()

    timer = threading.Timer(time_limit, stop)
    timer.start()
    in_header = False
    try:
        for line in process.stdout:
            if line.startswith("\x01"):
                flush()
                commit, commits = line[1:].strip(), commits + 1
            elif line.startswith("diff --git "):
                flush()
                in_header = True
            elif in_header and line.startswith("+++ "):
                path = line[4:].strip().removeprefix("b/")
                if path != "/dev/null" and _ENV_FILE.search(path) and ("env", path) not in seen:
                    seen.add(("env", path))
                    result.add("env-in-git", f"{path} in commit {commit}")
            elif line.startswith("@@"):
                in_header = False
            elif line.startswith("+") and not in_header:
                added.append(line[1:])
                size += len(line)
                if size > _FLUSH_AT:
                    flush()
        flush()
        process.wait()
    finally:
        timer.cancel()
        if process.poll() is None:
            process.kill()
            process.wait()
        reader.join(5)
        process.stdout.close()
        process.stderr.close()

    if timed_out.is_set():
        result.not_checked.append(f"Part of the git history (stopped after {time_limit:g} seconds and {commits} commits).")
    elif process.returncode:
        reason = (errors[0] if errors else "").strip().splitlines()
        result.not_checked.append(f"Git history (git reported: {reason[0] if reason else 'unknown error'})")
    else:
        result.scopes.add("git")
        result.checked.append(f"Git history: {commits} commit(s)")
