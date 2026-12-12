#!/usr/bin/env python3
"""Check that every source file the specification cites still exists.

A citation is a file in backticks: `construct-core/src/knst.rs`, or a tail of one
(`crypto/keys.rs`) when the repository is clear from the text. It names a file and, next to it,
a symbol; never a line number, which is wrong after the next commit.

The check reads the sibling checkouts (../construct-core and the rest) at their published branch,
so a checkout sitting on another branch does not matter. A repository that is not cloned is
skipped and named, so "nothing failed" is never mistaken for "everything was checked".

The changelog is history and is not checked.

    scripts/check_citations.py            # exit 1 on a dead or line-numbered citation
"""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SIBLINGS = ROOT.parent

# Name in the text -> (directory of the clone, branch that is the truth).
REPOS = {
    "construct-core": ("construct-core", "origin/main"),
    "construct-server": ("construct-server", "origin/main"),
    "construct-protos": ("construct-protos", "origin/main"),
    "construct-transport": ("construct-transport", "origin/main"),
    "construct-veil": ("construct-veil", "origin/main"),
    "construct-client": ("construct-client", "origin/main"),
    "construct-apple": ("construct-messenger", "origin/develop"),
    "construct-android": ("construct-android", "origin/main"),
    "construct-protocol": ("construct-protocol", "HEAD"),
}

SKIP = {"changelog.md"}
EXT = r"rs|swift|kt|proto|udl|toml|json|sql|py|sh|entitlements"
CITATION = re.compile(rf"`([\w./+-]+\.(?:{EXT}))((?::\d+)?)`")
LINE_RANGE = re.compile(r"`-`:\d+`|, `:\d+`")


def files_of(directory: str, ref: str) -> set[str] | None:
    path = SIBLINGS / directory
    if not (path / ".git").exists():
        return None
    out = subprocess.run(
        ["git", "-C", str(path), "ls-tree", "-r", "--name-only", ref],
        capture_output=True,
        text=True,
    )
    return set(out.stdout.split("\n")) - {""} if out.returncode == 0 else None


def main() -> int:
    trees = {name: files_of(*where) for name, where in REPOS.items()}
    missing_repos = sorted(name for name, tree in trees.items() if tree is None)
    everything = set().union(*(tree for tree in trees.values() if tree))

    bad: list[str] = []
    checked = 0
    for page in sorted((ROOT / "src").glob("*.md")):
        if page.name in SKIP:
            continue
        for number, line in enumerate(page.read_text().splitlines(), 1):
            where = f"src/{page.name}:{number}"
            if LINE_RANGE.search(line):
                bad.append(f"{where}: a line number in a citation: {line.strip()[:90]}")
            for cited, at in CITATION.findall(line):
                checked += 1
                if at:
                    bad.append(f"{where}: a line number in a citation: {cited}{at}")
                repo, _, rest = cited.partition("/")
                if repo in trees:
                    tree = trees[repo]
                    if tree is not None and not any(
                        f == rest or f.endswith("/" + rest) for f in tree
                    ):
                        bad.append(f"{where}: not in {repo}: {rest}")
                elif not any(f == cited or f.endswith("/" + cited) for f in everything):
                    if not missing_repos:
                        bad.append(f"{where}: in no repository: {cited}")

    for line in bad:
        print(line)
    if missing_repos:
        print(f"not cloned, not checked: {', '.join(missing_repos)}")
    print(f"{checked} citations, {len(bad)} wrong")
    if checked == 0:
        print("no citation was found at all: the pattern is broken")
        return 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
