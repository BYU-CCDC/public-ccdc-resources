"""Check a YARA folder the way Fibratus will load it, before you deploy it.

Fibratus walks every folder under a rule path, loads each file ending in .yar
(.yara is ignored) into ONE compiler and namespace, and refuses to start the
YARA scanner if anything fails. This script does the same and reports why.

Setup (once):   pip install yara-python==4.2.3
                (4.2.x matches the libyara bundled with Fibratus releases)
Usage:          python validate_yara.py <yara folder> [folder of files to scan]

The optional second folder is scanned with the compiled rules, e.g. your team's
own tools, to catch false positives before competition.
"""
import collections
import os
import re
import sys

try:
    import yara
except ImportError:
    sys.exit("yara-python is missing: pip install yara-python==4.2.3")

RULE_NAME = re.compile(r"^\s*(?:private\s+|global\s+)*rule\s+(\w+)", re.M)
UNAVAILABLE = ("dotnet", "magic", "cuckoo")  # not built into Fibratus's libyara


def rule_files(root):
    for dirpath, _, names in os.walk(root):
        for name in sorted(names):
            if name.endswith(".yar"):
                yield os.path.join(dirpath, name)
            elif name.endswith(".yara"):
                print(f"NOTE  {os.path.join(dirpath, name)} ends in .yara; Fibratus will skip it")


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    root = sys.argv[1]
    files = list(rule_files(root))
    if not files:
        sys.exit(f"no .yar files under {root}")
    print(f"libyara {yara.YARA_VERSION}, {len(files)} .yar files")

    problems = 0
    owners = collections.defaultdict(list)
    for path in files:
        text = open(path, encoding="utf-8", errors="ignore").read()
        for module in UNAVAILABLE:
            if re.search(rf'^\s*import\s+"{module}"', text, re.M):
                print(f"FAIL  {path}: imports the {module} module, which Fibratus does not have")
                problems += 1
        for name in RULE_NAME.findall(text):
            owners[name].append(path)
        try:
            yara.compile(filepath=path, error_on_warning=True)
        except yara.WarningError as exc:
            print(f"WARN  {path}: {exc}")
        except yara.Error as exc:
            print(f"FAIL  {path}: {exc}")
            problems += 1

    for name, paths in owners.items():
        if len(paths) > 1:
            print(f"FAIL  duplicate rule name {name} in: {', '.join(paths)}")
            problems += 1

    if problems:
        sys.exit(f"{problems} problem(s): Fibratus would not start its YARA scanner with this folder")

    rules = yara.compile(filepaths={f"f{i}": p for i, p in enumerate(files)})
    count = sum(1 for _ in rules)
    # one-namespace compile, exactly like Fibratus
    rules = yara.compile(source="\n".join(f'include "{p}"' for p in files), includes=True)
    print(f"OK    {count} rules compile together in one namespace")

    if len(sys.argv) > 2:
        hits = collections.Counter()
        examples = {}
        scanned = 0
        for dirpath, _, names in os.walk(sys.argv[2]):
            for name in names:
                path = os.path.join(dirpath, name)
                scanned += 1
                try:
                    for match in rules.match(path, timeout=60):
                        hits[match.rule] += 1
                        examples.setdefault(match.rule, path)
                except yara.Error:
                    pass
        print(f"SCAN  {scanned} files, {sum(hits.values())} hits")
        for rule, n in hits.most_common():
            print(f"      {rule}: {n} (e.g. {examples[rule]})")


if __name__ == "__main__":
    main()
