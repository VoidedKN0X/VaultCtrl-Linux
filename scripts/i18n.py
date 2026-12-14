#!/usr/bin/env python3
"""VaultCtrl's translations (no Android original: every text is translated by hand).

  python3 -I scripts/i18n.py            collect the texts in src/ (t(), f(), n_(), plural()),
                                        build data/i18n/{nl,fr,de}.json from data/i18n/manual-*.json
                                        and list what's missing in data/i18n/missing.tsv
  python3 -I scripts/i18n.py --keys     print every text (for translating)
Dutch uses "je", French "vous", German "du".
"""
import json, os, re, sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
STR = r'"((?:[^"\\]|\\.)*)"'
PATTERNS = [
    re.compile(r'(?<![A-Za-z0-9_])(?:t|f|n_)\(\s*' + STR),
    re.compile(r'(?<![A-Za-z0-9_])plural\([^,]+,\s*' + STR + r',\s*' + STR),
]

def unesc(x):
    return x.replace('\\n', '\n').replace('\\"', '"').replace("\\'", "'").replace('\\\\', '\\')

def collect():
    used = set()
    for root, _, files in os.walk(os.path.join(ROOT, "src")):
        for name in files:
            if not name.endswith(".rs") or "/bw" in root:
                continue
            s = open(os.path.join(root, name)).read()
            # Leave out test modules.
            s = s.split("#[cfg(test)]")[0]
            for p in PATTERNS:
                for m in p.finditer(s):
                    for g in m.groups():
                        if g:
                            used.add(unesc(g))
    return sorted(used)

def main():
    keys = collect()
    if "--keys" in sys.argv:
        for k in keys:
            print(json.dumps(k, ensure_ascii=False))
        return
    d = os.path.join(ROOT, "data", "i18n")
    os.makedirs(d, exist_ok=True)
    missing = []
    for lang in ("nl", "fr", "de"):
        path = os.path.join(d, f"manual-{lang}.json")
        man = json.load(open(path)) if os.path.exists(path) else {}
        table = {}
        for k in keys:
            if k in man and man[k]:
                names = set(re.findall(r"\{([A-Za-z_]\w*)\}", k))
                got = set(re.findall(r"\{([A-Za-z_]\w*)\}", man[k]))
                if names != got:
                    print(f"{lang}: placeholders differ for {k!r}", file=sys.stderr)
                table[k] = man[k]
            else:
                missing.append((lang, k.replace("\n", "\\n")))
        json.dump(table, open(os.path.join(d, f"{lang}.json"), "w"), ensure_ascii=False, indent=0, sort_keys=True)
        unused = [k for k in man if k not in keys]
        if unused:
            print(f"{lang}: {len(unused)} unused manual entries", file=sys.stderr)
    with open(os.path.join(d, "missing.tsv"), "w") as fh:
        for lang, k in missing:
            fh.write(f"{lang}\t{k}\n")
    print(f"strings: {len(keys)}; missing per language: " + ", ".join(f"{l} {sum(1 for m in missing if m[0] == l)}" for l in ('nl', 'fr', 'de')))

main()
