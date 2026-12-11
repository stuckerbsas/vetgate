import json, sys
from collections import Counter
a = json.load(open(sys.argv[1], encoding="utf-8")); b = json.load(open(sys.argv[2], encoding="utf-8"))
key = lambda r: (r["target"], r["file"], r["rule"], r["text"])
ca, cb = Counter(map(key, a)), Counter(map(key, b))
print("before", Counter(r["target"] for r in a)); print("after ", Counter(r["target"] for r in b))
for k in sorted(set(ca) | set(cb)):
    if ca[k] != cb[k]:
        line = next((r["line"] for r in b + a if key(r) == k), "")
        print(("+" if cb[k] > ca[k] else "-"), cb[k] - ca[k], k[0], k[1], line, k[2], "|", k[3][:110])
