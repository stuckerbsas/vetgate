import os, sqlite3
root = r"C:\Users\Feder\Project Kryoss"
db = sqlite3.connect("file:" + root.replace("\\", "/") + "/.vetgate/graph.db?mode=ro", uri=True)
rows = db.execute("select id,path,mtime_ns,size from files where path like '%.cs'").fetchall()
fresh = 0; out = []
for fid, p, m, s in rows:
    try: st = os.stat(os.path.join(root, p))
    except OSError: continue
    if st.st_mtime_ns == m and st.st_size == s:
        fresh += 1
        if 'Controller' in p or 'Function' in p: out.append((s, p, fid))
print(len(rows), fresh)
out.sort(reverse=True)
for s, p, fid in out[:6]:
    print(p, s, db.execute("select count(*), sum(dst is not null and conf='r') from refs where file_id=? and kind='call'", (fid,)).fetchone())
