import os, sqlite3, sys
root = r"C:\Users\Feder\Project Kryoss"
db = sqlite3.connect("file:" + root.replace("\\", "/") + "/.vetgate/graph.db?mode=ro", uri=True)
print(db.execute("select v from meta where k='schema'").fetchone())
n = 0
for fid, p, m, s in db.execute("select id,path,mtime_ns,size from files where path like 'KryossApi/%Controllers/%.cs' or path like 'KryossApi/%Functions/%.cs' order by size desc"):
    try:
        st = os.stat(os.path.join(root, p))
    except OSError:
        continue
    if st.st_mtime_ns == m and st.st_size == s:
        c = db.execute("select count(*), sum(dst is not null and conf='r') from refs where file_id=? and kind='call'", (fid,)).fetchone()
        print(p, s, c); n += 1
    if n > 8: break
