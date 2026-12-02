import sqlite3,os,time,uuid
from contextlib import contextmanager
from .engine import fingerprint
class Store:
    def __init__(self,path=None): self.path=path or os.getenv('GUARDMESH_DB','guardmesh.db')
    @contextmanager
    def db(self):
        c=sqlite3.connect(self.path); c.row_factory=sqlite3.Row
        try:
            c.executescript('CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, actor TEXT, digest TEXT, version TEXT, status TEXT, expires REAL); CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, request_id TEXT, stage TEXT, verdict TEXT, reasons TEXT, risk INTEGER, latency REAL, version TEXT, at TEXT DEFAULT CURRENT_TIMESTAMP);')
            yield c; c.commit()
        finally: c.close()
    def propose(self,actor,binding,version):
        ident=str(uuid.uuid4())
        with self.db() as c: c.execute('INSERT INTO approvals VALUES(?,?,?,?,?,?)',(ident,actor,fingerprint(binding),version,'pending',time.time()+600))
        return ident
    def decide(self,ident,reviewer,approve):
        with self.db() as c: return c.execute("UPDATE approvals SET status=? WHERE id=? AND actor<>? AND status='pending' AND expires>?",('approved' if approve else 'rejected',ident,reviewer,time.time())).rowcount==1
    def consume(self,ident,actor,binding,version):
        with self.db() as c: return c.execute("UPDATE approvals SET status='used' WHERE id=? AND actor=? AND digest=? AND version=? AND status='approved' AND expires>?",(ident,actor,fingerprint(binding),version,time.time())).rowcount==1
    def log(self,rid,decisions):
        with self.db() as c: c.executemany('INSERT INTO events(request_id,stage,verdict,reasons,risk,latency,version) VALUES(?,?,?,?,?,?,?)',[(rid,d.stage,d.verdict,','.join(d.reasons),d.risk,d.latency_ms,d.policy_version) for d in decisions])
    def events(self):
        with self.db() as c: return [dict(r) for r in c.execute('SELECT * FROM events ORDER BY id DESC LIMIT 200')]
