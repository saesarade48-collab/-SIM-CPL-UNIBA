"""Create an online SQLite backup. Run privately on the server, not in the browser."""
import os, sys, sqlite3
from pathlib import Path
if len(sys.argv)!=2: raise SystemExit('Usage: python backup.py /private/path/backup.sqlite3')
source=Path(os.environ.get('SIMCPL_DB',str(Path(__file__).resolve().parent/'private'/'simcpl.sqlite3'))).resolve()
target=Path(sys.argv[1]).expanduser().resolve()
if not source.is_file() or source==target or target.exists(): raise SystemExit('Source missing or target already exists / equals source')
target.parent.mkdir(parents=True,exist_ok=True)
fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.close(fd)
with sqlite3.connect(source.as_uri()+'?mode=ro',uri=True) as src, sqlite3.connect(target) as dst:
 src.backup(dst)
 if dst.execute('PRAGMA integrity_check').fetchone()[0]!='ok':raise SystemExit('Backup integrity check failed')
print('Backup SQLite created; protect and transfer it privately.')
