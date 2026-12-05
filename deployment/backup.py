"""Create an exclusive private SQLite snapshot; never overwrite an existing backup.
Keep the corresponding signing key separately encrypted. Run with authorized owner.
"""
import argparse,os,sqlite3,pathlib
from contextlib import closing

def backup(source,destination):
    source=pathlib.Path(source).resolve(strict=True);dest=pathlib.Path(destination)
    if not source.is_file() or not dest.is_absolute() or source==dest.resolve():raise ValueError('invalid paths')
    if os.name=='posix' and dest.parent.stat().st_mode&0o077:raise ValueError('private backup directory required')
    fd=os.open(dest,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
    try:
        with closing(sqlite3.connect(source.as_uri()+'?mode=ro',uri=True)) as src,closing(sqlite3.connect(dest)) as dst:
            src.backup(dst)
            if dst.execute('PRAGMA integrity_check').fetchall()!=[('ok',)]:raise RuntimeError('backup integrity failed')
    except BaseException:
        dest.unlink();raise
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('source');p.add_argument('destination');a=p.parse_args();backup(a.source,a.destination);print('Snapshot integrity: OK')
