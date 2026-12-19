"""Private, generated app instance and timed sample helpers. No system calls."""
import hashlib
from unittest import mock
from sys_optimizer import resources

def token(key):return hashlib.sha256(('inert:'+str(key)).encode()).hexdigest()

def sample(row, now, *, generation=None, mono=None):
    key=row.get('coalition_key') or row.get('name');return resources._GuardAppRow(row,token=generation or token(key),epoch=int(now),mono=float(now if mono is None else mono))

def history(key,now,ago=1200):
    return {'idle_since':int(now-ago),'last_notified':0,'guard_samples':{'token':token(key),'first':int(now-ago),'last':int(now),'first_mono':float(now-ago),'last_mono':float(now),'samples':max(4,1+int(ago)//300)}}

def freeze(test,now):
    # Never query a real foreground app; tests of the final veto can override this.
    p=mock.patch.object(resources,"_get_frontmost_app_name",return_value="Finder");p.start();test.addCleanup(p.stop)
    for label in ('time','monotonic'):
        p=mock.patch.object(resources.time,label,return_value=now);p.start();test.addCleanup(p.stop)
