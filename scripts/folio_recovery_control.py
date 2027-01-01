"""Azure Blob lease and conditional ledger for production recovery coordination.

All transfer, configuration and recovery mutation providers must share the same
reviewed blob. The blob is provisioned and granted independently of this module.
"""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import re
import threading
import uuid
from urllib.parse import urlsplit
from urllib.request import Request, build_opener

from email.utils import format_datetime
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler
from verify_folio_pilot_azure import require as check, APP, GROUP

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def unique(pairs):
    result={}
    for key,value in pairs:
        check(key not in result,'DUPLICATE_RECOVERY_LEDGER_FIELD')
        result[key]=value
    return result

def retry_read(operation):
    import time
    for attempt in range(3):
        try:
            return operation()
        except HTTPError as error:
            if error.code not in (408,429,500,502,503,504) or attempt==2:
                raise
        except (URLError,TimeoutError,ConnectionError):
            if attempt==2:
                raise
        time.sleep(2**attempt)


LIMIT=65536


class RecoveryLease:
    def __init__(self,url,expected_url,token,opener=None):
        p=urlsplit(url)
        check(url==expected_url and p.scheme=='https' and p.netloc==p.hostname
              and re.fullmatch(r'[a-z0-9]+\.blob\.core\.windows\.net',p.hostname or '')
              and re.fullmatch(r'/[a-z0-9-]+/folio-recovery-control\.json',p.path)
              and not p.query and not p.fragment,'Unexpected recovery control blob')
        self.url=url
        self.token=token
        self.opener=opener or build_opener(ProxyHandler({}),NoRedirect())
        self.lease=None
        self.lost=threading.Event()
        self.stop=threading.Event()

    def request(self,method,query='',body=None,headers=None):
        values={'Authorization':'Bearer '+self.token(),'x-ms-version':'2023-11-03','x-ms-date':format_datetime(datetime.now(timezone.utc),usegmt=True),**(headers or {})}
        return self.opener.open(Request(self.url+query,method=method,data=body,headers=values),timeout=20)

    def action(self,name,lease_id):
        headers={'Content-Length':'0','x-ms-lease-action':name}
        if name=='acquire':
            headers.update({'x-ms-lease-duration':'60','x-ms-proposed-lease-id':lease_id})
        else:
            headers['x-ms-lease-id']=lease_id
        with self.request('PUT','?comp=lease',b'',headers) as response:
            check(response.status==(201 if name=='acquire' else 200),'Azure lease operation refused')
            if name=='acquire':
                check(response.headers.get('x-ms-lease-id')==lease_id,'Lease identity differs')

    def renew(self):
        while not self.stop.wait(15):
            try:
                self.action('renew',self.lease)
            except Exception:
                self.lost.set()
                return

    def assert_held(self):
        check(self.lease is not None and not self.lost.is_set(),'Recovery lease lost')
        # Renew immediately before a mutation; do not guess that a timed out lease is valid.
        try:
            self.action('renew',self.lease)
        except Exception:
            self.lost.set()
            raise

    @contextmanager
    def fence(self):
        check(self.lease is None,'Lease already active')
        lease_id=str(uuid.uuid4())
        # A lost acquire acknowledgment is not retried. Azure expires the finite lease.
        self.action('acquire',lease_id)
        self.lease=lease_id
        self.lost.clear()
        self.stop.clear()
        worker=threading.Thread(target=self.renew,daemon=True)
        worker.start()
        try:
            yield self
        finally:
            self.stop.set()
            worker.join(timeout=25)
            try:
                if not self.lost.is_set():
                    self.action('release',lease_id)
            finally:
                self.lease=None

    def read(self):
        self.assert_held()
        def get():
            with self.request('GET',headers={'x-ms-lease-id':self.lease}) as response:
                data=response.read(LIMIT+1)
                etag=response.headers.get('ETag')
                check(0<len(data)<=LIMIT and etag,'Recovery ledger unreadable')
                value=json.loads(data,object_pairs_hook=unique)
                check(type(value) is dict,'Recovery ledger invalid')
                return value,etag
        return retry_read(get)

    def compare_write(self,expected_etag,record):
        self.assert_held()
        raw=json.dumps(record,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
        check(0<len(raw)<=LIMIT and expected_etag,'Recovery ledger scope')
        with self.request('PUT',body=raw,headers={'Content-Type':'application/json',
                'x-ms-blob-type':'BlockBlob','If-Match':expected_etag,'x-ms-lease-id':self.lease}) as response:
            check(response.status==201,'Recovery ledger mutation refused')
        observed,_=self.read()
        check(observed==record,'Recovery ledger readback differs')
        return observed

def claim_transfer(control, env, record, phase, release, now, verify_signature):
    """Persist the irreversible submission intent before the provider request."""
    import base64
    ledger,etag=control.read()
    unchanged=release['beforeSchemaContractSha256']==release['afterSchemaContractSha256']
    expected_phase='armed' if unchanged else 'database-transition-committed'
    check(ledger.get('phase')==expected_phase,'FOLIO_RECOVERY_CONTROL_NOT_ARMED')
    scope=ledger.get('authorization')
    signature=ledger.get('signature')
    keys={'schemaVersion','site','window','deployment','release','schema','originalStartup',
          'originalAuth','heldAuth','allowedStartup','deadline','expiresAt','controlBlob',
          'transferRunId','candidate','candidateZipSha256','phasePlanSha256'}
    check(type(scope) is dict and scope.keys()==keys and type(scope['schemaVersion']) is int
          and scope['schemaVersion']==2 and isinstance(signature,str),'FOLIO_RECOVERY_CONTROL_INVALID')
    site=f"/subscriptions/{env['FOLIO_PILOT_AZURE_SUBSCRIPTION_ID']}/resourceGroups/{GROUP}/providers/Microsoft.Web/sites/{APP}"
    check(scope['controlBlob']==control.url and scope['window']==ledger.get('window')
          and scope['site']==ledger.get('site')==site and scope['deployment']==record['deploymentId']
          and scope['release']==release['releasePlan']['expectedLiveSha'] and scope['schema']==release['afterSchemaContractSha256']
          and scope['transferRunId']==env['GITHUB_RUN_ID'] and scope['candidate']==record['candidateSha']
          and scope['candidateZipSha256']==record['candidateZipSha256']
          and scope['phasePlanSha256']==record['phasePlanSha256'],'FOLIO_RECOVERY_CONTROL_SCOPE_MISMATCH')
    deadline=datetime.fromisoformat(scope['deadline'].replace('Z','+00:00'))
    expiry=datetime.fromisoformat(scope['expiresAt'].replace('Z','+00:00'))
    check(deadline.tzinfo==timezone.utc and expiry.tzinfo==timezone.utc
          and now<deadline<expiry<=deadline+timedelta(hours=1) and deadline<=datetime.fromisoformat(phase['expiresAt'].replace('Z','+00:00')),
          'FOLIO_RECOVERY_CONTROL_DEADLINE')
    raw=json.dumps(scope,sort_keys=True,separators=(',',':')).encode()
    verify_signature(raw,base64.b64decode(signature,validate=True),'deadline-recovery')
    control.compare_write(etag,dict(ledger,phase='transfer-started',transferStartedAt=now.isoformat()))
    control.assert_held()
    return scope

def complete_transfer(control, record, deployment):
    state,etag=control.read()
    check(state.get('phase')=='transfer-started' and
          state['authorization']['deployment']==record['deploymentId'] and
          state['authorization']['candidate']==record['candidateSha'],'FOLIO_RECOVERY_CONTROL_TRANSFER_CHANGED')
    return control.compare_write(etag,dict(state,phase='transfer-complete',newDeployment=deployment))
