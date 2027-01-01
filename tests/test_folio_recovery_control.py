import base64
from datetime import datetime,timedelta,timezone
from pathlib import Path
import sys
from unittest import TestCase
from unittest.mock import Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from folio_recovery_control import claim_transfer, complete_transfer, RecoveryLease
from verify_folio_pilot_azure import APP,GROUP,Refusal


class RecoveryFenceTests(TestCase):
    def setUp(self):
        self.now=datetime.now(timezone.utc)
        self.env=dict(GITHUB_RUN_ID='123',FOLIO_PILOT_AZURE_SUBSCRIPTION_ID='1'*8+'-'+'1'*4+'-'+'1'*4+'-'+'1'*4+'-'+'1'*12)
        self.site=f"/subscriptions/{self.env['FOLIO_PILOT_AZURE_SUBSCRIPTION_ID']}/resourceGroups/{GROUP}/providers/Microsoft.Web/sites/{APP}"
        self.release=dict(releasePlan=dict(expectedLiveSha='a'*40),
                          beforeSchemaContractSha256='b'*64,afterSchemaContractSha256='b'*64)
        self.record=dict(deploymentId='fixture',candidateSha='c'*40,candidateZipSha256='d'*64,phasePlanSha256='e'*64)
        self.phase=dict(expiresAt=(self.now+timedelta(minutes=10)).isoformat())
        self.blob=Mock(spec=["read","compare_write","assert_held","url"])
        self.blob.url='https://fixture.blob.core.windows.net/control/folio-recovery-control.json'
        self.scope=dict(schemaVersion=2,site=self.site,window='window',deployment='fixture',release='a'*40,schema='b'*64,
                        originalStartup='normal',originalAuth='1'*64,heldAuth='2'*64,allowedStartup=['normal'],
                        deadline=(self.now+timedelta(minutes=5)).isoformat(),expiresAt=(self.now+timedelta(minutes=15)).isoformat(),
                        controlBlob=self.blob.url,transferRunId='123',candidate='c'*40,candidateZipSha256='d'*64,phasePlanSha256='e'*64)
        self.ledger=dict(phase='armed',site=self.site,window='window',authorization=self.scope,signature=base64.b64encode(b'sig').decode())
        self.blob.read.return_value=(self.ledger,'etag')
        self.verify=Mock()

    def claim(self):
        return claim_transfer(self.blob,self.env,self.record,self.phase,self.release,self.now,self.verify)

    def test_signed_transfer_claim_precedes_provider_and_is_irreversible(self):
        self.claim()
        self.verify.assert_called_once()
        self.assertEqual(self.verify.call_args.args[2],'deadline-recovery')
        self.assertEqual(self.blob.compare_write.call_args.args[1]['phase'],'transfer-started')
        self.blob.assert_held.assert_called_once()
        self.blob.read.return_value=(dict(self.ledger,phase='transfer-started'),'next')
        with self.assertRaises(Refusal):
            self.claim()
        complete_transfer(self.blob,self.record,'new')
        self.assertEqual(self.blob.compare_write.call_args.args[1]['phase'],'transfer-complete')

    def test_claim_binds_nested_live_release_before_writing(self):
        self.release['releasePlan']['expectedLiveSha']='f'*40
        with self.assertRaises(Refusal):
            self.claim()
        self.verify.assert_not_called()
        self.blob.compare_write.assert_not_called()

    def test_wrong_run_deadline_signature_or_recovery_phase_stops(self):
        for scope in (dict(self.scope,transferRunId='999'),dict(self.scope,deadline=self.now.isoformat()),
                      dict(self.scope,site='wrong')):
            self.blob.read.return_value=(dict(self.ledger,authorization=scope),'etag')
            with self.assertRaises(Refusal):self.claim()
        self.blob.read.return_value=(dict(self.ledger,phase='recovering'),'etag')
        with self.assertRaises(Refusal):self.claim()
        self.blob.read.return_value=(self.ledger,'etag')
        self.verify.side_effect=Refusal('signature refused')
        with self.assertRaises(Refusal):self.claim()
        self.blob.compare_write.assert_not_called()
