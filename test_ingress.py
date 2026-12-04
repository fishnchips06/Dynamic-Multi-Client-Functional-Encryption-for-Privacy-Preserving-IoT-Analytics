import unittest
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from secure_ingress import Ingress, Rejected, sign_packet

class TestIngress(unittest.TestCase):
    def setUp(self):
        self.keys={i:Ed25519PrivateKey.generate() for i in (1,2,3)}
        self.roster={i:self.keys[i].public_key() for i in (1,2)}
        self.g=Ingress('C1',0,self.roster)
    def packet(self,i=1,epoch=0,slot=1,cluster='C1',payload=b'x'*48):
        return sign_packet(self.keys[i],cluster,epoch,slot,i,payload)
    def test_valid(self): self.assertEqual(self.g.accept(self.packet(),1),b'x'*48)
    def test_unknown(self):
        with self.assertRaisesRegex(Rejected,'not a roster'): self.g.accept(self.packet(3),1)
    def test_revoked(self):
        self.g.update_roster(1,{2:self.roster[2]})
        with self.assertRaisesRegex(Rejected,'not a roster'): self.g.accept(self.packet(epoch=1),1)
    def test_stale(self):
        self.g.update_roster(1,self.roster)
        with self.assertRaisesRegex(Rejected,'epoch'): self.g.accept(self.packet(),1)
    def test_future(self):
        with self.assertRaisesRegex(Rejected,'epoch'): self.g.accept(self.packet(epoch=1),1)
    def test_replay(self):
        p=self.packet(); self.g.accept(p,1)
        with self.assertRaisesRegex(Rejected,'duplicate'): self.g.accept(p,1)
    def test_tamper(self):
        with self.assertRaisesRegex(Rejected,'signature'): self.g.accept(replace(self.packet(),payload=b'y'*48),1)
    def test_impersonation(self):
        with self.assertRaisesRegex(Rejected,'signature'): self.g.accept(replace(self.packet(2),device=1),1)
    def test_cross_cluster(self):
        with self.assertRaisesRegex(Rejected,'cluster'): self.g.accept(self.packet(cluster='C2'),1)
    def test_wrong_slot(self):
        with self.assertRaisesRegex(Rejected,'slot'): self.g.accept(self.packet(slot=2),1)
    def test_bad_length(self):
        with self.assertRaisesRegex(Rejected,'length'): self.g.accept(self.packet(payload=b'x'),1)
    def test_rollback(self):
        with self.assertRaisesRegex(Rejected,'epoch'): self.g.update_roster(0,self.roster)
    def test_remaining_member(self):
        self.g.update_roster(1,{2:self.roster[2]}); self.assertEqual(self.g.accept(self.packet(2,epoch=1),1),b'x'*48)
    def test_failed_signature_not_consumed(self):
        p=self.packet()
        with self.assertRaises(Rejected): self.g.accept(replace(p,signature=b'bad'),1)
        self.assertEqual(self.g.accept(p,1),p.payload)

if __name__=='__main__': unittest.main(verbosity=2)
