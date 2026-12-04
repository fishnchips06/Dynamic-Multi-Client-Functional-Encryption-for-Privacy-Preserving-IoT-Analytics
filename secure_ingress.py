"""Experimental authenticated ingress for LU-DMCFE; not a complete FE security proof."""
import json
from dataclasses import dataclass, replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

@dataclass(frozen=True)
class Envelope:
    cluster: str
    epoch: int
    slot: int
    device: int
    channel: str
    payload: bytes
    signature: bytes = b''
    def message(self):
        return json.dumps(['LU-DMCFE-ingress-v1',self.cluster,self.epoch,self.slot,self.device,self.channel,self.payload.hex()],separators=(',',':')).encode()

def sign_packet(key, cluster, epoch, slot, device, payload, channel='temp'):
    p=Envelope(cluster,epoch,slot,device,channel,payload)
    return replace(p,signature=key.sign(p.message()))

class Rejected(ValueError): pass

class Ingress:
    def __init__(self, cluster, epoch, roster):
        self.cluster=cluster; self.epoch=epoch; self.roster=dict(roster); self.seen=set()
    def update_roster(self, epoch, roster):
        # Trusted local control plane; remote roster authentication is out of scope.
        if epoch != self.epoch+1: raise Rejected('non-consecutive roster epoch')
        self.roster=dict(roster); self.epoch=epoch; self.seen.clear()
    def accept(self, p, slot, channel='temp'):
        if p.cluster != self.cluster: raise Rejected('wrong cluster')
        if p.epoch != self.epoch: raise Rejected('stale or future epoch')
        if p.slot != slot or p.channel != channel: raise Rejected('wrong slot or channel')
        if p.device not in self.roster: raise Rejected('not a roster member')
        if not isinstance(p.payload,bytes) or len(p.payload)!=48: raise Rejected('invalid payload length')
        try: self.roster[p.device].verify(p.signature,p.message())
        except InvalidSignature: raise Rejected('invalid signature') from None
        key=(p.epoch,p.slot,p.channel,p.device)
        if key in self.seen: raise Rejected('duplicate submission')
        self.seen.add(key)
        return p.payload
