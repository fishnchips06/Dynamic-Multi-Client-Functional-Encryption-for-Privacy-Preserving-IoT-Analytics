"""Run beside the original lu_dmcfe_sim.py, with its dependencies installed."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from py_ecc.bls.point_compression import compress_G1, decompress_G1
from lu_dmcfe_sim import Device, Cluster
from secure_ingress import Ingress, Rejected, sign_packet

def main():
    cl=Cluster('C1',[Device(i) for i in (1,2,3)])
    keys={i:Ed25519PrivateKey.generate() for i in cl.roster()}
    gate=Ingress(cl.name,cl.epoch,{i:k.public_key() for i,k in keys.items()})
    old=None
    for slot in (1,2):
        if slot==2:
            cl.leave(1); gate.update_roster(cl.epoch,{i:keys[i].public_key() for i in cl.roster()})
            try: gate.accept(old,slot)
            except Rejected as e: print('Old packet rejected:',e)
            else: raise AssertionError('old packet accepted')
            forged=sign_packet(keys[1],cl.name,cl.epoch,slot,1,old.payload)
            try: gate.accept(forged,slot)
            except Rejected as e: print('Revoked device rejected:',e)
            else: raise AssertionError('revoked device accepted')
        readings={i:10*i for i in cl.roster()}; weights={i:2 for i in cl.roster()}; label=cl.label(slot)
        cts={}
        for i in cl.roster():
            ct=cl.members[i].enc(readings[i],label)
            raw=int(compress_G1(ct)).to_bytes(48,'big')
            p=sign_packet(keys[i],cl.name,cl.epoch,slot,i,raw)
            if slot==1 and i==1: old=p
            accepted=gate.accept(p,slot)
            cts[i]=decompress_G1(int.from_bytes(accepted,'big'))
        shares=cl.keyshares(weights,'f1|e%d'%cl.epoch)
        expected=sum(readings[i]*weights[i] for i in readings)
        actual=cl.decrypt(cts,weights,shares,label)
        assert actual==expected,(actual,expected)
        print('Slot',slot,'authenticated aggregate:',actual,'expected:',expected,'PASS')

if __name__=='__main__': main()
