"""Interactive LU-DMCFE demo. Run: python3 -m streamlit run dashboard.py"""
import streamlit as st
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from py_ecc.bls.point_compression import compress_G1, decompress_G1
from lu_dmcfe_sim import Device, Cluster
from secure_ingress import Ingress, Rejected, sign_packet

st.set_page_config(page_title='LU-DMCFE | Live lab', layout='wide')

def init():
    cl=Cluster('C1',[Device(i) for i in (1,2,3)])
    keys={i:Ed25519PrivateKey.generate() for i in cl.roster()}
    st.session_state.lab=dict(cl=cl,keys=keys,gate=Ingress(cl.name,cl.epoch,{i:k.public_key() for i,k in keys.items()}),slot=1,nextid=4,old=None,revoked=[],logs=[],result=None)
if 'lab' not in st.session_state: init()
s=st.session_state.lab; cl=s['cl']; gate=s['gate']; keys=s['keys']
def packet(i,slot=None):
    slot=s['slot'] if slot is None else slot
    raw=int(compress_G1(cl.members[i].enc(10*i,cl.label(slot)))).to_bytes(48,'big')
    return sign_packet(keys[i],cl.name,cl.epoch,slot,i,raw)
def log(action, outcome, detail):
    s['logs'].insert(0,{'Action':action,'Outcome':outcome,'Details':detail})
def sync():
    gate.update_roster(cl.epoch,{i:keys[i].public_key() for i in cl.roster()}); s['result']=None

def probe(p,action):
    try: gate.accept(p,s['slot'])
    except Rejected as e: log(action,'REJECTED',str(e))
    else: log(action,'ACCEPTED','Unexpected acceptance; investigate')

st.title('LU-DMCFE | Interactive cryptography lab')
st.caption('Live BLS12-381 functional encryption • Ed25519 authenticated admission • dynamic device membership')
if st.sidebar.button('Reset experiment'):
    init(); st.rerun()
st.sidebar.markdown('### Demo sequence\n1. Run encrypted aggregate.\n2. Revoke a device.\n3. Test stale and revoked packets.\n4. Run aggregate again.\n5. Test replay and tampering.')
a,b,c=st.columns(3)
a.metric('Active devices',len(cl.members)); b.metric('Cluster epoch',cl.epoch); c.metric('Next slot',s['slot'])
st.subheader('01 / IoT device roster')
st.dataframe([{'Device':f'IoT-{i:02}','Demo reading':10*i,'Weight':2,'Status':'Active'} for i in cl.roster()]+[{'Device':f'IoT-{i:02}','Demo reading':None,'Weight':None,'Status':'Revoked'} for i in s['revoked']],use_container_width=True,hide_index=True)
st.caption('Readings are visible here for demonstration and correctness checking only, not as a claimed cloud view.')
a,b=st.columns(2)
if a.button('Add device',use_container_width=True,disabled=len(cl.members)>=8 or s['nextid']>100):
    i=s['nextid']; s['nextid']+=1; keys[i]=Ed25519PrivateKey.generate(); touched,ops=cl.join(Device(i)); sync(); log('Join','PASS',f'Device {i}; {touched} touched; {ops["x25519"]} X25519 operations'); st.rerun()
i=b.selectbox('Device to revoke',cl.roster())
if b.button('Revoke selected device',use_container_width=True,disabled=len(cl.members)<=2):
    s['old']=packet(i); touched,ops,_=cl.leave(i); s['revoked'].append(i); sync(); log('Revoke','PASS',f'Device {i}; {ops["x25519"]} X25519 operations'); st.rerun()
st.divider(); st.subheader('02 / Authenticated functional decryption')
st.markdown('**Devices encrypt → Ed25519 admission → accepted ciphertexts → FE weighted sum**')
if st.button('Run live encrypted aggregate',type='primary',use_container_width=True):
    with st.spinner('Performing real curve operations and pairings…'):
        slot=s['slot']; weights={i:2 for i in cl.roster()}; cts={}
        try:
            for i in cl.roster():
                p=packet(i); raw=gate.accept(p,slot); cts[i]=decompress_G1(int.from_bytes(raw,'big'))
            shares=cl.keyshares(weights,'f1|e%d'%cl.epoch)
            actual=cl.decrypt(cts,weights,shares,cl.label(slot)); expected=sum(20*i for i in cl.roster())
            s['result']=(actual,expected,slot,len(cts)); log('Aggregate','PASS' if actual==expected else 'FAIL',f'Recovered {actual}; expected {expected}')
        except Exception as e: log('Aggregate','ERROR',str(e)); s['result']=None
        finally: s['slot']+=1
    st.rerun()
if s['result']:
    actual,expected,slot,count=s['result']; x,y,z=st.columns(3); x.metric('Recovered weighted sum',str(actual)); y.metric('Expected sum',expected); z.metric('Authenticated packets',count)
    (st.success if actual==expected else st.error)(f'Slot {slot}: '+('Correct aggregate recovered' if actual==expected else 'Aggregate mismatch'))
st.divider(); st.subheader('03 / Security challenge lab')
a,b,c,d=st.columns(4)
if a.button('Replay packet',use_container_width=True):
    p=packet(cl.roster()[0]); gate.accept(p,s['slot']); probe(p,'Replay'); s['slot']+=1; st.rerun()
if b.button('Tamper ciphertext',use_container_width=True):
    p=packet(cl.roster()[0]); probe(replace(p,payload=bytes([p.payload[0]^1])+p.payload[1:]),'Tamper'); s['slot']+=1; st.rerun()
if c.button('Old epoch',disabled=s['old'] is None,use_container_width=True):
    probe(s['old'],'Old epoch'); st.rerun()
if d.button('Revoked device',disabled=not s['revoked'],use_container_width=True):
    i=s['revoked'][-1]; p=sign_packet(keys[i],cl.name,cl.epoch,s['slot'],i,s['old'].payload); probe(p,'Revoked device'); st.rerun()
st.subheader('04 / Live event log')
if s['logs']: st.dataframe(s['logs'],hide_index=True,use_container_width=True)
else: st.info('Run an experiment to populate the log.')
st.caption('Experimental prototype only. Trusted local roster, in-memory replay state, simplified hash-to-group. This is not a proof of full cryptographic security. Single-cluster dashboard; original repository demo covers tier-2 aggregation.')
