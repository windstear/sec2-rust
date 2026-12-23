"""Run with IDF_PATH set, using ESP-IDF 5.5.1 Python environment. Synthetic test data only."""
import sys, os, json, hashlib
sys.path.insert(0, os.path.join(os.environ['IDF_PATH'], 'tools', 'esp_prov'))
from security import srp6a as srp
from proto import session_pb2 as sess, wifi_config_pb2 as cfg, wifi_scan_pb2 as scan
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
seed=bytes(range(1,33))
srp.get_random_of_length=lambda _: int.from_bytes(seed,'big')
client=srp.Srp6a('test','test-only')
_,A=client.start_authentication()
salt=bytes(range(1,17))
B=hashlib.shake_256(b'fixture B').digest(384)
M=client.process_challenge(salt,B)
key=client.K[:32]
aes=AESGCM(key)
nonce=lambda i: b'testonly'+i.to_bytes(4,'big')
def frame(i,**data):
    s=sess.SessionData(sec_ver=2);s.sec2.msg=i
    m=getattr(s.sec2,['sc0','sr0','sc1','sr1'][i]);
    for k,v in data.items(): setattr(m,k,v)
    return s.SerializeToString().hex()
f=[frame(0,client_username=b'test',client_pubkey=A),frame(1,device_salt=salt,device_pubkey=B),frame(2,client_proof=M),frame(3,device_proof=client.H_AMK,device_nonce=nonce(1))]
for mod,types in [(scan.WiFiScanPayload,['cmd_scan_start','resp_scan_start','cmd_scan_status','resp_scan_status','cmd_scan_result','resp_scan_result']),(cfg.WiFiConfigPayload,['cmd_set_config','resp_set_config','cmd_apply_config','resp_apply_config','cmd_get_status','resp_get_status'])]:
    for i,name in enumerate(types):
        msg=mod(msg=i if mod==scan.WiFiScanPayload else (i+2)%6);v=getattr(msg,name);v.SetInParent()
        if name=='cmd_scan_start': v.group_channels=0;v.period_ms=120
        if name=='resp_scan_status': v.scan_finished=True;v.result_count=1
        if name=='cmd_scan_result': v.count=1
        if name=='resp_scan_result': v.entries.add(ssid=b'lab',channel=36,rssi=-61,auth=3)
        if name=='cmd_set_config': v.ssid=b'lab';v.passphrase=b'test1234'
        if name=='resp_get_status': v.connected.ip4_addr='192.0.2.1'
        f.append(aes.encrypt(nonce(len(f)-3),msg.SerializeToString(),None).hex())
print(json.dumps(f))
