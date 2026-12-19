#!/usr/bin/env python3
"""Add one live EXPIRED escrow to PayProof v3 testnet evidence."""
import hashlib, json, os, pathlib, re, secrets, subprocess, sys, time
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from payproof_crypto import aead_encrypt
ROOT = pathlib.Path(__file__).resolve().parent.parent
os.chdir(ROOT)
os.environ["PATH"] = f"{pathlib.Path.home()}/.cargo/bin:{pathlib.Path.home()}/.cache/payproof-toolchain:" + os.environ["PATH"]
os.environ["XDG_CONFIG_HOME"] = str(ROOT / ".stellar-config")
RPC="http://127.0.0.1:8899"; PASS="Test SDF Network ; September 2015"
TOKEN="CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC"
CONTRACT="CCKZYJ3PNPGYZYZF7PIGF3K5S6O2T5K3CCJYAYHDG6DPR6CAPMGQXXJM"
LOG=open(ROOT/"evidence/expire-v3.log","w")
def log(m): print(m); LOG.write(m+"\n"); LOG.flush()
def run(cmd):
    p=subprocess.run(cmd,capture_output=True,text=True)
    LOG.write(f"$ {' '.join(cmd)}\n{p.stdout}{p.stderr}\n"); LOG.flush()
    if p.returncode: raise RuntimeError(p.stderr[-2000:])
    return p
def invoke(source,fn,*args):
    p=run(["stellar","contract","invoke","--id",CONTRACT,"--source-account",source,
           "--rpc-url",RPC,"--network-passphrase",PASS,"--",fn,*args])
    tx=re.findall(r"[0-9a-f]{64}",p.stderr)
    return p.stdout.strip().strip('"'), (tx[-1] if tx else "")
def sha(b): return hashlib.sha256(b).hexdigest()
bridge=subprocess.Popen([sys.executable,"scripts/rpc-bridge.py"])
try:
    time.sleep(1)
    buyer=run(["stellar","keys","address","buyer"]).stdout.strip()
    seller=run(["stellar","keys","address","seller"]).stdout.strip()
    plain=b'{"symbol":"XLM","price":"0.42","source":"payproof-expire-v3"}'
    key,nonce=secrets.token_bytes(32),secrets.token_bytes(12)
    sealed=aead_encrypt(key,nonce,plain)
    deadline=int(time.time())+75
    out,quote_tx=invoke("seller","quote","--buyer",buyer,"--seller",seller,"--token",TOKEN,
        "--amount","10000000","--payload_hash",sha(plain),"--ciphertext_hash",sha(sealed),
        "--key_hash",sha(key),"--schema_id","1","--payload_len",str(len(plain)),
        "--nonce",nonce.hex(),"--deadline",str(deadline),"--challenge_secs","600")
    qid=int(out); log(f"escrow {qid} quoted deadline={deadline} quote_tx={quote_tx}")
    _,accept_tx=invoke("buyer","accept","--id",str(qid))
    log(f"escrow {qid} accepted accept_tx={accept_tx}; seller stays silent")
    wait=deadline-int(time.time())+8
    if wait>0: time.sleep(wait)
    status,expire_tx=invoke("seller","expire","--id",str(qid))
    log(f"escrow {qid} EXPIRED status={status} expire_tx={expire_tx}")
    assert status=="3"
    out,_=invoke("seller","get","--id",str(qid))
    esc=json.loads(out); assert esc["status"]==3, esc
    result={"id":qid,"verdict":"EXPIRED","via":"silence-past-deadline",
            "quote_tx":quote_tx,"accept_tx":accept_tx,"settle_tx":expire_tx,
            "tx":expire_tx,"event_topic":"expired","payload_hash":sha(plain),
            "deadline":deadline}
    (ROOT/"evidence/expire-v3.json").write_text(json.dumps(result,indent=2)+"\n")
    log(json.dumps(result))
finally:
    bridge.terminate()
