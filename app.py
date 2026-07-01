# ============================================
# LenDen Pro — Smart Finance Tracker
# Full Python Backend with MongoDB + AES-256
# + Advanced DevTools Disabler
# ============================================
# Requirements: pip install flask flask-cors pycryptodome pymongo dnspython gunicorn
# Run Local: python app.py
# Run Heroku: gunicorn app:app
# ============================================

from flask import Flask, request, jsonify
from flask_cors import CORS
import json
import os
import uuid
import base64
import hashlib
from datetime import datetime

# ---- MongoDB Atlas Setup ----
from pymongo import MongoClient

MONGO_URI = os.environ.get('MONGODB_URI', 'mongodb://localhost:27017/')
client = MongoClient(MONGO_URI)
db = client.lenden_pro_db
users_col = db.users
data_col = db.data

# ---- AES-256 ENCRYPTION (PyCryptodome) ----
try:
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import pad, unpad
    from Crypto.Random import get_random_bytes
    CRYPTO_OK = True
except ImportError:
    CRYPTO_OK = False
    print("WARNING: pycryptodome not installed. Run: pip install pycryptodome")

_SECRET_PASSPHRASE = "LenDenPro_SecureKey_2024_AES256_Encryption!"
SECRET_KEY = hashlib.sha256(_SECRET_PASSPHRASE.encode('utf-8')).digest()  # 32 bytes

def encrypt_text(plaintext: str) -> str:
    if not CRYPTO_OK:
        return plaintext
    try:
        iv = get_random_bytes(16)
        cipher = AES.new(SECRET_KEY, AES.MODE_CBC, iv)
        ct = cipher.encrypt(pad(plaintext.encode('utf-8'), AES.block_size))
        return base64.b64encode(iv + ct).decode('utf-8')
    except Exception as e:
        print(f"Encrypt error: {e}")
        return plaintext

def decrypt_text(b64: str) -> str:
    if not CRYPTO_OK:
        return b64
    try:
        blob = base64.b64decode(b64)
        iv, ct = blob[:16], blob[16:]
        cipher = AES.new(SECRET_KEY, AES.MODE_CBC, iv)
        return unpad(cipher.decrypt(ct), AES.block_size).decode('utf-8')
    except Exception as e:
        print(f"Decrypt error: {e}")
        return None


app = Flask(__name__)
CORS(app)

# ---- ROUTES ----

@app.route('/')
def index():
    return HTML_CONTENT

@app.route('/api/register', methods=['POST'])
def register():
    data = request.json or {}
    email = (data.get('email') or '').lower().strip()
    name = (data.get('name') or '').strip()
    password = data.get('password') or ''
    ip = data.get('ip') or '127.0.0.1'
    currency = data.get('currency') or 'INR'
    currency_symbol = data.get('currency_symbol') or '₹'

    if not email or not name or not password:
        return jsonify({'error': 'All fields are required'}), 400

    if users_col.find_one({'email': email}):
        return jsonify({'error': 'Email already registered. Please login.'}), 400

    user_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{email}_{ip}"))

    users_col.insert_one({
        'uuid': user_uuid,
        'name': name,
        'email': email,
        'password': password,  # In production, hash this!
        'ip': ip,
        'currency': currency,
        'currency_symbol': currency_symbol,
        'created_at': datetime.now().isoformat()
    })

    # Initialize EMPTY encrypted data store for new user
    empty_data = {'transactions': [], 'customEC': {}, 'customIT': {}}
    encrypted_payload = encrypt_text(json.dumps(empty_data))
    data_col.update_one(
        {'uuid': user_uuid},
        {'$set': {'payload': encrypted_payload}},
        upsert=True
    )

    return jsonify({
        'success': True,
        'uuid': user_uuid,
        'name': name,
        'email': email,
        'currency': currency,
        'currency_symbol': currency_symbol,
        'created_at': users_col.find_one({'uuid': user_uuid})['created_at'],
        'is_new': True
    })

@app.route('/api/login', methods=['POST'])
def login():
    data = request.json or {}
    email = (data.get('email') or '').lower().strip()
    password = data.get('password') or ''

    user = users_col.find_one({'email': email})
    if not user:
        return jsonify({'error': 'Email not registered'}), 404

    if user['password'] != password:
        return jsonify({'error': 'Incorrect password'}), 401

    return jsonify({
        'success': True,
        'uuid': user['uuid'],
        'name': user['name'],
        'email': user['email'],
        'currency': user.get('currency', 'INR'),
        'currency_symbol': user.get('currency_symbol', '₹'),
        'created_at': user.get('created_at', ''),
        'is_new': False
    })

@app.route('/api/verify', methods=['POST'])
def verify():
    data = request.json or {}
    user_uuid = data.get('uuid')
    if not user_uuid:
        return jsonify({'error': 'UUID required'}), 400

    user = users_col.find_one({'uuid': user_uuid})
    if not user:
        return jsonify({'error': 'Session expired. Please login again.'}), 401

    return jsonify({
        'success': True,
        'uuid': user_uuid,
        'name': user['name'],
        'email': user['email'],
        'currency': user.get('currency', 'INR'),
        'currency_symbol': user.get('currency_symbol', '₹'),
        'created_at': user.get('created_at', ''),
        'is_new': False
    })

@app.route('/api/data', methods=['GET', 'POST'])
def user_data():
    if request.method == 'GET':
        user_uuid = request.args.get('uuid')
    else:
        body = request.json or {}
        user_uuid = body.get('uuid')

    if not user_uuid:
        return jsonify({'error': 'UUID required'}), 400

    user = users_col.find_one({'uuid': user_uuid})
    if not user:
        return jsonify({'error': 'Unauthorized'}), 401

    if request.method == 'GET':
        data_doc = data_col.find_one({'uuid': user_uuid})
        if not data_doc:
            return jsonify({'transactions': [], 'customEC': {}, 'customIT': {}})
        
        decrypted = decrypt_text(data_doc.get('payload', ''))
        if decrypted:
            return jsonify(json.loads(decrypted))
        return jsonify({'transactions': [], 'customEC': {}, 'customIT': {}})

    # POST — save user data (encrypted)
    body = request.json or {}
    new_data = {
        'transactions': body.get('transactions', []),
        'customEC': body.get('customEC', {}),
        'customIT': body.get('customIT', {})
    }
    encrypted_payload = encrypt_text(json.dumps(new_data))
    data_col.update_one(
        {'uuid': user_uuid},
        {'$set': {'payload': encrypted_payload}},
        upsert=True
    )
    return jsonify({'success': True})


HTML_CONTENT = """<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>LenDen Karo - A Smart Finance Tracker</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/jspdf/2.5.1/jspdf.umd.min.js"></script>
<!-- Disable DevTools Library -->
<script src="https://cdn.jsdelivr.net/npm/disable-devtool/disable-devtool.min.js"></script>
<style>
:root[data-theme="dark"]{--bg:#04060f;--bg2:#080d1a;--card:#0e1525;--card2:#121c30;--glass:rgba(255,255,255,.03);--border:rgba(255,255,255,.07);--bacc:rgba(99,179,237,.15);--t1:#e8f4fd;--t2:#8ba7c7;--t3:#3d5a7a;--shadow:rgba(0,0,0,.4);--nav-bg:rgba(4,6,15,.97);--hdr-bg:rgba(4,6,15,.93);--sheet:#080d1a;--inp:#0e1525;--divider:rgba(255,255,255,.05)}
:root[data-theme="light"]{--bg:#f0f4ff;--bg2:#fff;--card:#fff;--card2:#f8faff;--glass:rgba(0,0,0,.02);--border:rgba(0,0,0,.08);--bacc:rgba(59,130,246,.2);--t1:#0f172a;--t2:#475569;--t3:#94a3b8;--shadow:rgba(0,0,0,.07);--nav-bg:rgba(255,255,255,.97);--hdr-bg:rgba(240,244,255,.95);--sheet:#fff;--inp:#f8faff;--divider:rgba(0,0,0,.04)}
:root{--blue:#4f8ef7;--bluel:#7ab3ff;--cyan:#22d3ee;--em:#10d98a;--red:#ff4d6d;--ora:#ff8c42;--yel:#ffd166;--pur:#c084fc;--tea:#2dd4bf;--nav-h:64px}
*{margin:0;padding:0;box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html,body{height:100%;background:var(--bg);color:var(--t1);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',system-ui,sans-serif;overflow:hidden;transition:background .3s,color .3s}
.hidden{display:none!important}
#app{max-width:480px;margin:0 auto;height:100dvh;display:flex;flex-direction:column;overflow:hidden;background:var(--bg);position:relative}

.auth-screen{position:fixed;inset:0;z-index:9999;display:flex;align-items:center;justify-content:center;background:var(--bg);overflow:hidden}
.auth-bg{position:absolute;inset:0;overflow:hidden;pointer-events:none}
.auth-orb1{position:absolute;top:-120px;right:-90px;width:320px;height:320px;background:radial-gradient(circle,rgba(79,142,247,.18),transparent 70%);border-radius:50%;animation:af 8s ease-in-out infinite}
.auth-orb2{position:absolute;bottom:-90px;left:-70px;width:270px;height:270px;background:radial-gradient(circle,rgba(34,211,238,.14),transparent 70%);border-radius:50%;animation:af 10s ease-in-out infinite reverse}
.auth-orb3{position:absolute;top:35%;left:25%;width:200px;height:200px;background:radial-gradient(circle,rgba(16,217,138,.1),transparent 70%);border-radius:50%;animation:af 12s ease-in-out infinite}
@keyframes af{0%,100%{transform:translate(0,0) scale(1)}50%{transform:translate(20px,-20px) scale(1.1)}}
.auth-card{position:relative;z-index:1;width:100%;max-width:380px;margin:20px;padding:34px 28px;background:var(--card);border:1px solid var(--border);border-radius:26px;box-shadow:0 20px 60px var(--shadow);animation:au .5s cubic-bezier(.34,1.56,.64,1)}
@keyframes au{from{opacity:0;transform:translateY(30px) scale(.95)}to{opacity:1;transform:translateY(0) scale(1)}}
.auth-logo{text-align:center;margin-bottom:26px}
.auth-orb-wrap{width:60px;height:60px;border-radius:20px;background:linear-gradient(135deg,#4f8ef7,#22d3ee,#10d98a);display:inline-flex;align-items:center;justify-content:center;box-shadow:0 0 32px rgba(79,142,247,.45);margin-bottom:14px}
.auth-orb-wrap svg{width:30px;height:30px;color:#fff}
.auth-title{font-size:26px;font-weight:900;background:linear-gradient(135deg,#7ab3ff,#22d3ee,#10d98a);-webkit-background-clip:text;-webkit-text-fill-color:transparent;letter-spacing:-.6px}
.auth-sub{font-size:11px;color:var(--t3);margin-top:3px;font-weight:600}
.auth-tabs{display:flex;gap:4px;background:var(--card2);border:1px solid var(--border);border-radius:13px;padding:4px;margin-bottom:22px}
.auth-tab{flex:1;text-align:center;padding:10px;border-radius:10px;font-size:12px;font-weight:800;color:var(--t3);cursor:pointer;transition:all .25s;letter-spacing:.3px}
.auth-tab.active{background:linear-gradient(135deg,#4f8ef7,#22d3ee);color:#fff;box-shadow:0 2px 12px rgba(79,142,247,.3)}
.auth-form{display:flex;flex-direction:column}
.auth-fg{margin-bottom:14px}
.auth-fl{display:block;font-size:10px;font-weight:800;color:var(--t3);text-transform:uppercase;letter-spacing:.7px;margin-bottom:7px}
.auth-fi{width:100%;background:var(--inp);border:1.5px solid var(--border);border-radius:12px;padding:13px 40px 13px 14px;font-size:13.5px;color:var(--t1);outline:none;transition:all .2s}
.auth-fi:focus{border-color:rgba(79,142,247,.5);box-shadow:0 0 0 4px rgba(79,142,247,.08)}
.auth-fi::placeholder{color:var(--t3)}
.pw-wrap{position:relative}
.pw-toggle{position:absolute;right:12px;top:50%;transform:translateY(-50%);cursor:pointer;color:var(--t3);display:flex;align-items:center}
.pw-toggle svg{width:16px;height:16px}
.auth-error{font-size:11.5px;color:var(--red);margin-bottom:10px;min-height:16px;font-weight:600;display:flex;align-items:center;gap:5px}
.auth-error:empty{min-height:0;margin:0}
.auth-btn{width:100%;padding:14px;border-radius:13px;border:none;font-size:14px;font-weight:900;cursor:pointer;background:linear-gradient(135deg,#4f8ef7,#22d3ee);color:#fff;box-shadow:0 4px 20px rgba(79,142,247,.4);transition:all .2s;letter-spacing:.3px}
.auth-btn:active{transform:scale(.97)}
.auth-btn:disabled{opacity:.55;cursor:not-allowed}
.auth-footer{text-align:center;margin-top:18px;padding-top:16px;border-top:1px solid var(--border)}
.auth-info{font-size:10px;color:var(--t3);display:flex;align-items:center;justify-content:center;gap:5px;font-weight:600}
.auth-info svg{width:12px;height:12px}
.auth-ip{font-size:9px;color:var(--t3);margin-top:6px;opacity:.6}

#hdr{position:sticky;top:0;z-index:100;background:var(--hdr-bg);backdrop-filter:blur(24px) saturate(180%);-webkit-backdrop-filter:blur(24px) saturate(180%);border-bottom:1px solid var(--border);padding:calc(env(safe-area-inset-top,0px)+9px) 13px 9px;display:flex;align-items:center;justify-content:space-between;box-shadow:0 1px 20px var(--shadow);flex-shrink:0}
.brand{display:flex;align-items:center;gap:8px}
.brand-orb{width:33px;height:33px;border-radius:11px;background:linear-gradient(135deg,#4f8ef7,#22d3ee,#10d98a);display:flex;align-items:center;justify-content:center;box-shadow:0 0 18px rgba(79,142,247,.45);flex-shrink:0}
.brand-orb svg{width:17px;height:17px;color:#fff}
.app-title{font-size:16.5px;font-weight:900;background:linear-gradient(135deg,#7ab3ff,#22d3ee,#10d98a);-webkit-background-clip:text;-webkit-text-fill-color:transparent;letter-spacing:-.5px}
.app-sub{font-size:9px;color:var(--t3);margin-top:1px}
.hacts{display:flex;gap:4px;align-items:center}
.hbtn{width:33px;height:33px;border-radius:10px;border:1px solid var(--border);background:var(--glass);display:flex;align-items:center;justify-content:center;cursor:pointer;transition:all .2s;color:var(--t2);position:relative;flex-shrink:0}
.hbtn svg{width:15px;height:15px}
.hbtn:active{transform:scale(.88)}
.hbtn.logout{border-color:rgba(255,77,109,.2);color:var(--red)}
.theme-track{width:42px;height:22px;border-radius:11px;background:var(--card2);border:1px solid var(--border);cursor:pointer;display:flex;align-items:center;padding:2px;flex-shrink:0}
.theme-thumb{width:17px;height:17px;border-radius:50%;background:linear-gradient(135deg,#4f8ef7,#22d3ee);transition:all .3s;display:flex;align-items:center;justify-content:center;box-shadow:0 2px 8px rgba(79,142,247,.4)}
.theme-thumb svg{width:9px;height:9px;color:#fff}
[data-theme="light"] .theme-thumb{transform:translateX(20px);background:linear-gradient(135deg,#f59e0b,#f97316)}

#content{flex:1;overflow-y:auto;overflow-x:hidden;padding-bottom:calc(var(--nav-h) + 80px + env(safe-area-inset-bottom,0px));scroll-behavior:smooth}
#content::-webkit-scrollbar{display:none}
.tab-pane{display:none;padding:12px;animation:fu .3s ease}
.tab-pane.active{display:block}
@keyframes fu{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:translateY(0)}}

.fab{position:fixed;bottom:calc(var(--nav-h) + env(safe-area-inset-bottom,0px) + 10px);left:50%;transform:translateX(-50%);z-index:99;width:56px;height:56px;border-radius:50%;background:linear-gradient(135deg,#4f8ef7,#22d3ee);border:none;display:flex;align-items:center;justify-content:center;cursor:pointer;box-shadow:0 4px 24px rgba(79,142,247,.55),0 0 0 4px rgba(79,142,247,.12);transition:all .25s cubic-bezier(.34,1.56,.64,1)}
.fab:active{transform:translateX(-50%) scale(.92)}
.fab svg{width:24px;height:24px;color:#fff}
.fab-ring{position:fixed;bottom:calc(var(--nav-h) + env(safe-area-inset-bottom,0px) + 6px);left:50%;transform:translateX(-50%);width:64px;height:64px;border-radius:50%;border:2px solid rgba(79,142,247,.2);z-index:98;pointer-events:none;animation:fabPulse 3s ease-in-out infinite}
@keyframes fabPulse{0%,100%{transform:translateX(-50%) scale(1);opacity:.6}50%{transform:translateX(-50%) scale(1.15);opacity:.2}}

#nav{position:fixed;bottom:0;left:50%;transform:translateX(-50%);width:100%;max-width:480px;z-index:100;background:var(--nav-bg);backdrop-filter:blur(24px);-webkit-backdrop-filter:blur(24px);border-top:1px solid var(--border);display:flex;padding:5px 4px calc(5px + env(safe-area-inset-bottom,0px));gap:2px;height:var(--nav-h)}
.nitem{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;padding:5px 2px;border-radius:12px;cursor:pointer;transition:all .25s cubic-bezier(.34,1.56,.64,1);border:none;background:transparent;color:var(--t3);font-size:8px;font-weight:700;letter-spacing:.2px}
.nitem.active{background:linear-gradient(135deg,rgba(79,142,247,.15),rgba(34,211,238,.07));color:var(--bluel);border:1px solid rgba(79,142,247,.15)}
.nitem svg{width:19px;height:19px;transition:transform .25s cubic-bezier(.34,1.56,.64,1)}
.nitem.active svg{transform:scale(1.14)}

.pills{display:flex;gap:5px;overflow-x:auto;padding:0 0 5px;scrollbar-width:none;margin-bottom:12px}
.pills::-webkit-scrollbar{display:none}
.pill{padding:6px 13px;border-radius:20px;font-size:10.5px;font-weight:700;border:1px solid var(--border);background:var(--glass);color:var(--t3);cursor:pointer;white-space:nowrap;transition:all .2s;flex-shrink:0}
.pill.on{background:linear-gradient(135deg,#4f8ef7,#22d3ee);border-color:transparent;color:#fff;box-shadow:0 0 16px rgba(79,142,247,.35)}
.pill:active{transform:scale(.93)}

.bal-hero{background:var(--card);border:1px solid var(--bacc);border-radius:22px;margin-bottom:10px;position:relative;overflow:hidden;box-shadow:0 8px 40px var(--shadow)}
[data-theme="dark"] .bal-hero{background:linear-gradient(135deg,#0a1628,#0d1f3c,#071525)}
.orb1{position:absolute;top:-60px;right:-40px;width:180px;height:180px;background:radial-gradient(circle,rgba(79,142,247,.1),transparent 70%);border-radius:50%;pointer-events:none}
.orb2{position:absolute;bottom:-50px;left:-30px;width:140px;height:140px;background:radial-gradient(circle,rgba(16,217,138,.07),transparent 70%);border-radius:50%;pointer-events:none}
.bal-top{padding:16px;position:relative;z-index:1}
.bal-row1{display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:9px}
.bal-lbl{font-size:9.5px;color:var(--t3);font-weight:700;text-transform:uppercase;letter-spacing:.8px}
.bal-sub{font-size:8.5px;color:var(--t3);opacity:.7;margin-top:2px}
.live-row{display:flex;align-items:center;gap:3px;font-size:8.5px;color:var(--t3)}
.ldot{width:5px;height:5px;border-radius:50%;background:var(--em);box-shadow:0 0 7px rgba(16,217,138,.25);animation:lp 2s infinite}
@keyframes lp{0%,100%{opacity:1}50%{opacity:.3}}
.bal-amt-row{display:flex;align-items:baseline;gap:4px;margin-bottom:4px}
.bal-cur{font-size:19px;font-weight:800;color:var(--t3)}
.bal-num{font-size:38px;font-weight:900;letter-spacing:-2px;line-height:1}
.bal-num.pos{background:linear-gradient(135deg,#4ade80,#22d3ee);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.bal-num.neg{background:linear-gradient(135deg,#ff4d6d,#ff8c42);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.chg-badge{padding:2px 8px;border-radius:8px;font-size:9px;font-weight:800}
.chg-badge.up{background:rgba(16,217,138,.12);color:var(--em)}
.chg-badge.dn{background:rgba(255,77,109,.12);color:var(--red)}
.bdiv{height:1px;background:linear-gradient(90deg,transparent,var(--bacc),transparent);margin:0 16px}
.bal-stats{display:grid;grid-template-columns:repeat(3,1fr);padding:10px 12px}
.bst{text-align:center;padding:7px}
.bst-l{font-size:8px;color:var(--t3);font-weight:700;text-transform:uppercase;letter-spacing:.4px;margin-bottom:3px}
.bst-v{font-size:12px;font-weight:900}
.bst-v.inc{color:var(--em)}.bst-v.out{color:var(--red)}.bst-v.pend{color:var(--ora)}

.cgrid{display:grid;grid-template-columns:1fr 1fr;gap:7px;margin-bottom:10px}
.ccard{border-radius:16px;padding:12px;cursor:pointer;transition:all .22s cubic-bezier(.34,1.56,.64,1);border:1px solid;position:relative;overflow:hidden;box-shadow:0 3px 16px rgba(0,0,0,.15);background:rgba(var(--cr),.06);border-color:rgba(var(--cr),.2)}
.ccard:active{transform:scale(.95)}
.cglow{position:absolute;top:-25px;right:-25px;width:70px;height:70px;border-radius:50%;pointer-events:none;opacity:.25;background:radial-gradient(circle,var(--c),transparent)}
.ctop{display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:7px}
.cico{width:31px;height:31px;border-radius:9px;display:flex;align-items:center;justify-content:center;background:rgba(var(--cr),.12)}
.cico svg{width:15px;height:15px}
.cpct{font-size:8px;font-weight:800;padding:2px 5px;border-radius:6px;background:rgba(var(--cr),.12);color:var(--c)}
.clbl{font-size:9px;color:var(--t3);font-weight:700;text-transform:uppercase;letter-spacing:.4px;margin-bottom:2px}
.camt{font-size:17px;font-weight:900;letter-spacing:-.5px;margin-bottom:1px;color:var(--c)}
.ccnt{font-size:9px;color:var(--t3)}

.expcard{background:linear-gradient(135deg,rgba(192,132,252,.07),rgba(192,132,252,.02));border:1px solid rgba(192,132,252,.15);border-radius:18px;padding:14px;margin-bottom:10px;cursor:pointer;transition:all .2s}
.expcard:active{transform:scale(.98)}
.exp-hdr{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px}
.exp-lbl{font-size:12px;font-weight:800;display:flex;align-items:center;gap:6px}
.exp-lbl svg{width:14px;height:14px;color:var(--pur)}
.exp-tot{font-size:18px;font-weight:900;color:var(--pur)}
.exp-rows{display:flex;flex-direction:column;gap:6px}
.er{display:flex;align-items:center;gap:8px}
.er-ico{width:24px;height:24px;border-radius:7px;display:flex;align-items:center;justify-content:center;flex-shrink:0}
.er-ico svg{width:12px;height:12px}
.er-name{font-size:10.5px;color:var(--t2);flex:1;font-weight:600}
.er-bar{width:60px;height:3px;background:rgba(255,255,255,.06);border-radius:2px;overflow:hidden}
[data-theme="light"] .er-bar{background:rgba(0,0,0,.06)}
.er-fill{height:100%;background:linear-gradient(90deg,#c084fc,#818cf8);border-radius:2px}
.er-amt{font-size:10.5px;font-weight:800;color:var(--pur);min-width:52px;text-align:right}

.invcard{background:linear-gradient(135deg,rgba(45,212,191,.07),rgba(45,212,191,.02));border:1px solid rgba(45,212,191,.15);border-radius:18px;padding:14px;margin-bottom:10px;cursor:pointer;transition:all .2s}
.invcard:active{transform:scale(.98)}
.inv-stats-row{display:grid;grid-template-columns:repeat(3,1fr);gap:6px}
.ist{background:var(--card2);border:1px solid var(--border);border-radius:11px;padding:8px;text-align:center}
.ist-v{font-size:12.5px;font-weight:900;color:var(--tea)}
.ist-l{font-size:8px;color:var(--t3);font-weight:700;margin-top:2px}

.tlist{display:flex;flex-direction:column;gap:6px}
.ti{background:var(--card);border:1px solid var(--border);border-radius:13px;padding:10px 11px;display:flex;align-items:center;gap:9px;cursor:pointer;transition:all .15s;box-shadow:0 1px 10px var(--shadow)}
.ti:active{transform:scale(.98);background:var(--card2)}
.tico{width:35px;height:35px;border-radius:11px;display:flex;align-items:center;justify-content:center;flex-shrink:0;background:rgba(var(--cr),.1)}
.tico svg{width:16px;height:16px}
.ti-info{flex:1;min-width:0}
.ti-note{font-size:12px;font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:var(--t1)}
.ti-meta{font-size:9.5px;color:var(--t3);margin-top:2px;display:flex;align-items:center;gap:3px}
.tbadge{display:inline-flex;align-items:center;padding:1px 5px;border-radius:5px;font-size:8px;font-weight:800;background:rgba(var(--cr),.1);color:var(--c)}
.ti-right{display:flex;flex-direction:column;align-items:flex-end;gap:2px}
.ti-amt{font-size:13px;font-weight:900;color:var(--c)}
.ti-time{font-size:9px;color:var(--t3)}
.ti-acts{display:flex;gap:3px}
.tact{width:25px;height:25px;border-radius:8px;display:flex;align-items:center;justify-content:center;cursor:pointer;transition:all .2s;flex-shrink:0;border:1px solid}
.tact svg{width:11px;height:11px}
.tact.del{background:rgba(255,77,109,.07);border-color:rgba(255,77,109,.15);color:var(--red)}
.tact.shr{background:rgba(79,142,247,.07);border-color:rgba(79,142,247,.15);color:var(--blue)}

.shdr{display:flex;justify-content:space-between;align-items:center;margin-bottom:9px}
.stitle{font-size:12.5px;font-weight:800;display:flex;align-items:center;gap:5px}
.stitle svg{width:14px;height:14px}
.seeall{font-size:10px;color:var(--blue);font-weight:700;cursor:pointer;padding:3px 8px;border-radius:7px;background:rgba(79,142,247,.08);transition:all .2s}

.abanner{background:linear-gradient(135deg,rgba(255,77,109,.07),rgba(255,140,66,.05));border:1px solid rgba(255,77,109,.18);border-radius:13px;padding:10px 12px;display:flex;align-items:flex-start;gap:8px;cursor:pointer;transition:all .2s;margin-bottom:6px;animation:ag 3s ease-in-out infinite}
@keyframes ag{0%,100%{box-shadow:0 0 0 0 rgba(255,77,109,0)}50%{box-shadow:0 0 14px rgba(255,77,109,.12)}}
.aico{width:28px;height:28px;border-radius:8px;background:rgba(255,77,109,.12);display:flex;align-items:center;justify-content:center;flex-shrink:0}
.aico svg{width:14px;height:14px;color:var(--red)}
.acont{flex:1}
.atit{font-size:11px;font-weight:800;color:var(--red);margin-bottom:2px}
.amsg{font-size:10px;color:var(--t2);line-height:1.4}
.adays{padding:2px 6px;border-radius:7px;background:rgba(255,77,109,.12);color:var(--red);font-size:9px;font-weight:900;flex-shrink:0;align-self:center}

.an-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:6px;margin-bottom:12px}
.ancard{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:10px 7px;text-align:center;box-shadow:0 2px 12px var(--shadow)}
.anlbl{font-size:8px;color:var(--t3);text-transform:uppercase;letter-spacing:.5px;margin-bottom:3px;font-weight:700}
.anval{font-size:13.5px;font-weight:900}
.ansub{font-size:8px;color:var(--t3);margin-top:2px}

.ccrd{background:var(--card);border:1px solid var(--border);border-radius:18px;padding:14px;margin-bottom:10px;box-shadow:0 3px 18px var(--shadow);overflow:hidden}
.chdr{margin-bottom:10px}
.ctitle{font-size:12px;font-weight:800;display:flex;align-items:center;gap:5px}
.ctitle svg{width:13px;height:13px}
.csub{font-size:9px;color:var(--t3);margin-top:2px}
.cleg{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:9px}
.lg{display:flex;align-items:center;gap:4px;font-size:9px;color:var(--t2);font-weight:600}
.lgd{width:7px;height:7px;border-radius:2px}
.cwrap{width:100%;overflow-x:auto}
.cwrap::-webkit-scrollbar{display:none}
.mtable{width:100%;border-collapse:collapse}
.mtable th{font-size:8.5px;color:var(--t3);font-weight:700;text-align:left;padding:5px 6px;border-bottom:1px solid var(--border);text-transform:uppercase;letter-spacing:.4px}
.mtable td{font-size:10.5px;padding:6px 6px;border-bottom:1px solid var(--divider);color:var(--t2)}
.mtable tr:last-child td{border-bottom:none}
.np{color:var(--em)!important;font-weight:800!important}
.nn{color:var(--red)!important;font-weight:800!important}

.exphero{background:var(--card);border:1px solid rgba(192,132,252,.18);border-radius:20px;padding:17px;margin-bottom:10px;text-align:center;position:relative;overflow:hidden;box-shadow:0 6px 32px rgba(192,132,252,.1)}
.eh-lbl{font-size:10px;color:rgba(192,132,252,.6);text-transform:uppercase;letter-spacing:.8px;font-weight:700;margin-bottom:4px}
.eh-amt{font-size:36px;font-weight:900;letter-spacing:-2px;background:linear-gradient(135deg,#c084fc,#818cf8,#f472b6);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.eh-sub{font-size:10px;color:rgba(192,132,252,.5);margin-top:4px}
.qf-row{display:grid;grid-template-columns:repeat(5,1fr);gap:5px;margin-bottom:10px}
.qfbtn{padding:7px 4px;border-radius:10px;border:1px solid var(--border);background:var(--glass);color:var(--t3);font-size:9px;font-weight:700;cursor:pointer;text-align:center;transition:all .2s;display:flex;flex-direction:column;align-items:center;gap:2px}
.qfbtn svg{width:14px;height:14px}
.qfbtn.on{background:linear-gradient(135deg,rgba(192,132,252,.18),rgba(129,140,248,.1));border-color:rgba(192,132,252,.35);color:var(--pur)}
.date-row{display:flex;gap:5px;margin-bottom:10px}
.dinp{flex:1;background:var(--inp);border:1px solid var(--border);border-radius:10px;padding:9px 10px;font-size:11.5px;color:var(--t1);outline:none;transition:all .2s}
.dapply{padding:9px 12px;background:linear-gradient(135deg,#c084fc,#818cf8);border:none;border-radius:10px;color:#fff;font-size:10.5px;font-weight:800;cursor:pointer;white-space:nowrap}
.bdrow{display:flex;align-items:center;gap:8px;background:var(--card);border:1px solid var(--border);border-radius:12px;padding:9px 11px;margin-bottom:5px;cursor:pointer;transition:all .15s}
.bdico{width:30px;height:30px;border-radius:8px;display:flex;align-items:center;justify-content:center;flex-shrink:0}
.bdin{flex:1}
.bdn{font-size:11.5px;font-weight:700;color:var(--t1)}
.bdm{font-size:9px;color:var(--t3)}
.bdbar{height:3px;background:rgba(192,132,252,.1);border-radius:2px;margin-top:4px;overflow:hidden}
.bdfill{height:100%;border-radius:2px;background:linear-gradient(90deg,#c084fc,#818cf8)}

.invhero{background:var(--card);border:1px solid rgba(45,212,191,.18);border-radius:20px;padding:17px;margin-bottom:10px;position:relative;overflow:hidden;box-shadow:0 6px 32px rgba(45,212,191,.1)}
.ih-lbl{font-size:10px;color:rgba(45,212,191,.6);text-transform:uppercase;letter-spacing:.8px;font-weight:700;margin-bottom:4px}
.ih-amt{font-size:36px;font-weight:900;letter-spacing:-2px;background:linear-gradient(135deg,#2dd4bf,#22d3ee,#10d98a);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.ih-sub{font-size:10px;color:rgba(45,212,191,.5);margin-top:4px}
.ipgrid{display:grid;grid-template-columns:1fr 1fr;gap:6px;margin-bottom:10px}
.ipcard{background:var(--card);border:1px solid var(--border);border-radius:13px;padding:11px}
.iptop{display:flex;justify-content:space-between;align-items:center;margin-bottom:5px}
.ipico{width:26px;height:26px;border-radius:7px;display:flex;align-items:center;justify-content:center}
.ipn{font-size:9.5px;color:var(--t3);font-weight:600;margin-bottom:3px}
.ipa{font-size:14px;font-weight:900;color:var(--tea)}

.swrap{position:relative;margin-bottom:8px}
.sico{position:absolute;left:10px;top:50%;transform:translateY(-50%);color:var(--t3)}
.sinp{width:100%;background:var(--inp);border:1px solid var(--border);border-radius:12px;padding:10px 12px;font-size:12px;color:var(--t1);outline:none;transition:all .2s}
.fchips{display:flex;gap:4px;overflow-x:auto;padding-bottom:4px;scrollbar-width:none;margin-bottom:10px}
.fchip{padding:5px 11px;border-radius:17px;font-size:9.5px;font-weight:700;border:1px solid var(--border);background:var(--glass);color:var(--t3);cursor:pointer;white-space:nowrap;flex-shrink:0}
.fchip.a-all{background:var(--blue);border-color:transparent;color:#fff}
.fchip.a-profit{background:var(--em);border-color:transparent;color:#fff}
.fchip.a-loss{background:var(--red);border-color:transparent;color:#fff}
.fchip.a-lent{background:var(--ora);border-color:transparent;color:#fff}
.fchip.a-returned{background:var(--yel);border-color:transparent;color:#000}
.fchip.a-expenditure{background:var(--pur);border-color:transparent;color:#fff}
.fchip.a-investment{background:var(--tea);border-color:transparent;color:#000}
.fchip.a-balance{background:var(--blue);border-color:transparent;color:#fff}
.empty{text-align:center;padding:40px 20px}
.empty svg{width:52px;height:52px;color:var(--t3);opacity:.3;margin-bottom:12px}
.empty-t{font-size:12.5px;color:var(--t3);font-weight:600}

.ov{position:fixed;inset:0;background:rgba(0,0,0,.72);backdrop-filter:blur(5px);z-index:200;opacity:0;pointer-events:none;transition:opacity .3s}
.ov.open{opacity:1;pointer-events:all}
.bsheet{position:fixed;bottom:0;left:0;right:0;margin:0 auto;transform:translateY(100%);width:100%;max-width:480px;background:var(--sheet);border-top-left-radius:24px;border-top-right-radius:24px;z-index:201;transition:transform .38s cubic-bezier(.32,.72,0,1);max-height:90vh;display:flex;flex-direction:column;border-top:1px solid var(--border);box-shadow:0 -6px 50px var(--shadow)}
.bsheet.open{transform:translateY(0)}
.shandle{width:34px;height:4px;background:var(--border);border-radius:2px;margin:12px auto 0;flex-shrink:0}
.shdr2{padding:12px 18px 10px;display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--border);flex-shrink:0}
.stit2{font-size:14.5px;font-weight:900;color:var(--t1)}
.scls{width:27px;height:27px;border-radius:8px;background:var(--glass);border:1px solid var(--border);display:flex;align-items:center;justify-content:center;cursor:pointer;color:var(--t3)}
.scls svg{width:11px;height:11px}
.sbody{overflow-y:auto;padding:14px 18px;flex:1}

.fg{margin-bottom:12px}
.fl{font-size:10px;font-weight:700;color:var(--t3);text-transform:uppercase;letter-spacing:.6px;margin-bottom:6px;display:block}
.fi{width:100%;background:var(--inp);border:1px solid var(--border);border-radius:11px;padding:11px 12px;font-size:13px;color:var(--t1);outline:none;transition:all .2s}
.amtw{position:relative}
.apre{position:absolute;left:12px;top:50%;transform:translateY(-50%);font-size:17px;font-weight:800;color:var(--t3)}
.afield{padding-left:28px!important;font-size:22px!important;font-weight:900!important;letter-spacing:-.5px}
.csgrid{display:grid;grid-template-columns:repeat(3,1fr);gap:4px}
.csi{display:flex;flex-direction:column;align-items:center;gap:3px;padding:9px 4px;border-radius:12px;border:1.5px solid var(--border);background:var(--glass);cursor:pointer;transition:all .2s;position:relative}
.csi-ico{width:22px;height:22px;display:flex;align-items:center;justify-content:center}
.csi-lbl{font-size:8px;font-weight:700;color:var(--t3)}
.csi.sel{background:rgba(var(--cr),.09);border-color:var(--c)}
.csi.sel .csi-lbl{color:var(--c)}
.ecgrid,.itgrid{display:grid;grid-template-columns:repeat(4,1fr);gap:4px}
.ecitem,.ititem{display:flex;flex-direction:column;align-items:center;gap:3px;padding:8px 3px;border-radius:10px;border:1.5px solid var(--border);background:var(--glass);cursor:pointer;transition:all .2s;position:relative}
.ecitem.on{border-color:var(--pur);background:rgba(192,132,252,.09)}
.ititem.on{border-color:var(--tea);background:rgba(45,212,191,.09)}
.cat-add{border-style:dashed;opacity:.6}
.cat-del{position:absolute;top:-4px;right:-4px;width:16px;height:16px;border-radius:50%;background:var(--red);color:#fff;border:none;font-size:9px;font-weight:900;display:flex;align-items:center;justify-content:center;cursor:pointer;z-index:2}
.sbtn{width:100%;padding:13px;border-radius:12px;border:none;font-size:13px;font-weight:900;cursor:pointer;transition:all .2s;margin-top:8px;color:var(--ct,#fff);background:var(--c);box-shadow:0 0 20px rgba(var(--cr),.35)}
.sbtn.default{background:linear-gradient(135deg,#4f8ef7,#22d3ee);color:#fff;box-shadow:0 0 20px rgba(79,142,247,.35)}
.sbtn:disabled{opacity:.35;cursor:not-allowed;transform:none!important;box-shadow:none!important}

.pdf-types{display:grid;grid-template-columns:1fr 1fr;gap:7px;margin-bottom:12px}
.ptype{background:var(--card);border:1.5px solid var(--border);border-radius:13px;padding:12px 10px;cursor:pointer;transition:all .2s;text-align:center}
.ptype.on{border-color:var(--blue);background:rgba(79,142,247,.08)}
.ptype-ico svg{width:22px;height:22px;margin:0 auto 5px}
.pdf-filter-section{background:var(--card2);border:1px solid var(--border);border-radius:12px;padding:12px;margin-bottom:12px}
.pdf-period-row{display:flex;gap:4px;flex-wrap:wrap;margin-bottom:8px}
.pdf-period-btn{padding:5px 10px;border-radius:15px;font-size:9.5px;font-weight:700;border:1px solid var(--border);background:var(--glass);color:var(--t3);cursor:pointer;transition:all .2s;white-space:nowrap}
.pdf-period-btn.on{background:var(--blue);border-color:transparent;color:#fff}
.pdf-cat-row{display:flex;gap:4px;flex-wrap:wrap}
.pdf-cat-btn{padding:4px 9px;border-radius:12px;font-size:8.5px;font-weight:700;border:1px solid var(--border);background:var(--glass);color:var(--t3);cursor:pointer;transition:all .2s;white-space:nowrap}
.pdf-cat-btn.on{color:#fff;border-color:transparent}
.pdf-cat-btn.on.all{background:var(--blue)}
.pdf-cat-btn.on.profit{background:var(--em)}
.pdf-cat-btn.on.loss{background:var(--red)}
.pdf-cat-btn.on.lent{background:var(--ora)}
.pdf-cat-btn.on.returned{background:var(--yel);color:#000}
.pdf-cat-btn.on.expenditure{background:var(--pur)}
.pdf-cat-btn.on.investment{background:var(--tea);color:#000}
.pdf-cat-btn.on.balance{background:var(--blue)}
.pdf-date-section{display:flex;gap:5px;margin-top:8px}
.gen-btn{width:100%;padding:13px;background:linear-gradient(135deg,#4f8ef7,#22d3ee);border:none;border-radius:12px;color:#fff;font-size:13px;font-weight:900;cursor:pointer;box-shadow:0 0 22px rgba(79,142,247,.4)}
.share-btn{width:100%;padding:13px;background:linear-gradient(135deg,#10d98a,#059669);border:none;border-radius:12px;color:#fff;font-size:13px;font-weight:900;cursor:pointer;box-shadow:0 0 22px rgba(16,217,138,.4);margin-top:7px;display:flex;align-items:center;justify-content:center;gap:7px}
.share-btn svg{width:15px;height:15px}

.dst-row{display:grid;grid-template-columns:repeat(3,1fr);gap:5px;margin-bottom:12px}
.dst{background:var(--card);border:1px solid var(--border);border-radius:11px;padding:8px;text-align:center}
.dst-v{font-size:13px;font-weight:900}
.dst-l{font-size:8.5px;color:var(--t3);margin-top:2px;font-weight:600}

.dov{position:fixed;inset:0;background:rgba(0,0,0,.82);backdrop-filter:blur(8px);z-index:300;display:flex;align-items:center;justify-content:center;opacity:0;pointer-events:none;transition:opacity .2s;padding:20px}
.dov.open{opacity:1;pointer-events:all}
.diag{background:var(--sheet);border:1px solid var(--border);border-radius:20px;padding:22px 18px;width:100%;max-width:295px;text-align:center;animation:dp2 .25s cubic-bezier(.34,1.56,.64,1);box-shadow:0 20px 55px var(--shadow)}
@keyframes dp2{from{transform:scale(.78);opacity:0}to{transform:scale(1);opacity:1}}
.d-ico{width:48px;height:48px;margin:0 auto 12px}
.d-tit{font-size:15.5px;font-weight:900;margin-bottom:6px}
.d-msg{font-size:12px;color:var(--t3);margin-bottom:18px;line-height:1.5}
.d-btns{display:flex;gap:6px}
.d-btn{flex:1;padding:12px;border-radius:11px;border:none;font-size:13px;font-weight:800;cursor:pointer;transition:all .2s}
.d-btn.can{background:var(--card);border:1px solid var(--border);color:var(--t2)}
.d-btn.del{background:linear-gradient(135deg,#ff4d6d,#dc2626);color:#fff;box-shadow:0 0 18px rgba(255,77,109,.3)}

.ait{background:var(--card);border:1px solid rgba(255,77,109,.14);border-radius:12px;padding:11px;margin-bottom:6px;display:flex;align-items:center;gap:10px}
.ait-ico{width:32px;height:32px;border-radius:9px;background:rgba(255,77,109,.1);display:flex;align-items:center;justify-content:center;flex-shrink:0}
.ait-info{flex:1}
.ait-name{font-size:12px;font-weight:700;color:var(--t1)}
.ait-meta{font-size:9.5px;color:var(--t3);margin-top:1px}
.ait-amt{font-size:13px;font-weight:900;color:var(--ora)}
.ait-badge{padding:3px 8px;border-radius:8px;font-size:9px;font-weight:900;flex-shrink:0;text-align:center;margin-top:3px}
.bov{background:rgba(255,77,109,.12);color:var(--red)}
.bsn{background:rgba(255,140,66,.12);color:var(--ora)}

.goal-card{background:var(--card);border:1px solid var(--border);border-radius:13px;padding:12px;margin-bottom:7px}
.goal-top{display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:8px}
.goal-name{font-size:12.5px;font-weight:700;color:var(--t1)}
.goal-pct{font-size:10px;font-weight:800;color:var(--em)}
.goal-bar{height:6px;background:var(--divider);border-radius:3px;overflow:hidden;margin-bottom:5px}
.goal-fill{height:100%;border-radius:3px;background:linear-gradient(90deg,#4f8ef7,#22d3ee)}

.profile-hero{background:linear-gradient(135deg,rgba(79,142,247,.12),rgba(34,211,238,.06),rgba(16,217,138,.05));border:1px solid rgba(79,142,247,.18);border-radius:20px;padding:22px 16px;margin-bottom:14px;position:relative;overflow:hidden;box-shadow:0 8px 30px var(--shadow)}
.profile-avatar-wrap{display:flex;justify-content:center;margin-bottom:12px;position:relative;z-index:1}
.profile-avatar{width:78px;height:78px;border-radius:50%;background:linear-gradient(135deg,#4f8ef7,#22d3ee,#10d98a);display:flex;align-items:center;justify-content:center;font-size:32px;font-weight:900;color:#fff;box-shadow:0 6px 22px rgba(79,142,247,.4);border:3px solid var(--card);text-transform:uppercase;position:relative}
.profile-name{font-size:18px;font-weight:900;color:var(--t1);text-align:center;letter-spacing:-.3px;position:relative;z-index:1}
.profile-email{font-size:11.5px;color:var(--t2);text-align:center;margin-top:3px;font-weight:600;position:relative;z-index:1;word-break:break-all}
.profile-divider{height:1px;background:linear-gradient(90deg,transparent,rgba(79,142,247,.2),transparent);margin:14px 0 10px;position:relative;z-index:1}
.profile-stats{display:grid;grid-template-columns:repeat(3,1fr);gap:6px;position:relative;z-index:1}
.profile-stat{text-align:center;padding:8px 4px;background:var(--glass);border-radius:11px;border:1px solid var(--border)}
.profile-stat-v{font-size:15px;font-weight:900;background:linear-gradient(135deg,#4f8ef7,#22d3ee);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.profile-stat-l{font-size:8.5px;color:var(--t3);margin-top:2px;font-weight:700;text-transform:uppercase;letter-spacing:.3px}
.profile-meta-row{display:flex;justify-content:center;gap:14px;margin-top:12px;position:relative;z-index:1;flex-wrap:wrap}
.profile-meta-item{display:flex;align-items:center;gap:4px;font-size:9.5px;color:var(--t3);font-weight:600}
.profile-meta-item svg{width:11px;height:11px}
.profile-section-title{font-size:11px;color:var(--t3);font-weight:700;margin:14px 0 10px;text-transform:uppercase;letter-spacing:.5px;display:flex;align-items:center;gap:5px}
.profile-section-title svg{width:13px;height:13px}

.social-ov{position:fixed;inset:0;background:rgba(0,0,0,.78);backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);z-index:600;display:flex;align-items:center;justify-content:center;opacity:0;pointer-events:none;transition:opacity .3s;padding:20px}
.social-ov.open{opacity:1;pointer-events:all}
.social-card{background:var(--card);border:1px solid var(--border);border-radius:24px;padding:26px 22px;width:100%;max-width:340px;text-align:center;position:relative;box-shadow:0 25px 70px rgba(0,0,0,.5);animation:spIn .4s cubic-bezier(.34,1.56,.64,1);overflow:hidden}
@keyframes spIn{from{opacity:0;transform:scale(.85) translateY(20px)}to{opacity:1;transform:scale(1) translateY(0)}}
.social-close{position:absolute;top:12px;right:12px;width:30px;height:30px;border-radius:50%;background:var(--glass);border:1px solid var(--border);display:flex;align-items:center;justify-content:center;cursor:pointer;color:var(--t3);z-index:3;transition:all .2s}
.social-close svg{width:13px;height:13px}
.social-logo{width:56px;height:56px;border-radius:18px;background:linear-gradient(135deg,#4f8ef7,#22d3ee,#10d98a);display:inline-flex;align-items:center;justify-content:center;box-shadow:0 8px 24px rgba(79,142,247,.4);margin-bottom:12px;position:relative;z-index:2}
.social-logo svg{width:28px;height:28px;color:#fff}
.social-title{font-size:19px;font-weight:900;color:var(--t1);margin-bottom:5px;position:relative;z-index:2;letter-spacing:-.3px}
.social-sub{font-size:11.5px;color:var(--t3);font-weight:600;margin-bottom:20px;position:relative;z-index:2;line-height:1.4}
.social-icons-row{display:flex;justify-content:center;gap:14px;margin-bottom:16px;position:relative;z-index:2}
.social-ico{width:62px;height:62px;border-radius:50%;display:flex;align-items:center;justify-content:center;cursor:pointer;transition:all .25s cubic-bezier(.34,1.56,.64,1);position:relative;box-shadow:0 6px 18px rgba(0,0,0,.15)}
.social-ico svg{width:28px;height:28px;color:#fff;position:relative;z-index:1}
.social-ico-ig{background:linear-gradient(135deg,#f58529,#dd2a7b,#8134af,#515bd4)}
.social-ico-tg{background:linear-gradient(135deg,#2AABEE,#229ED9)}
.social-ico-em{background:linear-gradient(135deg,#ff4d6d,#ff8c42)}
.social-ico-label{position:absolute;bottom:-18px;left:50%;transform:translateX(-50%);font-size:8.5px;font-weight:700;color:var(--t3);white-space:nowrap}
.social-timer-row{display:flex;align-items:center;justify-content:center;gap:6px;margin-top:14px;font-size:10.5px;color:var(--t3);font-weight:600;position:relative;z-index:2}
.social-timer-bar{width:100%;height:3px;background:var(--divider);border-radius:2px;overflow:hidden;margin-top:8px;position:relative;z-index:2}
.social-timer-fill{height:100%;background:linear-gradient(90deg,#4f8ef7,#22d3ee);border-radius:2px;width:100%;transition:width 1s linear}
.social-timer-num{font-weight:900;color:var(--blue);font-size:13px}

.toast{position:fixed;top:78px;left:50%;transform:translateX(-50%) translateY(-20px);background:var(--card2);border:1px solid rgba(79,142,247,.18);border-radius:12px;padding:8px 18px;font-size:12px;font-weight:700;color:var(--t1);z-index:400;opacity:0;pointer-events:none;transition:all .3s cubic-bezier(.34,1.56,.64,1);white-space:nowrap;box-shadow:0 6px 24px var(--shadow)}
.toast.show{opacity:1;transform:translateX(-50%) translateY(0)}
.loadov{position:fixed;inset:0;background:rgba(4,6,15,.88);backdrop-filter:blur(10px);z-index:500;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:14px;opacity:0;pointer-events:none;transition:opacity .2s}
.loadov.show{opacity:1;pointer-events:all}
.spin{width:42px;height:42px;border:3px solid rgba(79,142,247,.12);border-top-color:var(--blue);border-right-color:var(--cyan);border-radius:50%;animation:sp .7s linear infinite}
@keyframes sp{to{transform:rotate(360deg)}}
.load-t{font-size:13px;color:var(--t2);font-weight:700}
</style>
</head>
<body>

<div class="auth-screen" id="auth-screen">
  <div class="auth-bg">
    <div class="auth-orb1"></div>
    <div class="auth-orb2"></div>
    <div class="auth-orb3"></div>
  </div>
  <div class="auth-card">
    <div class="auth-logo">
      <div class="auth-orb-wrap"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="10"/><polyline points="12,6 12,12 16,14"/></svg></div>
      <div class="auth-title">LenDen Karo</div>
      <div class="auth-sub">A Smart Finance Tracker</div>
    </div>
    <div class="auth-tabs">
      <div class="auth-tab active" data-tab="login">Login</div>
      <div class="auth-tab" data-tab="register">Register</div>
    </div>
    <div class="auth-form" id="login-form">
      <div class="auth-fg">
        <label class="auth-fl">Email Address</label>
        <input type="email" class="auth-fi" id="login-email" placeholder="you@example.com" autocomplete="email" style="padding-right:14px">
      </div>
      <div class="auth-fg">
        <label class="auth-fl">Password</label>
        <div class="pw-wrap">
          <input type="password" class="auth-fi" id="login-password" placeholder="Enter your password" autocomplete="current-password">
          <div class="pw-toggle" data-target="login-password"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></div>
        </div>
      </div>
      <div class="auth-error" id="login-error"></div>
      <button class="auth-btn" id="login-btn">Login</button>
    </div>
    <div class="auth-form" id="register-form" style="display:none">
      <div class="auth-fg">
        <label class="auth-fl">Full Name</label>
        <input type="text" class="auth-fi" id="reg-name" placeholder="ex. Samay Raina" autocomplete="name" style="padding-right:14px">
      </div>
      <div class="auth-fg">
        <label class="auth-fl">Email Address</label>
        <input type="email" class="auth-fi" id="reg-email" placeholder="you@example.com" autocomplete="email" style="padding-right:14px">
      </div>
      <div class="auth-fg">
        <label class="auth-fl">Password</label>
        <div class="pw-wrap">
          <input type="password" class="auth-fi" id="reg-password" placeholder="Create a password" autocomplete="new-password">
          <div class="pw-toggle" data-target="reg-password"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></div>
        </div>
      </div>
      <div class="auth-fg">
        <label class="auth-fl">Confirm Password</label>
        <div class="pw-wrap">
          <input type="password" class="auth-fi" id="reg-cpassword" placeholder="Re-enter password" autocomplete="new-password">
          <div class="pw-toggle" data-target="reg-cpassword"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></div>
        </div>
      </div>
      <div class="auth-error" id="reg-error"></div>
      <button class="auth-btn" id="reg-btn">Create Account</button>
    </div>
    <div class="auth-footer">
      <div class="auth-info">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
        Your data is AES-256 encrypted on server
      </div>
      <div class="auth-ip" id="auth-ip-display"></div>
    </div>
  </div>
</div>

<div id="app" class="hidden">
  <div id="hdr">
    <div class="brand">
      <div class="brand-orb"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="10"/><polyline points="12,6 12,12 16,14"/></svg></div>
      <div><div class="app-title">LenDen Karo</div><div class="app-sub" id="hdr-sub">A Smart Finance Tracker</div></div>
    </div>
    <div class="hacts">
      <button class="hbtn" id="goals-btn" title="Profile & Goals"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/></svg></button>
      <button class="hbtn" id="alert-btn" title="Alerts"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg><span class="abadge" id="alert-cnt" style="display:none">0</span></button>
      <button class="hbtn" id="pdf-hdr-btn" title="Export PDF"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14,2 14,8 20,8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg></button>
      <button class="hbtn" id="share-btn" title="Share Report"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/></svg></button>
      <button class="hbtn logout" id="logout-btn" title="Logout"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16,17 21,12 16,7"/><line x1="21" y1="12" x2="9" y2="12"/></svg></button>
      <div class="theme-track" id="theme-btn"><div class="theme-thumb" id="theme-thumb"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" id="theme-ico"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg></div></div>
    </div>
  </div>
  <div id="content">
    <div class="tab-pane active" id="tab-dashboard">
      <div id="dash-alerts"></div>
      <div class="pills" id="dash-pills"></div>
      <div class="bal-hero"><div class="orb1"></div><div class="orb2"></div>
        <div class="bal-top"><div class="bal-row1"><div><div class="bal-lbl">Main Balance</div><div class="bal-sub">Net across all categories</div></div><div class="live-row"><div class="ldot"></div><span id="dash-upd">Live</span></div></div>
        <div class="bal-amt-row"><div class="bal-cur" id="d-cur">₹</div><div class="bal-num pos" id="d-net">0</div></div><div id="d-chg" style="margin-top:4px"></div></div>
        <div class="bdiv"></div>
        <div class="bal-stats"><div class="bst"><div class="bst-l">Income</div><div class="bst-v inc" id="d-inc">₹0</div></div><div class="bst"><div class="bst-l">Outflow</div><div class="bst-v out" id="d-out">₹0</div></div><div class="bst"><div class="bst-l">Pending</div><div class="bst-v pend" id="d-pend">₹0</div></div></div>
      </div>
      <div class="cgrid" id="d-cgrid"></div>
      <div id="d-exp-card"></div><div id="d-inv-card"></div>
      <div class="shdr"><div class="stitle"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12,6 12,12 16,14"/></svg>Recent Transactions</div><div class="seeall" id="d-seeall">See All</div></div>
      <div class="tlist" id="d-recent"></div>
    </div>
    <div class="tab-pane" id="tab-analytics">
      <div class="pills" id="an-pills"></div>
      <div class="an-grid" id="an-cards"></div>
      <div class="ccrd" id="an-line"></div><div class="ccrd" id="an-bar"></div><div class="ccrd" id="an-donut"></div><div class="ccrd" id="an-lend"></div><div class="ccrd" id="an-inv"></div><div class="ccrd" id="an-table"></div>
      <button class="share-btn" id="an-share"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/></svg>Share Analytics</button>
    </div>
    <div class="tab-pane" id="tab-expenses">
      <div class="exphero"><div class="eh-lbl">Total Spent</div><div class="eh-amt" id="exp-tot">₹0</div><div class="eh-sub" id="exp-sub">0 transactions</div></div>
      <div class="qf-row" id="exp-qfrow">
        <div class="qfbtn on" data-qf="today"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12,6 12,12 16,14"/></svg>Today</div>
        <div class="qfbtn" data-qf="week"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="18" rx="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/></svg>Week</div>
        <div class="qfbtn" data-qf="month"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22,12 18,12 15,21 9,3 6,12 2,12"/></svg>Month</div>
        <div class="qfbtn" data-qf="year"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2l3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z"/></svg>Year</div>
        <div class="qfbtn" data-qf="custom"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="4" y1="6" x2="20" y2="6"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="18" x2="20" y2="18"/></svg>Custom</div>
      </div>
      <div id="exp-drow" style="display:none" class="date-row"><input type="date" class="dinp" id="exp-df"><input type="date" class="dinp" id="exp-dt"><button class="dapply" id="exp-dapply">Apply</button></div>
      <div class="shdr"><div class="stitle"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/></svg>By Category</div></div>
      <div id="exp-bd"></div>
      <div class="shdr" style="margin-top:12px"><div class="stitle"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="1" y="4" width="22" height="16" rx="2"/><line x1="1" y1="10" x2="23" y2="10"/></svg>Entries</div></div>
      <div class="tlist" id="exp-list"></div>
    </div>
    <div class="tab-pane" id="tab-investments">
      <div class="invhero"><div class="ih-lbl">Total Portfolio</div><div class="ih-amt" id="inv-tot">₹0</div><div class="ih-sub" id="inv-sub">0 investments</div></div>
      <div class="ipgrid" id="inv-pgrid"></div>
      <div class="shdr"><div class="stitle"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22,7 13.5,15.5 8.5,10.5 2,17"/><polyline points="16,7 22,7 22,13"/></svg>Investment Entries</div></div>
      <div class="tlist" id="inv-list"></div>
    </div>
    <div class="tab-pane" id="tab-history">
      <div class="swrap"><div class="sico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg></div><input type="text" class="sinp" id="hist-srch" placeholder="Search transactions..."></div>
      <div class="fchips" id="hist-chips"></div>
      <div class="tlist" id="hist-list"></div>
    </div>
  </div>
  <div id="nav">
    <button class="nitem active" data-tab="dashboard"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg>Dashboard</button>
    <button class="nitem" data-tab="analytics"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22,12 18,12 15,21 9,3 6,12 2,12"/></svg>Analytics</button>
    <button class="nitem" data-tab="expenses"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="1" y="4" width="22" height="16" rx="2"/><line x1="1" y1="10" x2="23" y2="10"/></svg>Expenses</button>
    <button class="nitem" data-tab="investments"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22,7 13.5,15.5 8.5,10.5 2,17"/><polyline points="16,7 22,7 22,13"/></svg>Invest</button>
    <button class="nitem" data-tab="history"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14,2 14,8 20,8"/></svg>History</button>
  </div>
  <div class="fab-ring"></div>
  <button class="fab" id="fab-btn"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg></button>
</div>

<div class="ov" id="add-ov"></div>
<div class="bsheet" id="add-sheet"><div class="shandle"></div>
  <div class="shdr2"><div class="stit2">New Transaction</div><div class="scls" id="add-cls"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></div></div>
  <div class="sbody">
    <div class="fg"><label class="fl">Category</label><div class="csgrid" id="csgrid"></div></div>
    <div class="fg"><label class="fl">Amount</label><div class="amtw"><span class="apre" id="f-cur">₹</span><input type="number" class="fi afield" id="f-amt" placeholder="0" min="0" inputmode="decimal"></div></div>
    <div class="fg"><label class="fl">Note / Description</label><input type="text" class="fi" id="f-note" placeholder="e.g. Monthly salary, Paid rent..."></div>
    <div class="fg" id="fp-per"><label class="fl">Person / Source</label><input type="text" class="fi" id="f-per" placeholder="e.g. Rahul, HDFC Bank..."></div>
    <div class="fg" id="fp-ec" style="display:none"><label class="fl">Expense Category</label><div class="ecgrid" id="ecgrid"></div></div>
    <div class="fg" id="fp-it" style="display:none"><label class="fl">Investment Type</label><div class="itgrid" id="itgrid"></div></div>
    <div class="fg" id="fp-rd" style="display:none"><label class="fl">Expected Return Date</label><input type="date" class="fi" id="f-rd"><div class="rhint" style="font-size:8.5px;color:var(--t3);margin-top:3px">Alert will appear on dashboard</div></div>
    <div class="fg" id="fp-roi" style="display:none"><label class="fl">Expected ROI % (Annual)</label><input type="number" class="fi" id="f-roi" placeholder="e.g. 12.5" min="0" inputmode="decimal"></div>
    <div class="fg"><label class="fl">Date & Time</label><input type="datetime-local" class="fi" id="f-dt"></div>
    <button class="sbtn default" id="f-sub">Add Transaction</button>
  </div>
</div>

<div class="ov" id="pdf-ov"></div>
<div class="bsheet" id="pdf-sheet"><div class="shandle"></div>
  <div class="shdr2"><div class="stit2">Export / Share Report</div><div class="scls" id="pdf-cls"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></div></div>
  <div class="sbody">
    <div style="font-size:10.5px;color:var(--t3);margin-bottom:10px;font-weight:600">Select report type and filters</div>
    <div class="pdf-types" id="pdf-types"></div>
    <div class="pdf-filter-section"><div class="pdf-filter-title" style="font-size:10px;font-weight:700;color:var(--t3);text-transform:uppercase;letter-spacing:.5px;margin-bottom:8px">Time Period</div><div class="pdf-period-row" id="pdf-period-row"></div><div class="pdf-date-section" id="pdf-date-sec" style="display:none"><input type="date" class="dinp" id="pdf-df"><input type="date" class="dinp" id="pdf-dt"></div></div>
    <div class="pdf-filter-section" style="margin-bottom:12px"><div class="pdf-filter-title" style="font-size:10px;font-weight:700;color:var(--t3);text-transform:uppercase;letter-spacing:.5px;margin-bottom:8px">Filter by Category</div><div class="pdf-cat-row" id="pdf-cat-row"></div></div>
    <button class="gen-btn" id="pdf-gen">Generate & Save PDF</button>
    <button class="share-btn" id="pdf-share"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/></svg>Share Report as Text</button>
  </div>
</div>

<div class="ov" id="det-ov"></div>
<div class="bsheet" id="det-sheet"><div class="shandle"></div>
  <div class="shdr2"><div class="stit2" id="det-tit">Details</div><div class="scls" id="det-cls"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></div></div>
  <div class="sbody" id="det-body"></div>
</div>

<div class="ov" id="alrt-ov"></div>
<div class="bsheet" id="alrt-sheet"><div class="shandle"></div>
  <div class="shdr2"><div class="stit2">Repayment Alerts</div><div class="scls" id="alrt-cls"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></div></div>
  <div class="sbody" id="alrt-body"></div>
</div>

<div class="ov" id="goals-ov"></div>
<div class="bsheet" id="goals-sheet"><div class="shandle"></div>
  <div class="shdr2"><div class="stit2">Profile & Goals</div><div class="scls" id="goals-cls"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></div></div>
  <div class="sbody" id="goals-body"></div>
</div>

<div class="dov" id="diag"><div class="diag">
  <div class="d-ico"><svg viewBox="0 0 24 24" fill="none" stroke="#ff4d6d" stroke-width="1.5"><polyline points="3,6 5,6 21,6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/></svg></div>
  <div class="d-tit">Delete Transaction</div><div class="d-msg" id="diag-msg">Are you sure?</div>
  <div class="d-btns"><button class="d-btn can" id="diag-no">Cancel</button><button class="d-btn del" id="diag-yes">Delete</button></div>
</div></div>

<div class="social-ov" id="social-ov">
  <div class="social-card">
    <div class="social-close" id="social-close"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></div>
    <div class="social-logo"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="10"/><polyline points="12,6 12,12 16,14"/></svg></div>
    <div class="social-title">Connect With Us</div>
    <div class="social-sub">Follow for updates, tips & support. We'd love to have you in our community!</div>
    <div class="social-icons-row">
      <a href="https://instagram.com/hackheist.in" target="_blank" rel="noopener" class="social-ico social-ico-ig" style="text-decoration:none">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="20" rx="5"/><path d="M16 11.37A4 4 0 1 1 12.63 8 4 4 0 0 1 16 11.37z"/><line x1="17.5" y1="6.5" x2="17.51" y2="6.5"/></svg>
        <span class="social-ico-label">Instagram</span>
      </a>
      <a href="https://telegram.org/II_HACKHEIST_II" target="_blank" rel="noopener" class="social-ico social-ico-tg" style="text-decoration:none">
        <svg viewBox="0 0 24 24" fill="currentColor"><path d="M21.94 4.6l-3.2 14.95c-.24 1.06-.87 1.32-1.76.82l-4.87-3.6-2.35 2.26c-.26.26-.48.48-.98.48l.35-4.96 9.03-8.16c.39-.35-.09-.55-.6-.2L6.62 12.78l-4.8-1.5c-1.04-.32-1.06-1.04.22-1.54l18.74-7.22c.87-.32 1.62.2 1.34 1.54z"/></svg>
        <span class="social-ico-label">Telegram</span>
      </a>
      <a href="mailto:officialhackheist@gmail.com" target="_blank" rel="noopener" class="social-ico social-ico-em" style="text-decoration:none">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg>
        <span class="social-ico-label">Email</span>
      </a>
    </div>
    </div>
    <div class="social-timer-bar"><div class="social-timer-fill" id="social-timer-fill"></div></div>
  </div>
</div>

<div class="toast" id="toast"></div>
<div class="loadov" id="loadov"><div class="spin"></div><div class="load-t" id="load-txt">Generating PDF...</div></div>

<script>
// ============================================
// DISABLE DEVTOOLS (Advanced Level)
// Blocks F12, Ctrl+Shift+I/J/C, Right-Click, View Source
// Keeps text selection & copy enabled for good UX
// ============================================
if (typeof DisableDevtool !== 'undefined') {
    DisableDevtool({
        disableMenu: true,       // Disable right-click context menu
        disableF12: true,        // Disable F12
        disableCtrlShiftI: true, // Disable Ctrl+Shift+I
        disableCtrlShiftJ: true, // Disable Ctrl+Shift+J
        disableCtrlShiftC: true, // Disable Ctrl+Shift+C
        disableCtrlU: true,      // Disable Ctrl+U (View Source)
        disableS9S: true,        // Disable Ctrl+S (Save)
        disableS9P: true,        // Disable Ctrl+P (Print)
        // Keeping select & copy enabled so users can copy their transaction details/emails
        disableSelect: false,    
        disableCopy: false       
    });
}

const P={
profit:'<line x1="12" y1="19" x2="12" y2="5"/><polyline points="5,12 12,5 19,12"/>',
loss:'<line x1="12" y1="5" x2="12" y2="19"/><polyline points="19,12 12,19 5,12"/>',
lent:'<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
returned:'<polyline points="1,4 1,10 7,10"/><path d="M3.51 15a9 9 0 1 0 .49-3.51"/>',
expenditure:'<rect x="1" y="4" width="22" height="16" rx="2"/><line x1="1" y1="10" x2="23" y2="10"/>',
investment:'<polyline points="22,7 13.5,15.5 8.5,10.5 2,17"/><polyline points="16,7 22,7 22,13"/>',
balance:'<rect x="1" y="4" width="22" height="16" rx="2"/><path d="M1 10h22"/>',
food:'<path d="M3 2v7c0 1.1.9 2 2 2h4a2 2 0 0 0 2-2V2"/><path d="M7 2v20"/><path d="M21 15V2a5 5 0 0 0-5 5v6c0 1.1.9 2 2 2h3zm0 0v7"/>',
transport:'<rect x="1" y="3" width="15" height="13"/><polygon points="16,8 20,8 23,11 23,16 16,16 16,8"/><circle cx="5.5" cy="18.5" r="2.5"/><circle cx="18.5" cy="18.5" r="2.5"/>',
shopping:'<path d="M6 2L3 6v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6l-3-4z"/><line x1="3" y1="6" x2="21" y2="6"/><path d="M16 10a4 4 0 0 1-8 0"/>',
bills:'<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14,2 14,8 20,8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/>',
entertainment:'<polygon points="23,7 16,12 23,17 23,7"/><rect x="1" y="5" width="15" height="14" rx="2"/>',
health:'<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
education:'<path d="M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2z"/><path d="M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z"/>',
other:'<circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>',
mf:'<circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="16"/><line x1="8" y1="12" x2="16" y2="12"/>',
fd:'<rect x="2" y="7" width="20" height="14" rx="2"/><path d="M16 21V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v16"/>',
gold:'<circle cx="12" cy="8" r="6"/><path d="M15.477 12.89L17 22l-5-3-5 3 1.523-9.11"/>',
crypto:'<path d="M11.767 19.089c4.924.868 6.14-6.025 1.216-6.894m-1.216 6.894L5.86 18.047m5.908 1.042-.347 1.97m1.563-8.864c4.924.869 6.14-6.025 1.215-6.893m-1.215 6.893L4.5 9.135m7.63.262-.348-1.97M4.5 9.136l-1.97.347"/>',
realestate:'<path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9,22 9,12 15,12 15,22"/>',
del:'<polyline points="3,6 5,6 21,6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/>',
shr:'<circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/>',
empty:'<circle cx="12" cy="12" r="10"/><path d="M8 15s1.5 2 4 2 4-2 4-2"/><line x1="9" y1="9" x2="9.01" y2="9"/><line x1="15" y1="9" x2="15.01" y2="9"/>',
alert:'<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
goal:'<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/>',
pdf:'<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14,2 14,8 20,8"/>',
plus:'<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>',
calendar:'<rect x="3" y="4" width="18" height="18" rx="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/>',
shield:'<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
};
function ic(name,color){return '<svg viewBox="0 0 24 24" fill="none" stroke="'+(color||'currentColor')+'" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'+(P[name]||P.other)+'</svg>'}

const CAT={
profit:{label:'Profit',hex:'#10d98a',rgb:'16,217,138',txt:'#fff',prefix:'+',sign:1,icon:'profit'},
loss:{label:'Loss',hex:'#ff4d6d',rgb:'255,77,109',txt:'#fff',prefix:'-',sign:-1,icon:'loss'},
lent:{label:'Lent Out',hex:'#ff8c42',rgb:'255,140,66',txt:'#fff',prefix:'-',sign:-1,icon:'lent'},
returned:{label:'Returned',hex:'#ffd166',rgb:'255,209,102',txt:'#000',prefix:'+',sign:1,icon:'returned'},
expenditure:{label:'Expenditure',hex:'#c084fc',rgb:'192,132,252',txt:'#fff',prefix:'-',sign:-1,icon:'expenditure'},
investment:{label:'Investment',hex:'#2dd4bf',rgb:'45,212,191',txt:'#000',prefix:'-',sign:-1,icon:'investment'},
balance:{label:'Balance',hex:'#4f8ef7',rgb:'79,142,247',txt:'#fff',prefix:'',sign:1,icon:'balance'}
};
const ECAT={
Food:{icon:'food',color:'#f97316',rgb:'249,115,22'},
Transport:{icon:'transport',color:'#3b82f6',rgb:'59,130,246'},
Shopping:{icon:'shopping',color:'#ec4899',rgb:'236,72,153'},
Bills:{icon:'bills',color:'#ef4444',rgb:'239,68,68'},
Entertainment:{icon:'entertainment',color:'#8b5cf6',rgb:'139,92,246'},
Health:{icon:'health',color:'#10b981',rgb:'16,185,129'},
Education:{icon:'education',color:'#06b6d4',rgb:'6,182,212'},
Other:{icon:'other',color:'#94a3b8',rgb:'148,163,184'}
};
const ITYPE={
Stocks:{icon:'investment',color:'#2dd4bf',rgb:'45,212,191'},
MutualFunds:{icon:'mf',color:'#22d3ee',rgb:'34,211,238'},
FD:{icon:'fd',color:'#10d98a',rgb:'16,217,138'},
Gold:{icon:'gold',color:'#f59e0b',rgb:'245,158,11'},
Crypto:{icon:'crypto',color:'#8b5cf6',rgb:'139,92,246'},
RealEstate:{icon:'realestate',color:'#f97316',rgb:'249,115,22'},
Bonds:{icon:'fd',color:'#06b6d4',rgb:'6,182,212'},
Other:{icon:'other',color:'#94a3b8',rgb:'148,163,184'}
};
const CCOLORS=['#f97316','#3b82f6','#ec4899','#ef4444','#8b5cf6','#10b981','#06b6d4','#f59e0b'];
const PDF_TYPES=[{id:'full',name:'Full Report',desc:'All data + summary'},{id:'summary',name:'Summary Only',desc:'Totals overview'},{id:'lending',name:'Lending Report',desc:'Lent & returned'},{id:'expense',name:'Expense Report',desc:'Spending breakdown'},{id:'invest',name:'Investment',desc:'Portfolio report'}];
const GOALS=[{name:'Emergency Fund',target:500000,saved:185000,color:'#4f8ef7'},{name:'Vacation — Goa',target:80000,saved:45000,color:'#10d98a'},{name:'New Laptop',target:150000,saved:110000,color:'#c084fc'},{name:'Car Down Payment',target:400000,saved:220000,color:'#ff8c42'}];
const ALL_CATS=Object.keys(CAT);

let TXN=[],customEC={},customIT={},theme='light';
let currentUser=null;
let CURRENCY_SYMBOL='₹';
let delId=null,activeCat='profit',activeEC='Food',activeIT='Stocks';
let dashP='month',anP='month',expQF='today',expCF=null,expCT=null,histF='all',histQ='';
let pdfType='full',pdfPeriod='month',pdfCats=new Set(['all']),pdfCF=null,pdfCT=null;
let socialTimerInterval=null;

function gid(){return '_'+Math.random().toString(36).substr(2,9)}

async function load(){
  const storedUuid=localStorage.getItem('lenden_uuid');
  if(storedUuid){
    try{
      const res=await fetch('/api/verify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({uuid:storedUuid})});
      if(res.ok){
        currentUser=await res.json();
        CURRENCY_SYMBOL=currentUser.currency_symbol||'₹';
        await loadData();
        showApp(false);
        return;
      }
    }catch(e){console.error('Verify failed:',e)}
  }
  showAuth();
}

async function loadData(){
  try{
    const res=await fetch('/api/data?uuid='+currentUser.uuid);
    const data=await res.json();
    TXN=data.transactions||[];
    customEC=data.customEC||{};
    customIT=data.customIT||{};
  }catch(e){TXN=[];customEC={};customIT={}}
}

function saveAll(){
  if(!currentUser)return;
  fetch('/api/data',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({uuid:currentUser.uuid,transactions:TXN,customEC:customEC,customIT:customIT})}).catch(e=>console.error('Save failed:',e));
}

function showApp(showSocial){
  document.getElementById('auth-screen').classList.add('hidden');
  document.getElementById('app').classList.remove('hidden');
  document.getElementById('hdr-sub').textContent='Welcome, '+currentUser.name;
  document.getElementById('d-cur').textContent=CURRENCY_SYMBOL;
  document.getElementById('f-cur').textContent=CURRENCY_SYMBOL;
  renderAll();
  if(showSocial){
    setTimeout(()=>openSocialPopup(),500);
  }
}

function showAuth(){
  document.getElementById('auth-screen').classList.remove('hidden');
  document.getElementById('app').classList.add('hidden');
  fetchUserIP();
}

async function fetchUserIP(){
  try{
    const res=await fetch('https://ipapi.co/json/');
    const data=await res.json();
    document.getElementById('auth-ip-display').textContent='Your IP: '+data.ip+(data.currency?(' ('+data.currency+')'):'');
  }catch(e){
    document.getElementById('auth-ip-display').textContent='';
  }
}

async function doLogin(){
  const email=document.getElementById('login-email').value;
  const password=document.getElementById('login-password').value;
  const errEl=document.getElementById('login-error');
  errEl.textContent='';
  if(!email||!password){errEl.textContent='⚠ Please fill all fields';return}
  const btn=document.getElementById('login-btn');
  btn.textContent='Logging in...';btn.disabled=true;
  try{
    const res=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:email,password:password})});
    const data=await res.json();
    if(res.ok){
      currentUser=data;
      CURRENCY_SYMBOL=data.currency_symbol||'₹';
      localStorage.setItem('lenden_uuid',currentUser.uuid);
      await loadData();
      showApp(true);
    }else{errEl.textContent='⚠ '+(data.error||'Login failed')}
  }catch(e){errEl.textContent='⚠ Connection error. Is server running?'}
  btn.textContent='Login';btn.disabled=false;
}

async function doRegister(){
  const name=document.getElementById('reg-name').value;
  const email=document.getElementById('reg-email').value;
  const password=document.getElementById('reg-password').value;
  const cpassword=document.getElementById('reg-cpassword').value;
  const errEl=document.getElementById('reg-error');
  errEl.textContent='';
  if(!name||!email||!password||!cpassword){errEl.textContent='⚠ Please fill all fields';return}
  if(password.length<4){errEl.textContent='⚠ Password too short (min 4 chars)';return}
  if(password!==cpassword){errEl.textContent='⚠ Passwords do not match';return}
  
  const btn=document.getElementById('reg-btn');
  btn.textContent='Creating...';btn.disabled=true;
  
  let userIp='127.0.0.1', userCurrency='INR', userCurrencySym='₹';
  try{
    const ipRes=await fetch('https://ipapi.co/json/');
    if(ipRes.ok){
      const ipData=await ipRes.json();
      userIp=ipData.ip||'127.0.0.1';
      userCurrency=ipData.currency||'INR';
      userCurrencySym=ipData.currency_symbol||'₹';
    }
  }catch(e){console.error('IP fetch failed:',e)}
  
  try{
    const res=await fetch('/api/register',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:name,email:email,password:password,ip:userIp,currency:userCurrency,currency_symbol:userCurrencySym})});
    const data=await res.json();
    if(res.ok){
      currentUser=data;
      CURRENCY_SYMBOL=data.currency_symbol||'₹';
      localStorage.setItem('lenden_uuid',currentUser.uuid);
      await loadData();
      showApp(true);
    }else{errEl.textContent='⚠ '+(data.error||'Registration failed')}
  }catch(e){errEl.textContent='⚠ Connection error. Is server running?'}
  btn.textContent='Create Account';btn.disabled=false;
}

function doLogout(){
  localStorage.removeItem('lenden_uuid');
  currentUser=null;
  TXN=[];customEC={};customIT={};
  showAuth();
  document.getElementById('login-email').value='';
  document.getElementById('login-password').value='';
  document.getElementById('reg-name').value='';
  document.getElementById('reg-email').value='';
  document.getElementById('reg-password').value='';
  document.getElementById('reg-cpassword').value='';
  toast('Logged out successfully');
}

function openSocialPopup(){
  const ov=document.getElementById('social-ov');
  const timerEl=document.getElementById('social-timer');
  const fillEl=document.getElementById('social-timer-fill');
  let secs=10;
  timerEl.textContent=secs;
  fillEl.style.width='100%';
  ov.classList.add('open');
  fillEl.style.transition='width 10s linear';
  setTimeout(()=>{fillEl.style.width='0%'},50);
  if(socialTimerInterval)clearInterval(socialTimerInterval);
  socialTimerInterval=setInterval(()=>{
    secs--;
    timerEl.textContent=secs;
    if(secs<=0){closeSocialPopup()}
  },1000);
}
function closeSocialPopup(){
  document.getElementById('social-ov').classList.remove('open');
  if(socialTimerInterval){clearInterval(socialTimerInterval);socialTimerInterval=null}
}
document.getElementById('social-close').addEventListener('click',closeSocialPopup);

// Toggle Password Visibility
document.querySelectorAll('.pw-toggle').forEach(el=>{
  el.addEventListener('click',()=>{
    const target=document.getElementById(el.dataset.target);
    target.type=target.type==='password'?'text':'password';
  });
});

function allEC(){return{...ECAT,...customEC}}
function allIT(){return{...ITYPE,...customIT}}
function hexRgb(h){const r=parseInt(h.slice(1,3),16),g=parseInt(h.slice(3,5),16),b=parseInt(h.slice(5,7),16);return r+','+g+','+b}
function addCustomEC(name){const i=Object.keys(customEC).length;const c=CCOLORS[i%CCOLORS.length];customEC[name]={icon:'other',color:c,rgb:hexRgb(c),custom:true};saveAll()}
function addCustomIT(name){const i=Object.keys(customIT).length;const c=CCOLORS[i%CCOLORS.length];customIT[name]={icon:'other',color:c,rgb:hexRgb(c),custom:true};saveAll()}
function delCustomEC(name){delete customEC[name];saveAll()}
function delCustomIT(name){delete customIT[name];saveAll()}

const fmt=n=> CURRENCY_SYMBOL + Math.abs(n||0).toLocaleString('en-IN',{maximumFractionDigits:0});
const fmtD=iso=>new Date(iso).toLocaleDateString('en-IN',{day:'numeric',month:'short',year:'numeric'});
const fmtDT=iso=>{const d=new Date(iso);return d.toLocaleDateString('en-IN',{day:'numeric',month:'short'})+' '+d.toLocaleTimeString('en-IN',{hour:'2-digit',minute:'2-digit'})};
const tAgo=iso=>{const diff=(Date.now()-new Date(iso))/1000;if(diff<60)return'Just now';if(diff<3600)return Math.floor(diff/60)+'m ago';if(diff<86400)return Math.floor(diff/3600)+'h ago';if(diff<604800)return Math.floor(diff/86400)+'d ago';return fmtD(iso)};
const srtD=arr=>[...arr].sort((a,b)=>new Date(b.date)-new Date(a.date));
function getStart(p){const d=new Date();if(p==='today'){d.setHours(0,0,0,0);return d}if(p==='week'){d.setDate(d.getDate()-6);d.setHours(0,0,0,0);return d}if(p==='month'){d.setDate(1);d.setHours(0,0,0,0);return d}if(p==='year'){d.setMonth(0,1);d.setHours(0,0,0,0);return d}return new Date(0)}
function filterP(txns,p){if(p==='all')return txns;return txns.filter(t=>new Date(t.date)>=getStart(p))}
function filterR(txns,f,t){return txns.filter(x=>{const d=new Date(x.date);return d>=f&&d<=t})}
function calcS(txns){let p=0,l=0,le=0,r=0,e=0,inv=0,b=0;txns.forEach(t=>{if(t.category==='profit')p+=t.amount;else if(t.category==='loss')l+=t.amount;else if(t.category==='lent')le+=t.amount;else if(t.category==='returned')r+=t.amount;else if(t.category==='expenditure')e+=t.amount;else if(t.category==='investment')inv+=t.amount;else if(t.category==='balance')b+=t.amount});return{profit:p,loss:l,lent:le,returned:r,expenditure:e,investment:inv,balance:b,net:b+p+r-l-le-e-inv,income:p+r,outflow:l+le+e+inv,pending:Math.max(0,le-r)}}
function lisoNow(d=new Date()){const p=n=>String(n).padStart(2,'0');return d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+'T'+p(d.getHours())+':'+p(d.getMinutes())}
const toast=msg=>{const t=document.getElementById('toast');t.textContent=msg;t.classList.add('show');setTimeout(()=>t.classList.remove('show'),2600)};
function cStyle(cat){const c=CAT[cat];return'--c:'+c.hex+';--cr:'+c.rgb}

document.getElementById('theme-btn').addEventListener('click',()=>{
  theme=theme==='dark'?'light':'dark';
  document.documentElement.setAttribute('data-theme',theme);
  document.getElementById('theme-ico').innerHTML=theme==='light'?'<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>':'<circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/>';
});

function mkPills(id,list,active,cb){
  const lbl={today:'Today',week:'Week',month:'Month',year:'Year',all:'All'};
  document.getElementById(id).innerHTML=list.map(p=>'<div class="pill'+(active===p?' on':'')+'" data-p="'+p+'">'+lbl[p]+'</div>').join('');
  document.getElementById(id).querySelectorAll('.pill').forEach(el=>el.addEventListener('click',()=>cb(el.dataset.p)));
}

function getLentAlerts(){
  const today=new Date();today.setHours(0,0,0,0);const alerts=[];
  TXN.filter(t=>t.category==='lent'&&t.returnDate).forEach(t=>{
    const ret=new Date(t.returnDate+'T00:00:00');const diff=Math.round((ret-today)/864e5);
    const returned=TXN.filter(r=>r.category==='returned'&&r.person===t.person).reduce((a,r)=>a+r.amount,0);
    if(returned>=t.amount)return;
    alerts.push({txn:t,diff:diff,returned:returned});
  });
  return alerts.sort((a,b)=>a.diff-b.diff);
}
function renderAlerts(){
  const alerts=getLentAlerts();const badge=document.getElementById('alert-cnt');
  badge.style.display=alerts.length?'flex':'none';badge.textContent=alerts.length;
  const sec=document.getElementById('dash-alerts');
  if(!alerts.length){sec.innerHTML='';return}
  let html='<div style="margin-bottom:10px">';
  alerts.slice(0,3).forEach(a=>{const isOv=a.diff<0;
    html+='<div class="abanner" data-alert="1"><div class="aico">'+ic('alert','#ff4d6d')+'</div><div class="acont"><div class="atit">'+(isOv?'Overdue Return!':'Due Soon')+'</div><div class="amsg">'+a.txn.person+' owes '+fmt(a.txn.amount-a.returned)+' — '+(isOv?Math.abs(a.diff)+'d overdue':'due in '+a.diff+'d')+'</div></div><div class="adays">'+(isOv?Math.abs(a.diff)+'d':a.diff===0?'Today':a.diff+'d')+'</div></div>';
  });
  if(alerts.length>3)html+='<div style="text-align:center;padding:5px;font-size:10px;color:var(--t3);cursor:pointer;font-weight:700" data-alert="1">+'+(alerts.length-3)+' more →</div>';
  html+='</div>';sec.innerHTML=html;
  sec.querySelectorAll('[data-alert]').forEach(el=>el.addEventListener('click',openAlrtSheet));
}
function openAlrtSheet(){
  const alerts=getLentAlerts();const body=document.getElementById('alrt-body');
  if(!alerts.length){body.innerHTML='<div class="empty">'+ic('empty','var(--t3)')+'<div class="empty-t">All clear! No pending returns</div></div>';openSheet('alrt');return}
  body.innerHTML=alerts.map(a=>{const txn=a.txn,diff=a.diff,returned=a.returned;let cls='bup',lbl='In '+diff+'d';
    if(diff<0){cls='bov';lbl=Math.abs(diff)+'d Late'}else if(diff<=3){cls='bsn';lbl=diff===0?'Today':'In '+diff+'d'}
    return'<div class="ait"><div class="ait-ico">'+ic('lent','#ff4d6d')+'</div><div class="ait-info"><div class="ait-name">'+txn.person+'</div><div class="ait-meta">'+txn.note+' · Due: '+(txn.returnDate?fmtD(txn.returnDate+'T00:00:00'):'N/A')+'</div>'+(returned>0?'<div class="ait-meta">Partial returned: '+fmt(returned)+'</div>':'')+'</div><div><div class="ait-amt">'+fmt(txn.amount-returned)+'</div><div class="ait-badge '+cls+'">'+lbl+'</div></div></div>';
  }).join('');
  openSheet('alrt');
}
document.getElementById('alert-btn').addEventListener('click',openAlrtSheet);

function tHTML(t,showDel,showShare){
  const c=CAT[t.category];const note=t.note||'Transaction';
  const meta=[t.person,t.expCategory,t.invType].filter(Boolean).join(' · ')||fmtDT(t.date);
  const isS=['lent','returned','expenditure','investment'].includes(t.category);
  return'<div class="ti" data-id="'+t.id+'" style="'+cStyle(t.category)+'"><div class="tico">'+ic(c.icon,c.hex)+'</div><div class="ti-info"><div class="ti-note">'+note+'</div><div class="ti-meta"><span class="tbadge">'+c.label+'</span>'+meta+'</div></div><div class="ti-right"><div class="ti-amt">'+c.prefix+fmt(t.amount)+'</div><div class="ti-time">'+tAgo(t.date)+'</div></div><div class="ti-acts">'+(showShare&&isS?'<div class="tact shr" data-id="'+t.id+'">'+ic('shr')+'</div>':'')+(showDel?'<div class="tact del" data-id="'+t.id+'">'+ic('del')+'</div>':'')+'</div></div>';
}
function bindT(el){
  el.querySelectorAll('.tact.del').forEach(e=>e.addEventListener('click',ev=>{ev.stopPropagation();askDel(e.dataset.id)}));
  el.querySelectorAll('.tact.shr').forEach(e=>e.addEventListener('click',ev=>{ev.stopPropagation();shareTxn(e.dataset.id)}));
}

function shareTxn(id){
  const t=TXN.find(x=>x.id===id);if(!t)return;let msg='';
  if(t.category==='lent')msg='🤝 *LenDen Karo (lendenkaro.hackheist.in) — Lent Record*\\n\\n💰 Amount: '+fmt(t.amount)+'\\n👤 Person: '+(t.person||'N/A')+'\\n📝 Note: '+t.note+'\\n📅 Date: '+fmtDT(t.date)+(t.returnDate?'\\n⏰ Return By: '+fmtD(t.returnDate+'T00:00:00'):'')+'\\n\\n_Please confirm. — lendenkaro.hackheist.in_';
  else if(t.category==='returned')msg='✅ *LenDen Karo (lendenkaro.hackheist.in) — Return Received*\\n\\n💰 Amount: '+fmt(t.amount)+'\\n👤 From: '+(t.person||'N/A')+'\\n📝 Note: '+t.note+'\\n📅 Date: '+fmtDT(t.date)+'\\n\\n_Confirming receipt. — lendenkaro.hackheist.in_';
  else if(t.category==='expenditure')msg='💸 *LenDen Karo (lendenkaro.hackheist.in) — Expense*\\n\\n🗂 Category: '+t.expCategory+'\\n💰 Amount: '+fmt(t.amount)+'\\n📝 Note: '+t.note+'\\n📅 Date: '+fmtDT(t.date)+'\\n\\n_Expense logged in lendenkaro.hackheist.in_';
  else if(t.category==='investment')msg='📈 *LenDen Karo (lendenkaro.hackheist.in) — Investment*\\n\\n📊 Type: '+t.invType+'\\n💰 Amount: '+fmt(t.amount)+'\\n📝 Note: '+t.note+'\\n📅 Date: '+fmtDT(t.date)+(t.roi?'\\n📉 ROI: '+t.roi+'% p.a.':'')+'\\n\\n_lendenkaro.hackheist.in_';
  if(!msg)return;
  if(navigator.share)navigator.share({title:'LenDen Pro',text:msg}).catch(()=>{});
  else navigator.clipboard.writeText(msg).then(()=>toast('Copied to clipboard!'));
}
function shareReport(){
  const s=calcS(TXN);
  const msg='📊 *LenDen Karo (lendenkaro.hackheist.in) — Finance Summary*\\n\\n💎 Net Balance: '+(s.net<0?'-':'')+fmt(s.net)+'\\n📈 Income: '+fmt(s.income)+'\\n📉 Outflow: '+fmt(s.outflow)+'\\n💸 Expenditure: '+fmt(s.expenditure)+'\\n🤝 Lent: '+fmt(s.lent)+'\\n🔄 Returned: '+fmt(s.returned)+'\\n📊 Investments: '+fmt(s.investment)+'\\n⏳ Pending: '+fmt(s.pending)+'\\n\\n_Generated by lendenkaro.hackheist.in_';
  if(navigator.share)navigator.share({title:'LenDen Pro Report',text:msg}).catch(()=>{});
  else navigator.clipboard.writeText(msg).then(()=>toast('Report copied!'));
}
document.getElementById('share-btn').addEventListener('click',shareReport);
document.getElementById('an-share').addEventListener('click',shareReport);

function spark(txns,hex,rgb){
  const vals=srtD(txns).reverse().slice(-7).map(t=>t.amount);if(vals.length<2)return'';
  const max=Math.max(...vals);if(!max)return'';const W=100,H=20;
  const pts=vals.map((v,i)=>(i/(vals.length-1))*W+','+(H-(v/max)*(H-3)-2));
  const apts=[...pts,'100,'+H,'0,'+H];
  return'<div style="margin-top:5px"><svg viewBox="0 0 100 20" preserveAspectRatio="none" style="width:100%;height:20px;display:block"><defs><linearGradient id="sg'+rgb.replace(/,/g,'')+'" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="'+hex+'" stop-opacity=".22"/><stop offset="100%" stop-color="'+hex+'" stop-opacity="0"/></linearGradient></defs><polygon points="'+apts.join(' ')+'" fill="url(#sg'+rgb.replace(/,/g,'')+')"/><polyline points="'+pts.join(' ')+'" fill="none" stroke="'+hex+'" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" opacity=".9"/></svg></div>';
}

function renderDash(){
  mkPills('dash-pills',['today','week','month','year','all'],dashP,p=>{dashP=p;renderDash()});
  const txns=filterP(TXN,dashP);const s=calcS(txns);
  const nel=document.getElementById('d-net');
  nel.textContent=fmt(s.net).replace(CURRENCY_SYMBOL,'');nel.className='bal-num '+(s.net>=0?'pos':'neg');
  document.getElementById('dash-upd').textContent='Updated '+tAgo(new Date().toISOString());
  document.getElementById('d-inc').textContent=fmt(s.income);
  document.getElementById('d-out').textContent=fmt(s.outflow);
  document.getElementById('d-pend').textContent=fmt(s.pending);
  const grid=document.getElementById('d-cgrid');
  grid.innerHTML=['profit','loss','lent','returned'].map(cat=>{
    const ct=txns.filter(t=>t.category===cat);const tot=ct.reduce((a,t)=>a+t.amount,0);const c=CAT[cat];
    const pct=s.income>0&&['profit','returned'].includes(cat)?((tot/s.income)*100).toFixed(0)+'%':s.outflow>0&&['loss','lent'].includes(cat)?((tot/s.outflow)*100).toFixed(0)+'%':'—';
    return'<div class="ccard" style="'+cStyle(cat)+'" data-cat="'+cat+'"><div class="cglow"></div><div class="ctop"><div class="cico">'+ic(c.icon,c.hex)+'</div><div class="cpct">'+pct+'</div></div><div class="clbl">'+c.label+'</div><div class="camt">'+fmt(tot)+'</div><div class="ccnt">'+ct.length+' entries</div>'+spark(ct,c.hex,c.rgb)+'</div>';
  }).join('');
  grid.querySelectorAll('.ccard').forEach(el=>el.addEventListener('click',()=>openDetSheet(el.dataset.cat,dashP)));
  const et=txns.filter(t=>t.category==='expenditure');const etot=et.reduce((a,t)=>a+t.amount,0);
  const byCat={};et.forEach(t=>{byCat[t.expCategory]=(byCat[t.expCategory]||0)+t.amount});
  const sEC=Object.entries(byCat).sort((a,b)=>b[1]-a[1]).slice(0,4);
  const ec=allEC();
  document.getElementById('d-exp-card').innerHTML='<div class="expcard" id="expcard-inner"><div class="exp-hdr"><div class="exp-lbl">'+ic('expenditure','#c084fc')+'Expenditure</div><div class="exp-tot">'+fmt(etot)+'</div></div><div class="exp-rows">'+(sEC.map(([cat,amt])=>{const c=ec[cat]||ECAT.Other;const pct=etot>0?amt/etot*100:0;return'<div class="er"><div class="er-ico" style="background:rgba('+c.rgb+',.12)">'+ic(c.icon,c.color)+'</div><div class="er-name">'+cat+'</div><div class="er-bar"><div class="er-fill" style="width:'+pct+'%"></div></div><div class="er-amt">'+fmt(amt)+'</div></div>'}).join('')||'<div style="text-align:center;padding:7px;font-size:11px;color:var(--t3)">No expenses</div>')+'</div></div>';
  document.getElementById('expcard-inner').onclick=()=>openDetSheet('expenditure',dashP);
  const it=txns.filter(t=>t.category==='investment');const itot=it.reduce((a,t)=>a+t.amount,0);
  const byIT={};it.forEach(t=>{byIT[t.invType]=(byIT[t.invType]||0)+t.amount});
  const topIT=Object.entries(byIT).sort((a,b)=>b[1]-a[1]).slice(0,3);const itype=allIT();
  document.getElementById('d-inv-card').innerHTML='<div class="invcard" id="invcard-inner"><div class="exp-hdr"><div class="exp-lbl" style="color:var(--tea)">'+ic('investment','#2dd4bf')+'Investments</div><div style="font-size:17px;font-weight:900;color:var(--tea)">'+fmt(itot)+'</div></div><div class="inv-stats-row">'+(topIT.map(([type,amt])=>{const c=itype[type]||ITYPE.Other;return'<div class="ist"><div class="ist-v">'+fmt(amt)+'</div><div class="ist-l">'+type+'</div></div>'}).join('')||'<div class="ist" style="grid-column:1/-1"><div class="ist-l">No investments</div></div>')+'</div></div>';
  document.getElementById('invcard-inner').onclick=()=>switchTab('investments');
  const recent=srtD(txns).slice(0,8);const rl=document.getElementById('d-recent');
  rl.innerHTML=recent.length?recent.map(t=>tHTML(t,false,true)).join(''):'<div class="empty">'+ic('empty','var(--t3)')+'<div class="empty-t">No transactions yet. Tap + to add your first one!</div></div>';
  bindT(rl);
}

function get6M(){const r=[];const d=new Date();for(let i=5;i>=0;i--){const dt=new Date(d.getFullYear(),d.getMonth()-i,1);r.push({y:dt.getFullYear(),m:dt.getMonth(),lbl:dt.toLocaleString('en-IN',{month:'short'})})}return r}
function getMT(y,m){return TXN.filter(t=>{const d=new Date(t.date);return d.getFullYear()===y&&d.getMonth()===m})}
function renderAnalytics(){
  mkPills('an-pills',['today','week','month','year','all'],anP,p=>{anP=p;renderAnalytics()});
  const txns=filterP(TXN,anP);const s=calcS(txns);const mths=get6M();
  let tI=0,tE=0,mc=0;mths.forEach(m=>{const ms=calcS(getMT(m.y,m.m));tI+=ms.income;tE+=ms.loss+ms.expenditure;mc++});
  const avI=mc?tI/mc:0,avE=mc?tE/mc:0;const sr=s.income>0?((s.income-(s.loss+s.expenditure))/s.income*100):0;
  document.getElementById('an-cards').innerHTML='<div class="ancard"><div class="anlbl">Savings Rate</div><div class="anval" style="color:'+(sr>=0?'var(--em)':'var(--red)')+'">'+sr.toFixed(1)+'%</div><div class="ansub">of income</div></div><div class="ancard"><div class="anlbl">Avg Income</div><div class="anval" style="color:var(--em)">'+fmt(avI)+'</div><div class="ansub">per month</div></div><div class="ancard"><div class="anlbl">Avg Expense</div><div class="anval" style="color:var(--red)">'+fmt(avE)+'</div><div class="ansub">per month</div></div>';
  const inc=[],exp=[],lbls=[];mths.forEach(m=>{const ms=calcS(getMT(m.y,m.m));inc.push(ms.income);exp.push(ms.loss+ms.expenditure);lbls.push(m.lbl)});
  const mx=Math.max(...inc,...exp,1);const W=290,H=85,PL=6,PT=5;const xs=(W-PL*2)/(lbls.length-1);
  const pts=data=>data.map((v,i)=>PL+i*xs+','+(PT+H-(v/mx)*(H-4))).join(' ');
  const area=data=>PL+','+(PT+H)+' '+pts(data)+' '+(PL+(lbls.length-1)*xs)+','+(PT+H);
  const grid=[.25,.5,.75,1].map(f=>'<line x1="'+PL+'" y1="'+(PT+H-f*H)+'" x2="'+(W-PL)+'" y2="'+(PT+H-f*H)+'" stroke="rgba(255,255,255,.04)" stroke-width=".8"/>').join('');
  const xLbls=lbls.map((l,i)=>'<text x="'+(PL+i*xs)+'" y="'+(PT+H+12)+'" text-anchor="middle" font-size="7.5" fill="var(--t3)">'+l+'</text>').join('');
  const dI=inc.map((v,i)=>'<circle cx="'+(PL+i*xs)+'" cy="'+(PT+H-(v/mx)*(H-4))+'" r="2.5" fill="#10d98a" stroke="var(--card)" stroke-width="1.5"/>').join('');
  const dE=exp.map((v,i)=>'<circle cx="'+(PL+i*xs)+'" cy="'+(PT+H-(v/mx)*(H-4))+'" r="2.5" fill="#ff4d6d" stroke="var(--card)" stroke-width="1.5"/>').join('');
  document.getElementById('an-line').innerHTML='<div class="chdr"><div class="ctitle">'+ic('investment','#2dd4bf')+'Income vs Expenses Trend</div><div class="csub">6-month overview</div></div><div class="cleg"><div class="lg"><div class="lgd" style="background:#10d98a"></div>Income</div><div class="lg"><div class="lgd" style="background:#ff4d6d"></div>Expense</div></div><div class="cwrap"><svg viewBox="0 0 '+W+' '+(PT+H+16)+'" style="width:100%;overflow:visible"><defs><linearGradient id="lgI" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#10d98a" stop-opacity=".2"/><stop offset="100%" stop-color="#10d98a" stop-opacity="0"/></linearGradient><linearGradient id="lgE" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#ff4d6d" stop-opacity=".16"/><stop offset="100%" stop-color="#ff4d6d" stop-opacity="0"/></linearGradient></defs>'+grid+'<polygon points="'+area(exp)+'" fill="url(#lgE)"/><polygon points="'+area(inc)+'" fill="url(#lgI)"/><polyline points="'+pts(exp)+'" fill="none" stroke="#ff4d6d" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" class="cpth"/><polyline points="'+pts(inc)+'" fill="none" stroke="#10d98a" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" class="cpth"/>'+dI+dE+xLbls+'</svg></div>';
}

function getExpTxns(){
  let t=TXN.filter(x=>x.category==='expenditure');
  if(expQF==='custom'&&expCF&&expCT)return filterR(t,expCF,expCT);
  if(['today','week','month','year'].includes(expQF))return filterP(t,expQF);
  return t;
}
function renderExpenses(){
  const txns=getExpTxns();const tot=txns.reduce((a,t)=>a+t.amount,0);
  document.getElementById('exp-tot').textContent=fmt(tot);
  document.getElementById('exp-sub').textContent=txns.length+' transaction'+(txns.length!==1?'s':'')+' · '+(expQF==='custom'?'Custom':expQF);
  const byCat={};txns.forEach(t=>{if(!byCat[t.expCategory])byCat[t.expCategory]={total:0,count:0};byCat[t.expCategory].total+=t.amount;byCat[t.expCategory].count++});
  const sorted=Object.entries(byCat).sort((a,b)=>b[1].total-a[1].total);const ec=allEC();
  document.getElementById('exp-bd').innerHTML=sorted.length?sorted.map(([cat,d])=>{const c=ec[cat]||ECAT.Other;const pct=tot>0?(d.total/tot*100):0;return'<div class="bdrow"><div class="bdico" style="background:rgba('+c.rgb+',.12)">'+ic(c.icon,c.color)+'</div><div class="bdin"><div class="bdn">'+cat+'</div><div class="bdm">'+d.count+' entries</div><div class="bdbar"><div class="bdfill" style="width:'+pct+'%"></div></div></div><div style="text-align:right"><div style="font-size:12px;font-weight:900;color:var(--pur)">'+fmt(d.total)+'</div><div style="font-size:8.5px;color:var(--t3)">'+pct.toFixed(1)+'%</div></div></div>'}).join(''):'<div class="empty">'+ic('empty','var(--t3)')+'<div class="empty-t">No expenses</div></div>';
  const el=document.getElementById('exp-list');
  el.innerHTML=srtD(txns).length?srtD(txns).map(t=>tHTML(t,true,true)).join(''):'<div class="empty">'+ic('empty','var(--t3)')+'<div class="empty-t">No entries</div></div>';
  bindT(el);
}
document.getElementById('exp-qfrow').addEventListener('click',e=>{
  const btn=e.target.closest('.qfbtn');if(!btn)return;expQF=btn.dataset.qf;
  document.querySelectorAll('.qfbtn').forEach(b=>b.classList.toggle('on',b===btn));
  document.getElementById('exp-drow').style.display=expQF==='custom'?'flex':'none';
  if(expQF!=='custom')renderExpenses();
});
document.getElementById('exp-dapply').addEventListener('click',()=>{
  const f=document.getElementById('exp-df').value,to=document.getElementById('exp-dt').value;
  if(f&&to){expCF=new Date(f+'T00:00:00');expCT=new Date(to+'T23:59:59');renderExpenses()}else toast('Select both dates');
});

function renderInvestments(){
  const it=srtD(TXN.filter(t=>t.category==='investment'));const tot=it.reduce((a,t)=>a+t.amount,0);
  document.getElementById('inv-tot').textContent=fmt(tot);
  document.getElementById('inv-sub').textContent=it.length+' investment'+(it.length!==1?'s':'');
  const byT={};it.forEach(t=>{if(!byT[t.invType])byT[t.invType]={total:0,count:0,roi:[]};byT[t.invType].total+=t.amount;byT[t.invType].count++;if(t.roi)byT[t.invType].roi.push(t.roi)});
  const itype=allIT();
  const pg=Object.entries(byT).sort((a,b)=>b[1].total-a[1].total).map(([type,d])=>{const c=itype[type]||ITYPE.Other;const avg=d.roi.length?d.roi.reduce((a,r)=>a+r,0)/d.roi.length:0;return'<div class="ipcard"><div class="iptop"><div class="ipico" style="background:rgba('+c.rgb+',.12)">'+ic(c.icon,c.color)+'</div>'+(avg>0?'<div class="ipret" style="background:rgba(16,217,138,.1);color:var(--em);font-size:8px;font-weight:800;padding:2px 5px;border-radius:5px">'+avg.toFixed(1)+'%</div>':'')+'</div><div class="ipn">'+type+'</div><div class="ipa">'+fmt(d.total)+'</div></div>'}).join('');
  document.getElementById('inv-pgrid').innerHTML=pg||'<div style="grid-column:1/-1;text-align:center;padding:18px;font-size:11.5px;color:var(--t3)">No investments yet</div>';
  const el=document.getElementById('inv-list');
  el.innerHTML=it.length?it.map(t=>tHTML(t,true,true)).join(''):'<div class="empty">'+ic('empty','var(--t3)')+'<div class="empty-t">No investments</div></div>';
  bindT(el);
}

function renderHistory(){
  const cats=['all',...ALL_CATS];const lbl={all:'All',profit:'Profit',loss:'Loss',lent:'Lent',returned:'Returned',expenditure:'Exp',investment:'Invest',balance:'Balance'};
  document.getElementById('hist-chips').innerHTML=cats.map(f=>'<div class="fchip'+(histF===f?' a-'+f:'')+'" data-f="'+f+'">'+lbl[f]+'</div>').join('');
  document.getElementById('hist-chips').querySelectorAll('.fchip').forEach(el=>el.addEventListener('click',()=>{histF=el.dataset.f;renderHistory()}));
  let txns=srtD(TXN);if(histF!=='all')txns=txns.filter(t=>t.category===histF);
  if(histQ.trim()){const q=histQ.toLowerCase();txns=txns.filter(t=>(t.note||'').toLowerCase().includes(q)||(t.person||'').toLowerCase().includes(q)||(t.expCategory||'').toLowerCase().includes(q)||(t.invType||'').toLowerCase().includes(q)||t.category.toLowerCase().includes(q))}
  const el=document.getElementById('hist-list');
  el.innerHTML=txns.length?txns.map(t=>tHTML(t,true,true)).join(''):'<div class="empty">'+ic('empty','var(--t3)')+'<div class="empty-t">No transactions found</div></div>';
  bindT(el);
}
document.getElementById('hist-srch').addEventListener('input',e=>{histQ=e.target.value;renderHistory()});

function openDetSheet(cat,period='all'){
  const txns=filterP(TXN,period).filter(t=>t.category===cat);const tot=txns.reduce((a,t)=>a+t.amount,0);const c=CAT[cat];const srt=srtD(txns);
  document.getElementById('det-tit').textContent=c.label;
  document.getElementById('det-body').innerHTML='<div class="dst-row"><div class="dst"><div class="dst-v" style="color:'+c.hex+'">'+fmt(tot)+'</div><div class="dst-l">Total</div></div><div class="dst"><div class="dst-v">'+txns.length+'</div><div class="dst-l">Entries</div></div><div class="dst"><div class="dst-v" style="font-size:10px">'+(srt.length?fmtD(srt[0].date):'N/A')+'</div><div class="dst-l">Last</div></div></div><div class="tlist" id="det-list">'+(srt.length?srt.map(t=>tHTML(t,true,true)).join(''):'<div class="empty">'+ic('empty','var(--t3)')+'<div class="empty-t">No transactions</div></div>')+'</div>';
  const dl=document.querySelector('#det-list');if(dl)bindT(dl);openSheet('det');
}

document.getElementById('goals-btn').addEventListener('click',()=>{
  const body=document.getElementById('goals-body');const txns=filterP(TXN,'month');const s=calcS(txns);
  const initial=(currentUser.name||'U').charAt(0).toUpperCase();
  const created=currentUser.created_at?new Date(currentUser.created_at).toLocaleDateString('en-IN',{day:'numeric',month:'short',year:'numeric'}):'Recently';
  const totalTxns=TXN.length;

  let h='<div class="profile-hero">';
  h+='<div class="profile-avatar-wrap"><div class="profile-avatar">'+initial+'</div></div>';
  h+='<div class="profile-name">'+(currentUser.name||'User')+'</div>';
  h+='<div class="profile-email">'+(currentUser.email||'')+'</div>';
  h+='<div class="profile-divider"></div>';
  h+='<div class="profile-stats">';
  h+='<div class="profile-stat"><div class="profile-stat-v">'+totalTxns+'</div><div class="profile-stat-l">Transactions</div></div>';
  h+='<div class="profile-stat"><div class="profile-stat-v">'+(Object.keys(allEC()).length)+'</div><div class="profile-stat-l">Categories</div></div>';
  h+='<div class="profile-stat"><div class="profile-stat-v">'+(Object.keys(allIT()).length)+'</div><div class="profile-stat-l">Inv Types</div></div>';
  h+='</div>';
  h+='<div class="profile-meta-row">';
  h+='<div class="profile-meta-item">'+ic('calendar','var(--t3)')+'<span>Member since '+created+'</span></div>';
  h+='<div class="profile-meta-item">'+ic('shield','var(--em)')+'<span>AES-256 Encrypted</span></div>';
  h+='</div>';
  h+='</div>';

  h+='<div class="profile-section-title">'+ic('goal','var(--blue)')+'Savings Goals Progress</div>';
  GOALS.forEach(g=>{const pct=Math.min((g.saved/g.target)*100,100);h+='<div class="goal-card"><div class="goal-top"><div class="goal-name">'+g.name+'</div><div class="goal-pct">'+pct.toFixed(0)+'%</div></div><div class="goal-bar"><div class="goal-fill" style="width:'+pct+'%;background:linear-gradient(90deg,'+g.color+','+g.color+'88)"></div></div><div style="display:flex;justify-content:space-between"><div style="font-size:10px;color:var(--t2);font-weight:700">'+fmt(g.saved)+'</div><div style="font-size:10px;color:var(--t3)">of '+fmt(g.target)+'</div></div></div>'});

  const budget={Food:5000,Transport:3000,Shopping:6000,Bills:4000,Entertainment:2000,Health:2500,Education:4000};
  Object.keys(customEC).forEach(k=>{if(!budget[k])budget[k]=3000});
  const expByCat={};txns.filter(t=>t.category==='expenditure').forEach(t=>{expByCat[t.expCategory]=(expByCat[t.expCategory]||0)+t.amount});
  h+='<div class="profile-section-title" style="margin-top:14px">'+ic('bills','var(--ora)')+'Monthly Budget vs Actual</div>';
  Object.entries(budget).forEach(([cat,bgt])=>{const spent=expByCat[cat]||0;const pct=Math.min((spent/bgt)*100,100);const over=spent>bgt;h+='<div style="background:var(--card);border:1px solid var(--border);border-radius:12px;padding:10px;margin-bottom:6px"><div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:5px"><div style="font-size:11.5px;font-weight:700">'+cat+'</div><div style="font-size:10px;font-weight:800;color:'+(over?'var(--red)':'var(--em)')+'">'+fmt(spent)+' / '+fmt(bgt)+'</div></div><div style="height:5px;background:var(--divider);border-radius:3px;overflow:hidden"><div style="height:100%;width:'+pct+'%;background:'+(over?'linear-gradient(90deg,#ff4d6d,#dc2626)':'linear-gradient(90deg,#10d98a,#059669)')+';border-radius:3px;transition:width .6s ease"></div></div>'+(over?'<div style="font-size:9px;color:var(--red);margin-top:3px;font-weight:700">⚠ Over budget by '+fmt(spent-bgt)+'</div>':'')+'</div>'});

  h+='<div style="background:var(--card);border:1px solid rgba(16,217,138,.2);border-radius:12px;padding:12px;margin-top:10px"><div style="font-size:11px;font-weight:700;color:var(--em);margin-bottom:8px">Month Summary</div><div style="display:grid;grid-template-columns:1fr 1fr;gap:6px"><div style="text-align:center"><div style="font-size:13px;font-weight:900;color:var(--em)">'+fmt(s.income)+'</div><div style="font-size:8.5px;color:var(--t3)">Income</div></div><div style="text-align:center"><div style="font-size:13px;font-weight:900;color:var(--red)">'+fmt(s.outflow)+'</div><div style="font-size:8.5px;color:var(--t3)">Outflow</div></div></div></div>';

  h+='<button class="share-btn" style="margin-top:12px;background:linear-gradient(135deg,#ff4d6d,#dc2626);box-shadow:0 0 22px rgba(255,77,109,.4)" id="reset-data-btn">Reset All Data</button>';
  h+='<button class="share-btn" style="margin-top:7px;background:linear-gradient(135deg,#6b7280,#4b5563);box-shadow:0 0 22px rgba(107,114,128,.3)" id="logout-btn-2">Logout</button>';
  body.innerHTML=h;openSheet('goals');
  document.getElementById('reset-data-btn').onclick=()=>{
    if(confirm('Reset ALL data? This will clear every transaction. Cannot be undone.')){
      TXN=[];customEC={};customIT={};saveAll();closeSheet('goals');renderAll();toast('All data cleared');
    }
  };
  document.getElementById('logout-btn-2').onclick=()=>{
    if(confirm('Logout from LenDen Pro?')){closeSheet('goals');doLogout()}
  };
});

function openPdfSheet(){
  document.getElementById('pdf-types').innerHTML=PDF_TYPES.map(p=>'<div class="ptype'+(pdfType===p.id?' on':'')+'" data-pt="'+p.id+'"><div class="ptype-ico">'+ic('pdf','#4f8ef7')+'</div><div class="ptype-name">'+p.name+'</div><div class="ptype-desc">'+p.desc+'</div></div>').join('');
  document.querySelectorAll('.ptype').forEach(el=>el.addEventListener('click',()=>{pdfType=el.dataset.pt;document.querySelectorAll('.ptype').forEach(e=>e.classList.toggle('on',e===el))}));
  const periods=['today','week','month','year','all','custom'];const pLbl={today:'Today',week:'Week',month:'Month',year:'Year',all:'All Time',custom:'Custom'};
  document.getElementById('pdf-period-row').innerHTML=periods.map(p=>'<div class="pdf-period-btn'+(pdfPeriod===p?' on':'')+'" data-pp="'+p+'">'+pLbl[p]+'</div>').join('');
  document.querySelectorAll('.pdf-period-btn').forEach(el=>el.addEventListener('click',()=>{pdfPeriod=el.dataset.pp;document.querySelectorAll('.pdf-period-btn').forEach(e=>e.classList.toggle('on',e===el));document.getElementById('pdf-date-sec').style.display=pdfPeriod==='custom'?'flex':'none'}));
  const allC=['all',...ALL_CATS];
  document.getElementById('pdf-cat-row').innerHTML=allC.map(c=>'<div class="pdf-cat-btn'+(pdfCats.has(c)?' on '+c:'')+'" data-pc="'+c+'">'+(c.charAt(0).toUpperCase()+c.slice(1))+'</div>').join('');
  document.querySelectorAll('.pdf-cat-btn').forEach(el=>el.addEventListener('click',()=>{const c=el.dataset.pc;if(c==='all'){pdfCats=new Set(['all'])}else{pdfCats.delete('all');if(pdfCats.has(c))pdfCats.delete(c);else pdfCats.add(c);if(!pdfCats.size)pdfCats.add('all')}document.querySelectorAll('.pdf-cat-btn').forEach(e=>{e.className='pdf-cat-btn'+(pdfCats.has(e.dataset.pc)?' on '+e.dataset.pc:'')})}));
  openSheet('pdf');
}
function getPdfTxns(){
  let t=[...TXN];
  if(pdfPeriod==='custom'){const f=document.getElementById('pdf-df').value,to=document.getElementById('pdf-dt').value;if(f&&to)t=filterR(t,new Date(f+'T00:00:00'),new Date(to+'T23:59:59'))}else if(pdfPeriod!=='all')t=filterP(t,pdfPeriod);
  if(!pdfCats.has('all'))t=t.filter(x=>pdfCats.has(x.category));return t;
}
document.getElementById('pdf-hdr-btn').addEventListener('click',openPdfSheet);
document.getElementById('pdf-gen').addEventListener('click',()=>{closeSheet('pdf');setTimeout(()=>genPDF(),200)});
document.getElementById('pdf-share').addEventListener('click',()=>{
  const txns=getPdfTxns();const s=calcS(txns);
  const msg='📊 *LenDen Karo (lendenkaro.hackheist.in) Report — '+pdfType.toUpperCase()+'*\\nPeriod: '+pdfPeriod+' | Categories: '+[...pdfCats].join(', ')+'\\n\\n💎 Net: '+(s.net<0?'-':'')+fmt(s.net)+'\\n📈 Income: '+fmt(s.income)+'\\n📉 Outflow: '+fmt(s.outflow)+'\\n💸 Exp: '+fmt(s.expenditure)+'\\n📊 Invest: '+fmt(s.investment)+'\\n🤝 Lent: '+fmt(s.lent)+' | 🔄 Returned: '+fmt(s.returned)+'\\n⏳ Pending: '+fmt(s.pending)+'\\n\\n_Generated by lendenkaro.hackheist.in_';
  if(navigator.share)navigator.share({title:'LenDen Pro',text:msg}).catch(()=>{});else navigator.clipboard.writeText(msg).then(()=>toast('Report copied!'));
});

async function genPDF() {
  document.getElementById('load-txt').textContent = 'Generating PDF...';
  document.getElementById('loadov').classList.add('show');
  await new Promise(r => setTimeout(r, 100));
  try {
    const { jsPDF } = window.jspdf;
    const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
    const W = 210, H = 297, M = 15;
    const txns = getPdfTxns();
    const s = calcS(txns);
    const now = new Date();
    const pdfCur = (currentUser.currency||'INR') + ' ';
    const fmtP = (n) => pdfCur + Math.abs(n || 0).toLocaleString('en-IN', { maximumFractionDigits: 0 });
    const sf = n => String(n).padStart(2, '0');
    const C_BG = [255, 255, 255];
    const C_HDR = [79, 142, 247];
    const C_TEXT = [17, 24, 39];
    const C_SUB = [107, 114, 128];
    const C_LINE = [229, 231, 235];
    const C_CARD = [249, 250, 251];
    const C_GREEN = [16, 185, 129];
    const C_RED = [239, 68, 68];
    const C_ORANGE = [249, 115, 22];
    const C_YELLOW = [245, 158, 11];
    const C_PURPLE = [139, 92, 246];
    const C_TEAL = [20, 184, 166];
    const setText = (size, style, color) => { doc.setFont('helvetica', style || 'normal'); doc.setFontSize(size); doc.setTextColor(...(color||C_TEXT)); };
    const rect = (x, y, w, h, c) => { doc.setFillColor(...c); doc.rect(x, y, w, h, 'F'); };
    const rRect = (x, y, w, h, r, c) => { doc.setFillColor(...c); doc.roundedRect(x, y, w, h, r, r, 'F'); };
    const line = (x1, y1, x2, y2, c, w) => { doc.setDrawColor(...(c||C_LINE)); doc.setLineWidth(w||0.2); doc.line(x1, y1, x2, y2); };
    const addPage = () => { doc.addPage(); rect(0, 0, W, H, C_BG); y = M; };
    let y = M;
    rect(0, 0, W, H, C_BG);
    rRect(0, 0, W, 30, 0, C_HDR);
    setText(16, 'bold', [255, 255, 255]); doc.text('LenDen Pro', M, 13);
    setText(9, 'normal', [255, 255, 255]); doc.text('Smart Finance Tracker', M, 19);
    setText(8, 'normal', [255, 255, 255]);
    doc.text('Generated: ' + now.toLocaleString('en-IN'), W - M, 12, { align: 'right' });
    doc.text('Type: ' + pdfType.toUpperCase(), W - M, 17, { align: 'right' });
    doc.text('Records: ' + txns.length, W - M, 22, { align: 'right' });
    if(currentUser){setText(8,'normal',[255,255,255]);doc.text('User: '+currentUser.name,W-M,27,{align:'right'})}
    y = 40;
    if (['full', 'summary'].includes(pdfType)) {
      setText(12, 'bold', C_TEXT); doc.text('Overview Summary', M, y); y += 6;
      rRect(M, y, W - M*2, 20, 3, C_CARD); rect(M, y, 2, 20, C_HDR);
      setText(8, 'normal', C_SUB); doc.text('NET MAIN BALANCE', M + 5, y + 6);
      const nColor = s.net >= 0 ? C_GREEN : C_RED;
      setText(16, 'bold', nColor); doc.text((s.net < 0 ? '-' : '') + fmtP(s.net), M + 5, y + 15);
      setText(8, 'normal', C_SUB); doc.text('Income', W - M - 60, y + 6); doc.text('Outflow', W - M - 30, y + 6);
      setText(10, 'bold', C_GREEN); doc.text(fmtP(s.income), W - M - 60, y + 12);
      setText(10, 'bold', C_RED); doc.text(fmtP(s.outflow), W - M - 30, y + 12);
      setText(8, 'normal', C_SUB); doc.text('Pending: ', W - M - 60, y + 18);
      setText(9, 'bold', C_ORANGE); doc.text(fmtP(s.pending), W - M - 45, y + 18);
      y += 26;
      const cats = [{l:'Profit',v:s.profit,c:C_GREEN},{l:'Loss',v:s.loss,c:C_RED},{l:'Lent Out',v:s.lent,c:C_ORANGE},{l:'Returned',v:s.returned,c:C_YELLOW},{l:'Expenditure',v:s.expenditure,c:C_PURPLE},{l:'Investment',v:s.investment,c:C_TEAL},{l:'Balance Added',v:s.balance,c:C_HDR}];
      const cardW = (W - M*2 - 10) / 2, cardH = 14;
      cats.forEach((cat, i) => {
        if (y > H - M - 20) addPage();
        const col = i % 2, row = Math.floor(i / 2);
        const x = M + col * (cardW + 10), ry = y + row * (cardH + 4);
        rRect(x, ry, cardW, cardH, 2, C_CARD);
        setText(8, 'normal', C_SUB); doc.text(cat.l, x + 4, ry + 5);
        setText(11, 'bold', cat.c); doc.text(fmtP(cat.v), x + 4, ry + 11);
      });
      y += Math.ceil(cats.length / 2) * (cardH + 4) + 5;
    }
    if (['full', 'expense'].includes(pdfType)) {
      if (y > H - M - 40) addPage();
      setText(12, 'bold', C_TEXT); doc.text('Expenditure Breakdown', M, y); y += 8;
      const eT = txns.filter(t => t.category === 'expenditure');
      const eTot = eT.reduce((a, t) => a + t.amount, 0);
      const byCat = {}; eT.forEach(t => { byCat[t.expCategory] = (byCat[t.expCategory] || 0) + t.amount; });
      const sortedE = Object.entries(byCat).sort((a, b) => b[1] - a[1]);
      if (sortedE.length === 0) { setText(10, 'normal', C_SUB); doc.text('No expenditure data for this period.', M, y); y += 10; }
      else {
        sortedE.forEach(([cat, amt]) => {
          if (y > H - M - 15) addPage();
          const pct = eTot > 0 ? (amt / eTot * 100) : 0;
          setText(10, 'bold', C_TEXT); doc.text(cat, M, y);
          setText(10, 'normal', C_SUB); doc.text(pct.toFixed(1) + '%', W - M - 35, y, { align: 'right' });
          setText(10, 'bold', C_PURPLE); doc.text(fmtP(amt), W - M, y, { align: 'right' });
          rect(M, y + 2, W - M*2, 2, C_LINE); rect(M, y + 2, (W - M*2) * (pct / 100), 2, C_PURPLE);
          y += 10;
        });
        y += 4; line(M, y, W - M, y, C_LINE); y += 5;
        setText(10, 'bold', C_TEXT); doc.text('Total Expenditure:', M, y);
        setText(10, 'bold', C_PURPLE); doc.text(fmtP(eTot), W - M, y, { align: 'right' }); y += 10;
      }
    }
    if (['full', 'invest'].includes(pdfType)) {
      if (y > H - M - 30) addPage();
      setText(12, 'bold', C_TEXT); doc.text('Investment Portfolio', M, y); y += 8;
      const iT = txns.filter(t => t.category === 'investment');
      const iTot = iT.reduce((a, t) => a + t.amount, 0);
      const byIT = {}; iT.forEach(t => { byIT[t.invType] = (byIT[t.invType] || 0) + t.amount; });
      Object.entries(byIT).sort((a, b) => b[1] - a[1]).forEach(([type, amt]) => {
        if (y > H - M - 15) addPage();
        setText(10, 'normal', C_TEXT); doc.text(type, M, y);
        setText(10, 'bold', C_TEAL); doc.text(fmtP(amt), W - M, y, { align: 'right' }); y += 7;
      });
      if (iTot > 0) { y += 3; line(M, y, W - M, y, C_LINE); y += 5;
        setText(10, 'bold', C_TEXT); doc.text('Total Portfolio:', M, y);
        setText(10, 'bold', C_TEAL); doc.text(fmtP(iTot), W - M, y, { align: 'right' }); y += 10;
      }
    }
    if (['full', 'lending'].includes(pdfType)) {
      if (y > H - M - 30) addPage();
      setText(12, 'bold', C_TEXT); doc.text('Lending Details', M, y); y += 8;
      const lT = srtD(txns.filter(t => t.category === 'lent' || t.category === 'returned'));
      if (lT.length === 0) { setText(10, 'normal', C_SUB); doc.text('No lending records.', M, y); y += 10; }
      else {
        rRect(M, y, W - M*2, 8, 1, C_CARD);
        setText(8, 'bold', C_SUB);
        doc.text('Date', M + 3, y + 5); doc.text('Type', M + 35, y + 5);
        doc.text('Person', M + 55, y + 5); doc.text('Note', M + 100, y + 5);
        doc.text('Amount', W - M - 3, y + 5, { align: 'right' }); y += 10;
        lT.forEach((t, i) => {
          if (y > H - M - 10) { addPage(); rRect(M, y, W - M*2, 8, 1, C_CARD);
            setText(8, 'bold', C_SUB); doc.text('Date', M + 3, y + 5); doc.text('Type', M + 35, y + 5);
            doc.text('Person', M + 55, y + 5); doc.text('Note', M + 100, y + 5); doc.text('Amount', W - M - 3, y + 5, { align: 'right' }); y += 10; }
          if (i % 2 === 0) rRect(M, y, W - M*2, 7, 0, C_CARD);
          const c = t.category === 'lent' ? C_ORANGE : C_YELLOW;
          setText(8, 'normal', C_SUB); doc.text(fmtD(t.date).slice(0, 10), M + 3, y + 5);
          setText(8, 'bold', c); doc.text(t.category, M + 35, y + 5);
          setText(8, 'normal', C_TEXT); doc.text((t.person || '—').slice(0, 15), M + 55, y + 5);
          doc.text((t.note || '—').slice(0, 20), M + 100, y + 5);
          setText(8, 'bold', c); doc.text(fmtP(t.amount), W - M - 3, y + 5, { align: 'right' }); y += 8;
        });
        y += 2; line(M, y, W - M, y, C_LINE); y += 5;
        setText(10, 'bold', C_TEXT); doc.text('Net Lending:', M, y);
        setText(10, 'bold', C_ORANGE); doc.text((s.lent - s.returned >= 0 ? '' : '-') + fmtP(s.lent - s.returned), W - M, y, { align: 'right' }); y += 10;
      }
    }
    if (pdfType === 'full') {
      if (y > H - M - 30) addPage();
      setText(12, 'bold', C_TEXT); doc.text('Transaction History', M, y); y += 8;
      rRect(M, y, W - M*2, 8, 1, C_CARD);
      setText(8, 'bold', C_SUB);
      doc.text('Date', M + 3, y + 5); doc.text('Category', M + 35, y + 5);
      doc.text('Note', M + 65, y + 5); doc.text('Source', M + 120, y + 5);
      doc.text('Amount', W - M - 3, y + 5, { align: 'right' }); y += 10;
      const catColors = {profit:C_GREEN,loss:C_RED,lent:C_ORANGE,returned:C_YELLOW,expenditure:C_PURPLE,investment:C_TEAL,balance:C_HDR};
      srtD(txns).slice(0, 100).forEach((t, i) => {
        if (y > H - M - 10) { addPage(); rRect(M, y, W - M*2, 8, 1, C_CARD);
          setText(8, 'bold', C_SUB); doc.text('Date', M + 3, y + 5); doc.text('Category', M + 35, y + 5);
          doc.text('Note', M + 65, y + 5); doc.text('Source', M + 120, y + 5); doc.text('Amount', W - M - 3, y + 5, { align: 'right' }); y += 10; }
        if (i % 2 === 0) rRect(M, y, W - M*2, 7, 0, C_CARD);
        const c = catColors[t.category] || C_SUB;
        setText(8, 'normal', C_SUB); doc.text(fmtD(t.date).slice(0, 10), M + 3, y + 5);
        setText(8, 'bold', c); doc.text(t.category, M + 35, y + 5);
        setText(8, 'normal', C_TEXT); doc.text((t.note || '—').slice(0, 22), M + 65, y + 5);
        doc.text((t.person || t.expCategory || t.invType || '—').slice(0, 15), M + 120, y + 5);
        setText(8, 'bold', c); doc.text(fmtP(t.amount), W - M - 3, y + 5, { align: 'right' }); y += 8;
      });
    }
    const pages = doc.getNumberOfPages();
    for (let p = 1; p <= pages; p++) {
      doc.setPage(p); line(M, H - 12, W - M, H - 12, C_LINE);
      setText(7, 'normal', C_SUB); doc.text('LenDen Pro — Confidential Report', M, H - 7);
      doc.text('Page ' + p + ' of ' + pages, W - M, H - 7, { align: 'right' });
    }
    const fname = 'LenDen-' + pdfType + '-' + now.getFullYear() + sf(now.getMonth() + 1) + sf(now.getDate()) + '.pdf';
    doc.save(fname); toast('PDF saved successfully!');
  } catch (e) { console.error(e); toast('Export failed: ' + e.message); }
  document.getElementById('loadov').classList.remove('show');
}

function openSheet(n){document.getElementById(n+'-ov').classList.add('open');document.getElementById(n+'-sheet').classList.add('open')}
function closeSheet(n){document.getElementById(n+'-ov').classList.remove('open');document.getElementById(n+'-sheet').classList.remove('open')}
const sheets=['add','det','pdf','alrt','goals'];
sheets.forEach(n=>{const ov=document.getElementById(n+'-ov');const cls=document.getElementById(n+'-cls');if(ov)ov.addEventListener('click',()=>closeSheet(n));if(cls)cls.addEventListener('click',()=>closeSheet(n))});

function initAddForm(){
  const grid=document.getElementById('csgrid');
  grid.innerHTML=ALL_CATS.map(cat=>{const c=CAT[cat];return'<div class="csi'+(cat===activeCat?' sel':'')+'" data-cat="'+cat+'" style="'+cStyle(cat)+'"><div class="csi-ico">'+ic(c.icon,c.hex)+'</div><span class="csi-lbl">'+c.label+'</span></div>'}).join('');
  grid.querySelectorAll('.csi').forEach(el=>el.addEventListener('click',()=>{activeCat=el.dataset.cat;grid.querySelectorAll('.csi').forEach(e=>{e.classList.remove('sel');e.style.cssText=''});el.classList.add('sel');el.style.cssText=cStyle(activeCat);updForm()}));
  renderECGrid();renderITGrid();
  document.getElementById('f-dt').value=lisoNow();updForm();valForm();
}
function renderECGrid(){
  const ec=allEC();
  let html=Object.entries(ec).map(([k,c])=>'<div class="ecitem'+(k===activeEC?' on':'')+'" data-ec="'+k+'"><div class="ei">'+ic(c.icon,c.color)+'</div><span class="el">'+k+'</span>'+(c.custom?'<button class="cat-del" data-type="ec" data-name="'+k+'">×</button>':'')+'</div>').join('');
  html+='<div class="ecitem cat-add" data-add="ec"><div class="ei">'+ic('plus','var(--t3)')+'</div><span class="el">Add</span></div>';
  document.getElementById('ecgrid').innerHTML=html;bindCatGrid('ec');
}
function renderITGrid(){
  const it=allIT();
  let html=Object.entries(it).map(([k,c])=>'<div class="ititem'+(k===activeIT?' on':'')+'" data-it="'+k+'"><div class="ii">'+ic(c.icon,c.color)+'</div><span class="il">'+k+'</span>'+(c.custom?'<button class="cat-del" data-type="it" data-name="'+k+'">×</button>':'')+'</div>').join('');
  html+='<div class="ititem cat-add" data-add="it"><div class="ii">'+ic('plus','var(--t3)')+'</div><span class="il">Add</span></div>';
  document.getElementById('itgrid').innerHTML=html;bindCatGrid('it');
}
function bindCatGrid(type){
  const prefix=type==='ec'?'ec':'it';
  document.querySelectorAll('.'+prefix+'item:not(.cat-add)').forEach(el=>{
    el.addEventListener('click',e=>{
      if(e.target.classList.contains('cat-del'))return;
      if(type==='ec'){activeEC=el.dataset.ec;document.querySelectorAll('.ecitem').forEach(x=>x.classList.remove('on'));el.classList.add('on')}
      else{activeIT=el.dataset.it;document.querySelectorAll('.ititem').forEach(x=>x.classList.remove('on'));el.classList.add('on')}
    });
  });
  document.querySelectorAll('.'+prefix+'item .cat-del').forEach(el=>{
    el.addEventListener('click',e=>{e.stopPropagation();const name=el.dataset.name;
      if(type==='ec'){delCustomEC(name);if(activeEC===name)activeEC='Food';renderECGrid();toast('Category deleted')}
      else{delCustomIT(name);if(activeIT===name)activeIT='Stocks';renderITGrid();toast('Type deleted')}
    });
  });
  document.querySelector('.'+prefix+'item.cat-add').addEventListener('click',()=>showCatInput(type));
}
function showCatInput(type){
  const prefix=type==='ec'?'ec':'it';
  const container=document.getElementById(prefix+'grid');
  const addBtn=container.querySelector('.cat-add');
  const inputRow=document.createElement('div');
  inputRow.style.gridColumn='1/-1';inputRow.style.display='flex';inputRow.style.gap='4px';
  inputRow.innerHTML='<input type="text" placeholder="Category name" maxlength="20" style="flex:1;background:var(--inp);border:1px solid var(--border);border-radius:8px;padding:8px;font-size:12px;color:var(--t1);outline:none"><button style="padding:8px 14px;background:var(--blue);border:none;border-radius:8px;color:#fff;font-size:11px;font-weight:800;cursor:pointer;white-space:nowrap">Add</button>';
  addBtn.style.display='none';
  addBtn.parentNode.insertBefore(inputRow,addBtn);
  const inp=inputRow.querySelector('input');const btn=inputRow.querySelector('button');
  inp.focus();
  const submit=()=>{const name=inp.value.trim();if(!name)return;
    if(type==='ec'){if(allEC()[name]){toast('Already exists');return}addCustomEC(name);activeEC=name;renderECGrid();toast('Category added')}
    else{if(allIT()[name]){toast('Already exists');return}addCustomIT(name);activeIT=name;renderITGrid();toast('Type added')}
  };
  btn.addEventListener('click',submit);
  inp.addEventListener('keydown',e=>{if(e.key==='Enter')submit();if(e.key==='Escape'){addBtn.style.display='';inputRow.remove()}});
}
function updForm(){
  const isE=activeCat==='expenditure',isI=activeCat==='investment',isL=activeCat==='lent';
  document.getElementById('fp-per').style.display=isE?'none':'';
  document.getElementById('fp-ec').style.display=isE?'':'none';
  document.getElementById('fp-it').style.display=isI?'':'none';
  document.getElementById('fp-rd').style.display=isL?'':'none';
  document.getElementById('fp-roi').style.display=isI?'':'none';
  const btn=document.getElementById('f-sub');const c=CAT[activeCat];
  btn.style.cssText=cStyle(activeCat);btn.style.setProperty('--ct',c.txt);
  btn.textContent='Add '+c.label;
}
document.getElementById('f-amt').addEventListener('input',valForm);
function valForm(){document.getElementById('f-sub').disabled=!(parseFloat(document.getElementById('f-amt').value)>0)}
document.getElementById('f-sub').addEventListener('click',()=>{
  const amt=parseFloat(document.getElementById('f-amt').value);if(!(amt>0))return;
  const note=document.getElementById('f-note').value.trim()||CAT[activeCat].label;
  const per=document.getElementById('f-per').value.trim();const rd=document.getElementById('f-rd').value;
  const roi=parseFloat(document.getElementById('f-roi').value);const dt=document.getElementById('f-dt').value||lisoNow();
  TXN.push({id:gid(),category:activeCat,amount:amt,note:note,date:new Date(dt).toISOString(),person:per||undefined,expCategory:activeCat==='expenditure'?activeEC:undefined,invType:activeCat==='investment'?activeIT:undefined,returnDate:activeCat==='lent'&&rd?rd:undefined,roi:activeCat==='investment'&&roi>0?roi:undefined});
  saveAll();closeSheet('add');
  ['f-amt','f-note','f-per','f-rd','f-roi'].forEach(id=>document.getElementById(id).value='');
  document.getElementById('f-dt').value=lisoNow();renderAll();toast('Transaction added!');
});
document.getElementById('fab-btn').addEventListener('click',()=>{initAddForm();openSheet('add')});

function askDel(id){delId=id;const t=TXN.find(x=>x.id===id);document.getElementById('diag-msg').textContent=t?'Delete "'+t.note+'" of '+fmt(t.amount)+'?':'Delete?';document.getElementById('diag').classList.add('open')}
document.getElementById('diag-no').addEventListener('click',()=>{delId=null;document.getElementById('diag').classList.remove('open')});
document.getElementById('diag-yes').addEventListener('click',()=>{if(delId){TXN=TXN.filter(t=>t.id!==delId);delId=null;document.getElementById('diag').classList.remove('open');closeSheet('det');saveAll();renderAll();toast('Deleted')}});

function switchTab(name){
  document.querySelectorAll('.tab-pane').forEach(p=>p.classList.remove('active'));
  document.getElementById('tab-'+name).classList.add('active');
  document.querySelectorAll('.nitem').forEach(b=>b.classList.toggle('active',b.dataset.tab===name));
  document.getElementById('content').scrollTo(0,0);
  if(name==='analytics')renderAnalytics();if(name==='expenses')renderExpenses();if(name==='investments')renderInvestments();if(name==='history')renderHistory();
}
document.querySelectorAll('.nitem').forEach(btn=>btn.addEventListener('click',()=>switchTab(btn.dataset.tab)));
document.getElementById('d-seeall').addEventListener('click',()=>switchTab('history'));

function renderAll(){
  document.getElementById('hdr-sub').textContent='Welcome, '+(currentUser?currentUser.name:'User')+(TXN.length?' · '+TXN.length+' transactions':' · Tap + to start');
  renderAlerts();renderDash();
  const at=document.querySelector('.nitem.active');
  if(at){const t=at.dataset.tab;if(t==='analytics')renderAnalytics();if(t==='expenses')renderExpenses();if(t==='investments')renderInvestments();if(t==='history')renderHistory()}
}

document.getElementById('login-btn').addEventListener('click',doLogin);
document.getElementById('reg-btn').addEventListener('click',doRegister);
document.getElementById('logout-btn').addEventListener('click',()=>{if(confirm('Logout from LenDen Karo?'))doLogout()});
document.querySelectorAll('.auth-tab').forEach(tab=>{
  tab.addEventListener('click',()=>{
    document.querySelectorAll('.auth-tab').forEach(t=>t.classList.remove('active'));
    tab.classList.add('active');
    const target=tab.dataset.tab;
    document.getElementById('login-form').style.display=target==='login'?'':'none';
    document.getElementById('register-form').style.display=target==='register'?'':'none';
  });
});
document.getElementById('login-password').addEventListener('keydown',e=>{if(e.key==='Enter')doLogin()});
document.getElementById('reg-cpassword').addEventListener('keydown',e=>{if(e.key==='Enter')doRegister()});

load();
</script>
</body>
</html>"""

if __name__ == '__main__':
    print("=" * 55)
    print("  LenDen Pro — Smart Finance Tracker")
    print("  Server: http://localhost:5000")
    print("  Database: MongoDB Atlas")
    print("  Encryption: AES-256-CBC + Base64 (PyCryptodome)")
    print("  DevTools Protection: ENABLED")
    print("=" * 55)
    app.run(debug=True, port=int(os.environ.get('PORT', 5000)), host='0.0.0.0')
