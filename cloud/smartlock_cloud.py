#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ESP32-S3 SmartLock Hardened Cloud Gateway & Trusted-Bookmark PWA Web UI.
Compatible with Python 3.6+ standard library (zero third-party dependencies).

Security layers:
1. Stealth entry path (/gate-<SMARTLOCK_GATE_SLUG>): unauthenticated probes to / or /login get a blank 404.
2. Challenge-Response authentication (pure-JS SHA-256 + HMAC-SHA256): plaintext passwords & PINs never cross the wire.
3. Per-IP progressive brute-force ban: 3 failures -> 15 min ban; 5+ failures -> 24 hour ban.
4. Independent 4-8 digit numeric Unlock PIN required for remote unlock actions, changeable online in Web UI.
"""

import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import time
from urllib.parse import parse_qs, urlparse

PORT = int(os.environ.get("SMARTLOCK_PORT", "8780"))
HOST = os.environ.get("SMARTLOCK_BIND", "0.0.0.0")
STATE_DIR = os.environ.get("SMARTLOCK_STATE_DIR", "/var/lib/smartlock-cloud")
STATE_FILE = os.path.join(STATE_DIR, "auth_state_v2.json")

DEFAULT_ADMIN_USER = os.environ.get("SMARTLOCK_ADMIN_USER", "admin")
DEFAULT_ADMIN_PASS = os.environ.get("SMARTLOCK_ADMIN_PASS", "")
DEFAULT_UNLOCK_PIN = os.environ.get("SMARTLOCK_UNLOCK_PIN", "")
GATE_SLUG = os.environ.get("SMARTLOCK_GATE_SLUG", "")
DEVICE_KEY = os.environ.get("SMARTLOCK_DEVICE_KEY", "")
APP_SECRET = os.environ.get("SMARTLOCK_APP_SECRET", "")

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
TRUST_TTL_SEC = 365 * 24 * 3600
CHALLENGE_TTL_SEC = 90
SHORT_BAN_FAILS = 3
SHORT_BAN_SEC = 15 * 60
LONG_BAN_FAILS = 5
LONG_BAN_SEC = 24 * 3600

PIN_PROTECTED_CMDS = ("unlock", "servo_test", "face_verify")


def derive_login_key(user, password):
    raw = "smartlock-v2:{}:{}".format(user.strip(), password).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def derive_pin_key(pin):
    raw = "smartlock-pin:{}".format(pin.strip()).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def hmac_hex(key_str, msg_str):
    return hmac.new(key_str.encode("utf-8"), msg_str.encode("utf-8"), hashlib.sha256).hexdigest()


class SecurityStore:
    def __init__(self):
        os.makedirs(STATE_DIR, exist_ok=True)
        self.user = DEFAULT_ADMIN_USER
        init_pw = DEFAULT_ADMIN_PASS if DEFAULT_ADMIN_PASS and DEFAULT_ADMIN_PASS != "***" else secrets.token_hex(12)
        init_pin = DEFAULT_UNLOCK_PIN if DEFAULT_UNLOCK_PIN and DEFAULT_UNLOCK_PIN != "***" else "000000"
        self.login_key = derive_login_key(self.user, init_pw)
        self.pin_key = derive_pin_key(init_pin)
        self.pin_len = len(init_pin)
        self.secret = APP_SECRET if APP_SECRET and APP_SECRET != "***" else secrets.token_hex(32)
        self.token_version = 1
        self.ip_records = {}  # ip -> {"fails": int, "ban_until": float, "last_fail": float}
        self.challenges = {}  # nonce -> expire_ts
        self._load_or_init()

    def _load_or_init(self):
        if os.path.exists(STATE_FILE):
            try:
                with open(STATE_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                self.user = data.get("user", self.user)
                self.login_key = data["login_key"]
                self.pin_key = data["pin_key"]
                self.pin_len = int(data.get("pin_len", 6))
                self.secret = data.get("secret", self.secret)
                self.token_version = int(data.get("token_version", 1))
                return
            except Exception:
                pass
        self._save()

    def _save(self):
        tmp = STATE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "user": self.user,
                    "login_key": self.login_key,
                    "pin_key": self.pin_key,
                    "pin_len": self.pin_len,
                    "secret": self.secret,
                    "token_version": self.token_version,
                },
                f,
            )
        os.chmod(tmp, 0o600)
        os.replace(tmp, STATE_FILE)

    def issue_challenge(self):
        now = time.time()
        if len(self.challenges) > 512:
            expired = [k for k, exp in self.challenges.items() if exp < now]
            for k in expired:
                self.challenges.pop(k, None)
        nonce = secrets.token_hex(16)
        self.challenges[nonce] = now + CHALLENGE_TTL_SEC
        return nonce

    def consume_challenge(self, nonce):
        if not nonce:
            return False
        exp = self.challenges.pop(str(nonce), 0.0)
        return exp >= time.time()

    def check_ip_ban(self, ip):
        now = time.time()
        rec = self.ip_records.get(ip)
        if not rec:
            return 0
        if rec["ban_until"] > now:
            return int(rec["ban_until"] - now) + 1
        if now - rec["last_fail"] > LONG_BAN_SEC:
            self.ip_records.pop(ip, None)
        return 0

    def record_failure(self, ip):
        now = time.time()
        rec = self.ip_records.get(ip, {"fails": 0, "ban_until": 0.0, "last_fail": 0.0})
        rec["fails"] += 1
        rec["last_fail"] = now
        ban_sec = 0
        if rec["fails"] >= LONG_BAN_FAILS:
            ban_sec = LONG_BAN_SEC
            rec["ban_until"] = now + ban_sec
        elif rec["fails"] >= SHORT_BAN_FAILS:
            ban_sec = SHORT_BAN_SEC
            rec["ban_until"] = now + ban_sec
        self.ip_records[ip] = rec
        return ban_sec

    def clear_failures(self, ip):
        self.ip_records.pop(ip, None)

    def verify_login_challenge(self, ip, user, nonce, proof):
        ban = self.check_ip_ban(ip)
        if ban > 0:
            return False, ban
        if not self.consume_challenge(nonce):
            return False, -1
        ok_user = hmac.compare_digest(user.strip(), self.user)
        expected_proof = hmac_hex(self.login_key, nonce)
        ok_proof = hmac.compare_digest(str(proof).lower(), expected_proof.lower())
        if ok_user and ok_proof:
            self.clear_failures(ip)
            return True, 0
        ban_sec = self.record_failure(ip)
        return False, ban_sec

    def verify_pin_challenge(self, ip, cmd_name, nonce, pin_proof):
        ban = self.check_ip_ban(ip)
        if ban > 0:
            return False, "尝试错误过多，当前 IP 已封禁 {} 分钟".format((ban + 59) // 60)
        if not self.consume_challenge(nonce):
            return False, "安全校验令牌已过期，请重试"
        expected = hmac_hex(self.pin_key, "{}:{}".format(nonce, cmd_name))
        if hmac.compare_digest(str(pin_proof).lower(), expected.lower()):
            self.clear_failures(ip)
            return True, ""
        ban_sec = self.record_failure(ip)
        if ban_sec >= LONG_BAN_SEC:
            return False, "开锁 PIN 错误次数过多，该 IP 已被封禁 24 小时"
        elif ban_sec > 0:
            return False, "开锁 PIN 错误达 3 次，该 IP 已临时锁定 15 分钟"
        return False, "开锁数字 PIN 码错误"

    def change_password_hashed(self, ip, nonce, old_proof, new_login_key):
        ban = self.check_ip_ban(ip)
        if ban > 0:
            return False, "当前 IP 已锁定，请稍后再试"
        if not self.consume_challenge(nonce):
            return False, "校验超时，请重试"
        if not re.fullmatch(r"[0-9a-f]{64}", str(new_login_key).lower()):
            return False, "新密钥格式无效"
        expected = hmac_hex(self.login_key, "chg_pwd:" + nonce)
        if not hmac.compare_digest(str(old_proof).lower(), expected.lower()):
            self.record_failure(ip)
            return False, "原管理密码错误"
        self.clear_failures(ip)
        self.login_key = new_login_key.lower()
        self.token_version += 1
        self._save()
        return True, ""

    def change_pin_hashed(self, ip, nonce, old_pin_proof, new_pin_key, new_pin_len):
        ban = self.check_ip_ban(ip)
        if ban > 0:
            return False, "当前 IP 已锁定，请稍后再试"
        if not self.consume_challenge(nonce):
            return False, "校验超时，请重试"
        if not re.fullmatch(r"[0-9a-f]{64}", str(new_pin_key).lower()) or not (4 <= int(new_pin_len) <= 8):
            return False, "新 PIN 码必须为 4~8 位纯数字"
        expected = hmac_hex(self.pin_key, "chg_pin:" + nonce)
        if not hmac.compare_digest(str(old_pin_proof).lower(), expected.lower()):
            self.record_failure(ip)
            return False, "原开锁 PIN 码错误"
        self.clear_failures(ip)
        self.pin_key = new_pin_key.lower()
        self.pin_len = int(new_pin_len)
        self._save()
        return True, ""

    def issue_token(self, ttl_sec=TRUST_TTL_SEC):
        exp = int(time.time()) + ttl_sec
        nonce = secrets.token_hex(8)
        payload = "{}.{}.{}".format(self.token_version, exp, nonce)
        sig = hmac_hex(self.secret, payload)
        return "{}.{}".format(payload, sig)

    def check_token(self, token):
        if not token or "." not in token:
            return False
        parts = token.split(".")
        if len(parts) != 4:
            return False
        ver_s, exp_s, nonce, sig = parts
        try:
            ver = int(ver_s)
            exp = int(exp_s)
        except ValueError:
            return False
        if ver != self.token_version or exp < int(time.time()):
            return False
        payload = "{}.{}.{}".format(ver_s, exp_s, nonce)
        return hmac.compare_digest(sig, hmac_hex(self.secret, payload))

    def revoke_all_devices(self):
        self.token_version += 1
        self._save()


SEC = SecurityStore()

# Compact pure-JS SHA-256 + HMAC-SHA256 so HTTP (non-HTTPS) browsers have full crypto without WebCrypto restrictions
JS_CRYPTO_SNIPPET = r"""
function utf8Bytes(s){return Array.from(new TextEncoder().encode(s));}
function sha256Bytes(msgBytes){
  const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  let H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const l=msgBytes.length,bitLen=l*8;
  const b=msgBytes.slice();b.push(0x80);
  while((b.length%64)!==56)b.push(0);
  const hi=Math.floor(bitLen/0x100000000),lo=bitLen>>>0;
  b.push((hi>>>24)&255,(hi>>>16)&255,(hi>>>8)&255,hi&255,(lo>>>24)&255,(lo>>>16)&255,(lo>>>8)&255,lo&255);
  const W=new Int32Array(64);
  const rotr=(x,n)=>(x>>>n)|(x<<(32-n));
  for(let i=0;i<b.length;i+=64){
    for(let t=0;t<16;t++)W[t]=(b[i+t*4]<<24)|(b[i+t*4+1]<<16)|(b[i+t*4+2]<<8)|b[i+t*4+3];
    for(let t=16;t<64;t++){
      const s0=rotr(W[t-15],7)^rotr(W[t-15],18)^(W[t-15]>>>3);
      const s1=rotr(W[t-2],17)^rotr(W[t-2],19)^(W[t-2]>>>10);
      W[t]=(W[t-16]+s0+W[t-7]+s1)|0;
    }
    let [a,bb,c,d,e,f,g,h]=H;
    for(let t=0;t<64;t++){
      const S1=rotr(e,6)^rotr(e,11)^rotr(e,25),ch=(e&f)^((~e)&g);
      const T1=(h+S1+ch+K[t]+W[t])|0;
      const S0=rotr(a,2)^rotr(a,13)^rotr(a,22),maj=(a&bb)^(a&c)^(bb&c);
      const T2=(S0+maj)|0;
      h=g;g=f;f=e;e=(d+T1)|0;d=c;c=bb;bb=a;a=(T1+T2)|0;
    }
    H=[(H[0]+a)|0,(H[1]+bb)|0,(H[2]+c)|0,(H[3]+d)|0,(H[4]+e)|0,(H[5]+f)|0,(H[6]+g)|0,(H[7]+h)|0];
  }
  const out=[];
  for(const v of H)out.push((v>>>24)&255,(v>>>16)&255,(v>>>8)&255,v&255);
  return out;
}
function bytesHex(arr){return arr.map(x=>x.toString(16).padStart(2,'0')).join('');}
function sha256Hex(str){return bytesHex(sha256Bytes(utf8Bytes(str)));}
function hmacSha256Hex(keyStr,msgStr){
  let kb=utf8Bytes(keyStr);
  if(kb.length>64)kb=sha256Bytes(kb);
  while(kb.length<64)kb.push(0);
  const ipad=kb.map(x=>x^0x36),opad=kb.map(x=>x^0x5c);
  const inner=sha256Bytes(ipad.concat(utf8Bytes(msgStr)));
  return bytesHex(sha256Bytes(opad.concat(inner)));
}
async function getChallenge(){
  const r=await fetch('/api/challenge',{cache:'no-store'});
  const d=await r.json();
  if(!r.ok||!d.nonce)throw new Error(d.message||'获取挑战令牌失败');
  return d.nonce;
}
"""


class WSConnection:
    def __init__(self, reader, writer):
        self.reader = reader
        self.writer = writer
        self.closed = False
        self.want_video = True

    async def send_frame(self, opcode, payload):
        if self.closed:
            return False
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        length = len(payload)
        header = bytearray([0x80 | (opcode & 0x0F)])
        if length < 126:
            header.append(length)
        elif length < 65536:
            header.append(126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(127)
            header.extend(struct.pack("!Q", length))
        try:
            self.writer.write(header)
            if length:
                self.writer.write(payload)
            await asyncio.wait_for(self.writer.drain(), timeout=5.0)
            return True
        except Exception:
            await self.close()
            return False

    async def send_json(self, obj):
        return await self.send_frame(0x1, json.dumps(obj, ensure_ascii=False))

    async def send_binary(self, data):
        return await self.send_frame(0x2, data)

    async def recv_frame(self, max_size=524288):
        hdr = await self.reader.readexactly(2)
        b1, b2 = hdr[0], hdr[1]
        opcode = b1 & 0x0F
        masked = (b2 & 0x80) != 0
        length = b2 & 0x7F
        if length == 126:
            ext = await self.reader.readexactly(2)
            length = struct.unpack("!H", ext)[0]
        elif length == 127:
            ext = await self.reader.readexactly(8)
            length = struct.unpack("!Q", ext)[0]
        if length > max_size:
            raise ValueError("Frame too large")
        mask_key = await self.reader.readexactly(4) if masked else None
        payload = bytearray(await self.reader.readexactly(length)) if length else bytearray()
        if masked and mask_key:
            for i in range(length):
                payload[i] ^= mask_key[i & 3]
        return opcode, bytes(payload)

    async def close(self):
        if not self.closed:
            self.closed = True
            try:
                self.writer.close()
            except Exception:
                pass


class Hub:
    def __init__(self):
        self.device_ws = None
        self.device_last_seen = 0.0
        self.device_status = {}
        self.last_jpeg = None
        self.last_jpeg_ts = 0.0
        self.viewers = set()
        self.pending_cmds = {}
        self.cmd_seq = 100
        self.streaming_requested = False

    def snapshot_status(self):
        online = self.device_ws is not None and not self.device_ws.closed and (time.time() - self.device_last_seen < 18)
        out = dict(self.device_status)
        out["online"] = online
        out["pin_len"] = SEC.pin_len
        out["admin_user"] = SEC.user
        return out

    async def update_stream_demand(self):
        want = any((not v.closed and v.want_video) for v in list(self.viewers))
        if self.device_ws and not self.device_ws.closed:
            if want != self.streaming_requested:
                self.streaming_requested = want
                await self.device_ws.send_json({"cmd": "stream", "on": want})

    async def broadcast_status(self):
        msg = {"type": "status", "data": self.snapshot_status()}
        for v in list(self.viewers):
            if not await v.send_json(msg):
                self.viewers.discard(v)

    async def broadcast_jpeg(self, jpg_bytes):
        self.last_jpeg = jpg_bytes
        self.last_jpeg_ts = time.time()
        dead = []
        for v in list(self.viewers):
            if not v.want_video:
                continue
            if v.writer.transport.get_write_buffer_size() > 131072:
                continue
            ok = await v.send_binary(jpg_bytes)
            if not ok:
                dead.append(v)
        for v in dead:
            self.viewers.discard(v)
        if dead:
            await self.update_stream_demand()

    async def send_device_cmd(self, cmd_dict, timeout=8.0):
        if not self.device_ws or self.device_ws.closed:
            return {"ok": False, "message": "门锁当前离线，请检查家里 Wi-Fi 或门锁供电"}
        self.cmd_seq += 1
        cid = self.cmd_seq
        payload = dict(cmd_dict)
        payload["id"] = cid
        fut = asyncio.get_event_loop().create_future()
        self.pending_cmds[cid] = fut
        try:
            ok = await self.device_ws.send_json(payload)
            if not ok:
                return {"ok": False, "message": "指令发送失败，门锁连接已断开"}
            res = await asyncio.wait_for(fut, timeout=timeout)
            return res
        except asyncio.TimeoutError:
            return {"ok": False, "message": "门锁响应超时，请稍后重试"}
        finally:
            self.pending_cmds.pop(cid, None)


HUB = Hub()

ICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 192 192">
<rect width="192" height="192" rx="42" fill="#17332e"/>
<rect x="48" y="84" width="96" height="72" rx="14" fill="#08766d" stroke="#e69a54" stroke-width="6"/>
<path d="M68 84V62a28 28 0 0 1 56 0v22" fill="none" stroke="#edf7f3" stroke-width="10" stroke-linecap="round"/>
<circle cx="96" cy="116" r="9" fill="#e69a54"/>
<path d="M96 125v14" stroke="#e69a54" stroke-width="7" stroke-linecap="round"/>
</svg>"""

LOGIN_HTML = """<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#17332e">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="智能门锁">
<link rel="icon" href="/icon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/icon.svg">
<title>专属安全入口 · 手机信任绑定</title>
<style>
:root{--ink:#172521;--muted:#687772;--line:#d5dfda;--panel:#fff;--accent:#08766d;--accent-dark:#075d57;--danger:#a13e37}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px 16px;color:var(--ink);
font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei",sans-serif;
background:linear-gradient(150deg,#dce9e4,#f5f7f5 58%,#e8efec)}
.login{width:min(100%,395px);background:var(--panel);border:1px solid var(--line);border-radius:12px;
padding:28px 24px;box-shadow:0 18px 48px rgba(25,55,47,.14)}
.brand{display:flex;align-items:center;gap:11px;margin-bottom:20px}
.mark{width:9px;height:31px;border-radius:3px;background:#df8c43;flex:none}
h1{font-size:19px;margin:0;font-weight:700}
label.field{display:block;margin:14px 0 6px;color:#40534d;font-size:13px;font-weight:650}
input[type=text],input[type=password]{width:100%;min-height:48px;border:1px solid #bdcbc5;border-radius:8px;
padding:11px 13px;background:#fbfdfc;color:var(--ink);font:inherit;font-size:16px}
input:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px rgba(8,118,109,.12)}
.trust{display:flex;align-items:center;gap:9px;margin-top:16px;font-size:13.5px;color:#2b3e38;cursor:pointer}
.trust input{width:18px;height:18px;accent-color:var(--accent)}
button{width:100%;min-height:49px;margin-top:18px;border:1px solid var(--accent);border-radius:8px;
background:var(--accent);color:#fff;font:inherit;font-size:15px;font-weight:700;cursor:pointer}
button:disabled{opacity:.6;cursor:wait}
.error{min-height:22px;margin:12px 0 0;color:var(--danger);font-size:13px}
.hint{margin:8px 0 0;color:var(--muted);font-size:12px;line-height:1.6}
</style></head><body>
<main class="login">
<div class="brand"><span class="mark"></span><h1>智能门锁 · 私密绑定入口</h1></div>
<form id="loginForm">
<label class="field" for="user">管理员账号</label>
<input id="user" name="user" type="text" autocomplete="username" required placeholder="输入管理员账号">
<label class="field" for="pass">高强度管理密码</label>
<input id="pass" name="pass" type="password" autocomplete="current-password" required placeholder="输入管理密码">
<label class="trust"><input id="trust" type="checkbox" checked> 信任此手机（添加桌面书签 365 天免密直进）</label>
<button id="submit" type="submit">挑战加密认证并绑定此手机</button>
<p class="error" id="error" role="alert"></p>
<p class="hint">🔒 已启用 HMAC-SHA256 零明文挑战认证与恶意 IP 24 小时封禁。认证成功后点浏览器「分享 → 添加到主屏幕」即可。</p>
</form></main>
<script>
__JS_CRYPTO__
const form=document.getElementById('loginForm'),submit=document.getElementById('submit'),error=document.getElementById('error');
form.addEventListener('submit',async e=>{
  e.preventDefault();submit.disabled=true;error.textContent='';
  try{
    const user=document.getElementById('user').value.trim();
    const pass=document.getElementById('pass').value;
    const nonce=await getChallenge();
    const loginKey=sha256Hex('smartlock-v2:'+user+':'+pass);
    const proof=hmacSha256Hex(loginKey,nonce);
    const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({user,nonce,proof,trust:document.getElementById('trust').checked})});
    const d=await r.json();
    if(r.ok&&d.ok){
      if(d.token)localStorage.setItem('sl_trust_token',d.token);
      location.replace('/');return;
    }
    error.textContent=d.message||'认证失败';
  }catch(err){error.textContent=err.message||'无法连接云端服务器'}
  finally{submit.disabled=false}
});
</script></body></html>""".replace("__JS_CRYPTO__", JS_CRYPTO_SNIPPET)

INDEX_HTML = """<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#17332e">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="智能门锁">
<link rel="icon" href="/icon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/icon.svg">
<link id="manifestLink" rel="manifest" href="/manifest.json">
<title>智能门锁云控制台</title>
<style>
:root{--ink:#172521;--muted:#687772;--paper:#eef3f1;--panel:#fff;--line:#d3ddd8;--accent:#08766d;--accent-dark:#075d57;--warm:#c86d25;--danger:#a13e37;--ok:#18745c}
*{box-sizing:border-box}
body{margin:0;color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei",sans-serif;background:var(--paper)}
header{background:#17332e;color:#fff;padding-top:env(safe-area-inset-top)}
.header-inner{max-width:900px;margin:0 auto;padding:15px 16px;display:flex;align-items:center;justify-content:space-between;gap:10px}
.brand{display:flex;align-items:center;gap:10px}
.mark{width:8px;height:26px;border-radius:3px;background:#e69a54}
h1{font-size:18px;margin:0;font-weight:700}
.badge{padding:4px 10px;border-radius:99px;font-size:12px;font-weight:650;background:rgba(255,255,255,.12);color:#d6ebe4}
.badge.online{background:#166d56;color:#fff}
.badge.offline{background:#8b3830;color:#fff}
main{max-width:900px;margin:0 auto;padding:14px 12px 46px}
.unlock-hero{width:100%;min-height:56px;margin-bottom:12px;border:none;border-radius:10px;
background:linear-gradient(135deg,#09857a,#065f57);color:#fff;font-size:17px;font-weight:750;
box-shadow:0 10px 24px rgba(8,118,109,.24);cursor:pointer;display:flex;align-items:center;justify-content:center;gap:8px}
.unlock-hero:active{transform:scale(.99)}
.viewer{position:relative;overflow:hidden;border:1px solid #263c36;border-radius:10px;background:#091512;box-shadow:0 10px 24px rgba(15,40,33,.14)}
.camera{display:block;width:100%;aspect-ratio:4/3;object-fit:contain;background:#091512}
.view-meta{position:absolute;left:12px;right:12px;bottom:10px;display:flex;justify-content:space-between;color:#edf7f3;font-size:12px;text-shadow:0 1px 4px #000}
.live-dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:#e69a54;margin-right:6px}
.toolbar{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:7px;margin:10px 0}
.toolbar2{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:7px;margin:0 0 11px}
button{appearance:none;min-height:41px;border:1px solid #bdcbc5;border-radius:8px;padding:8px 10px;background:#fff;color:var(--ink);font:inherit;font-size:13px;font-weight:650;cursor:pointer}
button.active{border-color:var(--accent);background:#dcece7;color:var(--accent-dark)}
button.primary{border-color:var(--accent);background:var(--accent);color:#fff}
button.warm{border-color:#e7b38f;color:#994817}
button.danger{border-color:#dfb1ad;color:var(--danger)}
button:disabled{opacity:.55;cursor:wait}
.metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px}
.metric,.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px}
.metric{padding:11px 12px}
.metric span{display:block;margin-bottom:5px;color:var(--muted);font-size:12px}
.metric strong{display:block;font-size:15.5px;color:#53645e}
.metric strong.ok{color:var(--ok)}.metric strong.warn{color:var(--danger)}
.diag{margin-top:9px;padding:10px 13px;font-size:13px;line-height:1.45}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:11px;margin-top:11px}
.panel{padding:14px}
.panel h2{margin:0 0 11px;font-size:15px;font-weight:700}
.actions{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
.servo-value{display:flex;align-items:center;justify-content:space-between;margin-bottom:9px;color:var(--muted);font-size:13px}
.servo-value strong{color:var(--accent-dark);font-size:18px}
.servo-actions{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:7px}
.servo-actions button{min-height:39px;padding:6px 4px;font-size:12px}
.security{margin-top:11px}
.form-row{display:grid;grid-template-columns:1fr 1fr auto;gap:8px;align-items:end}
.field label{display:block;margin-bottom:5px;color:var(--muted);font-size:12px}
.field input{width:100%;min-height:42px;border:1px solid #bdcbc5;border-radius:7px;padding:8px 10px;font:inherit;font-size:14px}
.bookmark-tip{margin-top:11px;background:#e4f1ed;border:1px solid #b8d8cf;color:#15423b;font-size:12.5px;line-height:1.55}
.toast{position:fixed;left:50%;bottom:max(22px,env(safe-area-inset-bottom));transform:translate(-50%,18px);
max-width:calc(100% - 32px);padding:11px 16px;border-radius:8px;background:#17332e;color:#fff;font-size:14px;
box-shadow:0 8px 22px rgba(0,0,0,.22);opacity:0;pointer-events:none;transition:opacity .2s,transform .2s;z-index:120}
.toast.show{opacity:1;transform:translate(-50%,0)}.toast.error{background:#87372f}
.pin-modal{position:fixed;inset:0;background:rgba(12,24,21,.62);display:grid;place-items:center;padding:18px;z-index:100}
.pin-modal[hidden]{display:none}
.pin-box{width:min(100%,330px);background:#fff;border-radius:14px;padding:20px 18px;box-shadow:0 20px 50px rgba(0,0,0,.32)}
.pin-title{margin:0 0 6px;font-size:16px;font-weight:750;text-align:center}
.pin-sub{margin:0 0 14px;font-size:12.5px;color:var(--muted);text-align:center}
.pin-dots{display:flex;justify-content:center;gap:10px;margin-bottom:16px}
.pin-dot{width:14px;height:14px;border-radius:50%;border:2px solid #8da9a0;background:transparent;transition:all .12s}
.pin-dot.filled{background:var(--accent);border-color:var(--accent);transform:scale(1.08)}
.pin-pad{display:grid;grid-template-columns:repeat(3,1fr);gap:9px}
.pin-pad button{min-height:50px;font-size:19px;font-weight:700;border-radius:10px;background:#f5f9f7}
.pin-pad button:active{background:#dcece7}
@media(max-width:640px){.grid,.form-row{grid-template-columns:1fr}}
</style></head><body>
<header><div class="header-inner">
<div class="brand"><span class="mark"></span><h1>智能门锁云控制台</h1></div>
<span class="badge" id="onlineBadge">连接云端中...</span>
</div></header>
<main>
<button class="unlock-hero" id="remoteUnlock">🔓 远程安全开锁（需 PIN 码）</button>

<section class="viewer">
<img class="camera" id="live" alt="门外实时画面">
<div class="view-meta"><span><i class="live-dot"></i>门外实时画面</span><span id="cameraState">等待画面...</span></div>
</section>

<section class="toolbar">
<button data-preset="0">抗横纹</button>
<button data-preset="1">极慢抗干扰</button>
<button data-preset="2">夜间提亮16X</button>
<button data-preset="3">较快帧率</button>
</section>
<section class="toolbar2">
<button id="camFlip">翻转180°：--</button>
<button id="toggleVideo">暂停省流</button>
<button class="warm" id="camReset">重启摄像头</button>
</section>

<section class="metrics">
<div class="metric"><span>蓝牙近场</span><strong id="ble">--</strong></div>
<div class="metric"><span>人脸验证</span><strong id="face">--</strong></div>
<div class="metric"><span>已录入人脸</span><strong id="enrolled">--</strong></div>
</section>
<div class="panel diag">识别诊断：<b id="faceDiag">等待门锁上报...</b></div>

<div class="grid">
<section class="panel"><h2>人脸与验证操作</h2><div class="actions">
<button class="primary" id="enroll">录入当前人脸</button>
<button class="warm" id="verify">模拟人脸通过</button>
<button class="danger" id="clearFaces">清空人脸库</button>
<button id="servoTest">测试拉门动作</button>
</div></section>

<section class="panel"><h2>舵机开锁角度（30°~270°）</h2>
<div class="servo-value"><span>当前设定角度</span><strong><span id="servoAngle">--</span>&deg;</strong></div>
<div style="display:flex;gap:8px;margin-bottom:9px">
<input id="servoRange" type="range" min="30" max="270" step="5" value="120" style="flex:1;accent-color:var(--accent)">
<button class="primary" id="servoSave" style="min-height:36px;padding:6px 12px">保存</button>
</div>
<div class="servo-actions" style="margin-bottom:7px">
<button data-servo-angle="80">80&deg;</button>
<button data-servo-angle="100">100&deg;</button>
<button data-servo-angle="120">120&deg;</button>
<button data-servo-angle="140">140&deg;</button>
</div>
<div class="servo-actions">
<button data-servo-angle="160">160&deg;</button>
<button data-servo-angle="180">180&deg;</button>
<button data-servo-angle="200">200&deg;</button>
<button data-servo-angle="230">230&deg;</button>
</div></section>
</div>

<section class="panel security"><h2>蓝牙自动回连与穿门距离</h2>
<div class="servo-value"><span>已绑手机 <b id="bleBonded">--</b> 台 · <b id="blePairState">待机</b></span>
<strong>信号 <span id="bleRssiNow">--</span> / 阈值 <span id="bleRssiThr">--</span> dBm</strong></div>
<div class="actions" style="margin-bottom:9px">
<button class="primary" id="blePair">开启蓝牙配对 (120秒)</button>
<button class="danger" id="bleClear">清空已绑手机</button>
</div>
<div class="servo-actions" style="margin-bottom:7px">
<button data-ble-rssi="-50">-50 贴门</button>
<button data-ble-rssi="-55">-55 近距</button>
<button data-ble-rssi="-60">-60 适中</button>
<button data-ble-rssi="-65">-65 隔门1</button>
</div>
<div class="servo-actions">
<button data-ble-rssi="-70">-70 隔门2</button>
<button data-ble-rssi="-75">-75 厚门</button>
<button data-ble-rssi="-80">-80 极远</button>
<button data-ble-rssi="-85">-85 最大</button>
</div></section>

<section class="panel security"><h2>远程开锁数字 PIN 码设置（4~8 位纯数字）</h2>
<form class="form-row" id="pinForm">
<div class="field"><label>原开锁 PIN 码</label><input id="oldPin" type="password" inputmode="numeric" pattern="[0-9]{4,8}" required placeholder="输入当前PIN码"></div>
<div class="field"><label>新开锁 PIN 码（4~8位数字）</label><input id="newPin" type="password" inputmode="numeric" pattern="[0-9]{4,8}" minlength="4" maxlength="8" required placeholder="如 6 位数字"></div>
<button class="primary" type="submit">更新开锁 PIN</button>
</form></section>

<section class="panel security"><h2>门锁家用 Wi-Fi 设置（当前：<span id="wifiSsid">--</span>）</h2>
<form class="form-row" id="wifiForm">
<div class="field"><label>2.4GHz Wi-Fi 名称</label><input id="newSsid" required maxlength="32" placeholder="输入新路由器名称"></div>
<div class="field"><label>Wi-Fi 密码</label><input id="newWifiPass" type="password" required minlength="8" maxlength="63" placeholder="8位以上密码"></div>
<button class="primary" type="submit">更新门锁 Wi-Fi</button>
</form></section>

<section class="panel security"><h2>后台主密码与信任手机管理</h2>
<form class="form-row" id="pwdForm" style="margin-bottom:10px">
<div class="field"><label>原管理密码</label><input id="oldPass" type="password" required></div>
<div class="field"><label>新管理密码（8~63位）</label><input id="newPass" type="password" minlength="8" maxlength="63" required></div>
<button class="primary" type="submit">修改主密码</button>
</form>
<div class="actions">
<button class="warm" id="revokeAll">踢出所有已信任手机</button>
<button class="danger" id="logout">退出本机免密信任</button>
</div></section>

<section class="panel bookmark-tip">
<b>🛡️ 四重金库防护已启用：</b>陌生人访问服务器根地址一律返回 <code>404</code> 隐藏后台；已绑定手机在浏览器点 <b>分享 → 添加到主屏幕</b> 后，点桌面图标 0 秒直看画面，点远程开锁需验证你的专属数字 PIN 码（连续输错自动封禁攻击 IP 24 小时）。
</section>

<div class="pin-modal" id="pinModal" hidden>
  <div class="pin-box">
    <h3 class="pin-title">输入远程开锁 PIN 码</h3>
    <p class="pin-sub" id="pinSub">请输入设定的数字安全码确认拉门</p>
    <div class="pin-dots" id="pinDots"></div>
    <div class="pin-pad">
      <button type="button" data-k="1">1</button><button type="button" data-k="2">2</button><button type="button" data-k="3">3</button>
      <button type="button" data-k="4">4</button><button type="button" data-k="5">5</button><button type="button" data-k="6">6</button>
      <button type="button" data-k="7">7</button><button type="button" data-k="8">8</button><button type="button" data-k="9">9</button>
      <button type="button" id="pinCancel" style="font-size:14px;color:var(--muted)">取消</button>
      <button type="button" data-k="0">0</button>
      <button type="button" id="pinBack" style="font-size:15px">⌫</button>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>
</main>
<script>
__JS_CRYPTO__
const $=id=>document.getElementById(id);
const BOOT_TOKEN="__TRUST_TOKEN__";
let ADMIN_USER="__ADMIN_USER__";
let PIN_LEN=__PIN_LEN__;
if(BOOT_TOKEN&&BOOT_TOKEN.length>20){
  localStorage.setItem('sl_trust_token',BOOT_TOKEN);
  $('manifestLink').href='/manifest.json?t='+encodeURIComponent(BOOT_TOKEN);
}
if(location.search.includes('auth=')){history.replaceState(null,'','/');}

let toastTimer=0,ws=null,blobUrl='',videoPaused=false,lockOnline=false;
function toast(msg,err=false){const el=$('toast');el.textContent=msg;el.className='toast show'+(err?' error':'');
clearTimeout(toastTimer);toastTimer=setTimeout(()=>el.className='toast',2800);}

function renderStatus(d){
  lockOnline=!!d.online;
  if(d.pin_len)PIN_LEN=Number(d.pin_len);
  if(d.admin_user)ADMIN_USER=d.admin_user;
  const b=$('onlineBadge');
  b.textContent=lockOnline?('门锁在线'+(d.wifi_ssid?' · '+d.wifi_ssid:'')):'门锁离线';
  b.className='badge '+(lockOnline?'online':'offline');
  if(!lockOnline){$('cameraState').textContent='门锁离线';return;}
  if(d.wifi_ssid)$('wifiSsid').textContent=d.wifi_ssid;

  const rssiTxt=(typeof d.ble_rssi==='number'&&d.ble_rssi>-120)?(' ('+d.ble_rssi+'dBm)'):'';
  const bleEl=$('ble');
  bleEl.textContent=(d.ble_ok?'已匹配':'未匹配')+(d.ble_connected?'·已连':'')+rssiTxt;
  bleEl.className=d.ble_ok?'ok':'warn';
  $('bleRssiNow').textContent=(typeof d.ble_rssi==='number'&&d.ble_rssi>-120)?String(d.ble_rssi):'--';

  const faceEl=$('face');
  faceEl.textContent=d.face_ok?'已通过':'未通过';
  faceEl.className=d.face_ok?'ok':'warn';
  if(typeof d.enrolled==='number')$('enrolled').textContent=String(d.enrolled);

  if(typeof d.face_faces==='number'){
    let t;
    if(d.face_age<0)t='等待首次识别...';
    else if(d.face_faces===0)t='未检测到人脸（门前无人 / 光线过暗）';
    else if(d.face_score<0)t='检测到人脸，提取特征中';
    else t='检测到人脸 · 相似度 '+(d.face_score/100).toFixed(2)+' / 阈值 '+(d.face_thr/100).toFixed(2)+(d.face_score>=d.face_thr?' ✔ 通过':' ✘ 未达标');
    if(d.face_age>=0)t+='（'+Math.round(d.face_age/1000)+'秒前）';
    $('faceDiag').textContent=t;
  }

  if(typeof d.servo_angle==='number'){
    $('servoAngle').textContent=String(d.servo_angle);
    if(document.activeElement!==$('servoRange'))$('servoRange').value=String(d.servo_angle);
    document.querySelectorAll('[data-servo-angle]').forEach(el=>el.classList.toggle('active',Number(el.dataset.servoAngle)===d.servo_angle));
  }
  if(typeof d.ble_bonded==='number')$('bleBonded').textContent=String(d.ble_bonded);
  $('blePairState').textContent=d.ble_pairing?'配对广播中(去手机设置-蓝牙连接)':(d.ble_connected?'手机已自动回连':'自动回连监听中');
  if(typeof d.ble_rssi_thr==='number'){
    $('bleRssiThr').textContent=String(d.ble_rssi_thr);
    document.querySelectorAll('[data-ble-rssi]').forEach(el=>el.classList.toggle('active',Number(el.dataset.bleRssi)===d.ble_rssi_thr));
  }
  if(typeof d.cam_flip180==='boolean'){
    const fb=$('camFlip');
    fb.dataset.flip=d.cam_flip180?'1':'0';
    fb.textContent=d.cam_flip180?'翻转180°:开':'翻转180°:关';
    fb.classList.toggle('active',d.cam_flip180);
  }
}

function connectWs(){
  const proto=location.protocol==='https:'?'wss:':'ws:';
  const tok=localStorage.getItem('sl_trust_token')||'';
  ws=new WebSocket(proto+'//'+location.host+'/ws/viewer?t='+encodeURIComponent(tok));
  ws.binaryType='blob';
  ws.onopen=()=>{ws.send(JSON.stringify({want_video:!videoPaused&&!document.hidden}));};
  ws.onmessage=ev=>{
    if(typeof ev.data==='string'){
      try{const m=JSON.parse(ev.data);if(m.type==='status')renderStatus(m.data);}catch(_){}
    }else{
      if(blobUrl)URL.revokeObjectURL(blobUrl);
      blobUrl=URL.createObjectURL(ev.data);
      $('live').src=blobUrl;
      $('cameraState').textContent='实时画面';
    }
  };
  ws.onclose=ev=>{
    if(ev.code===4401){
      localStorage.removeItem('sl_trust_token');
      toast('本机信任已失效，请重新打开专属私密入口链接绑定',true);
      return;
    }
    $('cameraState').textContent='重连云端...';
    setTimeout(connectWs,2000);
  };
}

document.addEventListener('visibilitychange',()=>{
  if(ws&&ws.readyState===1)ws.send(JSON.stringify({want_video:!videoPaused&&!document.hidden}));
});

async function sendCmd(body,okText){
  try{
    const tok=localStorage.getItem('sl_trust_token')||'';
    const r=await fetch('/api/cmd',{method:'POST',headers:{'Content-Type':'application/json','X-Trust-Token':tok},body:JSON.stringify(body)});
    if(r.status===401){localStorage.removeItem('sl_trust_token');toast('本机认证已失效，请通过专属私密入口重新绑定',true);return;}
    const d=await r.json();
    if(!r.ok||d.ok===false)throw new Error(d.message||'执行失败');
    toast(d.message||okText||'执行成功');
  }catch(e){toast(e.message||'请求失败',true);}
}

// Numeric PIN pad modal
let pinBuf='',pinResolve=null;
function renderPinDots(){
  const box=$('pinDots');box.innerHTML='';
  for(let i=0;i<PIN_LEN;i++){
    const dot=document.createElement('span');
    dot.className='pin-dot'+(i<pinBuf.length?' filled':'');
    box.appendChild(dot);
  }
}
function askPinAndSend(cmdObj,okText){
  pinBuf='';
  $('pinSub').textContent='请输入 '+PIN_LEN+' 位数字安全码执行开锁动作';
  renderPinDots();
  $('pinModal').hidden=false;
  pinResolve=async(enteredPin)=>{
    $('pinModal').hidden=true;
    try{
      const nonce=await getChallenge();
      const pKey=sha256Hex('smartlock-pin:'+enteredPin);
      const proof=hmacSha256Hex(pKey,nonce+':'+cmdObj.cmd);
      await sendCmd({...cmdObj,nonce,pin_proof:proof},okText);
    }catch(e){toast(e.message||'PIN 校验失败',true);}
  };
}
document.querySelectorAll('[data-k]').forEach(btn=>{
  btn.addEventListener('click',()=>{
    if(pinBuf.length>=PIN_LEN)return;
    pinBuf+=btn.dataset.k;
    renderPinDots();
    if(pinBuf.length===PIN_LEN&&pinResolve){
      const cb=pinResolve;pinResolve=null;
      setTimeout(()=>cb(pinBuf),90);
    }
  });
});
$('pinBack').addEventListener('click',()=>{if(pinBuf.length>0){pinBuf=pinBuf.slice(0,-1);renderPinDots();}});
$('pinCancel').addEventListener('click',()=>{pinResolve=null;$('pinModal').hidden=true;});

$('remoteUnlock').addEventListener('click',()=>askPinAndSend({cmd:'unlock'},'🔓 已验证 PIN 并发送远程开锁！'));
$('servoTest').addEventListener('click',()=>askPinAndSend({cmd:'servo_test'},'已验证 PIN 并触发拉门测试'));
$('verify').addEventListener('click',()=>askPinAndSend({cmd:'face_verify'},'已验证 PIN 并模拟人脸通过'));

$('enroll').addEventListener('click',()=>sendCmd({cmd:'enroll'},'录入完成'));
$('clearFaces').addEventListener('click',()=>{if(confirm('确定清空所有人脸数据吗？'))sendCmd({cmd:'clear_faces'},'人脸库已清空');});
$('camReset').addEventListener('click',()=>sendCmd({cmd:'cam_reset'},'摄像头已硬件复位重启'));
$('camFlip').addEventListener('click',()=>{const next=$('camFlip').dataset.flip==='1'?false:true;sendCmd({cmd:'cam_flip',enable:next},'画面翻转已更新');});
$('toggleVideo').addEventListener('click',()=>{
  videoPaused=!videoPaused;
  $('toggleVideo').textContent=videoPaused?'恢复画面':'暂停省流';
  $('toggleVideo').classList.toggle('active',videoPaused);
  $('cameraState').textContent=videoPaused?'已暂停省流':'等待画面...';
  if(ws&&ws.readyState===1)ws.send(JSON.stringify({want_video:!videoPaused&&!document.hidden}));
});
document.querySelectorAll('[data-preset]').forEach(b=>b.addEventListener('click',()=>sendCmd({cmd:'cam_tune',preset:Number(b.dataset.preset)},b.textContent+' 已应用')));
$('servoRange').addEventListener('input',()=>{$('servoAngle').textContent=$('servoRange').value;});
$('servoSave').addEventListener('click',()=>sendCmd({cmd:'servo_angle',angle:Number($('servoRange').value)},'舵机角度已保存'));
document.querySelectorAll('[data-servo-angle]').forEach(b=>b.addEventListener('click',()=>sendCmd({cmd:'servo_angle',angle:Number(b.dataset.servoAngle)},'角度已设为 '+b.dataset.servoAngle+'°')));
$('blePair').addEventListener('click',()=>sendCmd({cmd:'ble_pair'},'已开启120秒蓝牙配对，请去手机设置-蓝牙连接 ESP32-SmartLock'));
$('bleClear').addEventListener('click',()=>{if(confirm('确定清空所有已绑定手机吗？'))sendCmd({cmd:'ble_clear'},'已清空绑定手机');});
document.querySelectorAll('[data-ble-rssi]').forEach(b=>b.addEventListener('click',()=>sendCmd({cmd:'ble_rssi',rssi:Number(b.dataset.bleRssi)},'蓝牙阈值已设为 '+b.dataset.bleRssi+' dBm')));
$('wifiForm').addEventListener('submit',e=>{e.preventDefault();if(confirm('确定切换门锁连接的新 Wi-Fi 吗？'))sendCmd({cmd:'wifi_set',ssid:$('newSsid').value.trim(),pass:$('newWifiPass').value},'门锁正在切换至新 Wi-Fi...');});

$('pinForm').addEventListener('submit',async e=>{
  e.preventDefault();
  const oldP=$('oldPin').value.trim(),newP=$('newPin').value.trim();
  if(!/^[0-9]{4,8}$/.test(newP)){toast('新 PIN 码必须是 4~8 位纯数字',true);return;}
  try{
    const nonce=await getChallenge();
    const oldProof=hmacSha256Hex(sha256Hex('smartlock-pin:'+oldP),'chg_pin:'+nonce);
    const newPinKey=sha256Hex('smartlock-pin:'+newP);
    const tok=localStorage.getItem('sl_trust_token')||'';
    const r=await fetch('/api/change_pin',{method:'POST',headers:{'Content-Type':'application/json','X-Trust-Token':tok},
      body:JSON.stringify({nonce,old_pin_proof:oldProof,new_pin_key:newPinKey,new_pin_len:newP.length})});
    const d=await r.json();
    if(!r.ok||!d.ok)throw new Error(d.message||'PIN 修改失败');
    PIN_LEN=newP.length;$('oldPin').value='';$('newPin').value='';
    toast('远程开锁 PIN 码已更新生效！');
  }catch(err){toast(err.message||'PIN 修改失败',true);}
});

$('pwdForm').addEventListener('submit',async e=>{
  e.preventDefault();
  try{
    const nonce=await getChallenge();
    const oldKey=sha256Hex('smartlock-v2:'+ADMIN_USER+':'+$('oldPass').value);
    const oldProof=hmacSha256Hex(oldKey,'chg_pwd:'+nonce);
    const newKey=sha256Hex('smartlock-v2:'+ADMIN_USER+':'+$('newPass').value);
    const tok=localStorage.getItem('sl_trust_token')||'';
    const r=await fetch('/api/change_password',{method:'POST',headers:{'Content-Type':'application/json','X-Trust-Token':tok},
      body:JSON.stringify({nonce,old_proof:oldProof,new_login_key:newKey})});
    const d=await r.json();
    if(r.ok&&d.ok){localStorage.removeItem('sl_trust_token');toast('主密码已修改，请通过私密入口重新绑定手机');}
    else toast(d.message||'修改失败',true);
  }catch(err){toast(err.message||'修改失败',true);}
});

$('revokeAll').addEventListener('click',async()=>{
  if(!confirm('踢出后所有已添加书签的手机都需要通过私密入口重新认证一次，确定吗？'))return;
  const tok=localStorage.getItem('sl_trust_token')||'';
  await fetch('/api/revoke_all',{method:'POST',headers:{'X-Trust-Token':tok}});
  localStorage.removeItem('sl_trust_token');
  toast('已踢出全部手机，请用私密入口重新绑定',true);
});
$('logout').addEventListener('click',async()=>{
  await fetch('/api/logout',{method:'POST'});
  localStorage.removeItem('sl_trust_token');
  toast('已退出本机免密信任');
});
connectWs();
</script></body></html>""".replace("__JS_CRYPTO__", JS_CRYPTO_SNIPPET)


def parse_cookies(cookie_hdr):
    out = {}
    if not cookie_hdr:
        return out
    for part in cookie_hdr.split(";"):
        if "=" in part:
            k, v = part.strip().split("=", 1)
            out[k.strip()] = v.strip()
    return out


def extract_auth_token(headers, query_params):
    q_auth = query_params.get("auth", [None])[0] or query_params.get("t", [None])[0]
    if q_auth and SEC.check_token(q_auth):
        return q_auth
    h_tok = headers.get("x-trust-token", "")
    if h_tok and SEC.check_token(h_tok):
        return h_tok
    cookies = parse_cookies(headers.get("cookie", ""))
    c_tok = cookies.get("sl_trust", "")
    if c_tok and SEC.check_token(c_tok):
        return c_tok
    return None


def get_client_ip(writer, headers):
    xff = headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()
    peer = writer.get_extra_info("peername")
    return peer[0] if peer else "0.0.0.0"


async def send_http(writer, status, content_type, body, extra_headers=None):
    if isinstance(body, str):
        body = body.encode("utf-8")
    lines = [
        "HTTP/1.1 {}".format(status),
        "Content-Type: {}".format(content_type),
        "Content-Length: {}".format(len(body)),
        "Cache-Control: no-store",
        "X-Content-Type-Options: nosniff",
        "Connection: close",
    ]
    if extra_headers:
        lines.extend(extra_headers)
    lines.append("")
    lines.append("")
    writer.write("\r\n".join(lines).encode("utf-8") + body)
    try:
        await writer.drain()
    except Exception:
        pass
    try:
        writer.close()
    except Exception:
        pass


async def send_stealth_404(writer):
    await send_http(writer, "404 Not Found", "text/plain", "404 Not Found")


async def handle_device_ws(ws):
    if HUB.device_ws and not HUB.device_ws.closed:
        await HUB.device_ws.close()
    HUB.device_ws = ws
    HUB.device_last_seen = time.time()
    HUB.streaming_requested = False
    print("[cloud] ESP32 SmartLock connected!", flush=True)
    await HUB.broadcast_status()
    await HUB.update_stream_demand()

    try:
        while not ws.closed:
            opcode, payload = await asyncio.wait_for(ws.recv_frame(max_size=262144), timeout=35.0)
            HUB.device_last_seen = time.time()
            if opcode == 0x8:
                break
            elif opcode == 0x9:
                await ws.send_frame(0xA, payload)
            elif opcode == 0x1:
                msg = json.loads(payload.decode("utf-8", "replace"))
                mtype = msg.get("type")
                if mtype == "status":
                    msg.pop("type", None)
                    HUB.device_status.update(msg)
                    await HUB.broadcast_status()
                elif mtype == "ack":
                    cid = msg.get("id")
                    fut = HUB.pending_cmds.get(cid)
                    if fut and not fut.done():
                        fut.set_result(msg)
                elif mtype == "ping":
                    await ws.send_json({"cmd": "pong"})
            elif opcode == 0x2:
                if len(payload) > 64 and payload[0] == 0xFF and payload[1] == 0xD8:
                    await HUB.broadcast_jpeg(payload)
    except Exception as e:
        print("[cloud] ESP32 disconnected: {}".format(e), flush=True)
    finally:
        await ws.close()
        if HUB.device_ws is ws:
            HUB.device_ws = None
            HUB.streaming_requested = False
            for fut in list(HUB.pending_cmds.values()):
                if not fut.done():
                    fut.set_result({"ok": False, "message": "门锁连接已断开"})
            await HUB.broadcast_status()


async def handle_viewer_ws(ws):
    HUB.viewers.add(ws)
    await ws.send_json({"type": "status", "data": HUB.snapshot_status()})
    if HUB.last_jpeg and (time.time() - HUB.last_jpeg_ts < 15):
        await ws.send_binary(HUB.last_jpeg)
    await HUB.update_stream_demand()

    try:
        while not ws.closed:
            opcode, payload = await asyncio.wait_for(ws.recv_frame(max_size=4096), timeout=90.0)
            if opcode == 0x8:
                break
            elif opcode == 0x9:
                await ws.send_frame(0xA, payload)
            elif opcode == 0x1:
                msg = json.loads(payload.decode("utf-8", "replace"))
                if "want_video" in msg:
                    ws.want_video = bool(msg["want_video"])
                    await HUB.update_stream_demand()
    except Exception:
        pass
    finally:
        HUB.viewers.discard(ws)
        await ws.close()
        await HUB.update_stream_demand()


async def handle_client(reader, writer):
    try:
        raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
    except Exception:
        try:
            writer.close()
        except Exception:
            pass
        return

    head_text = raw_head.decode("latin-1", "replace")
    lines = head_text.split("\r\n")
    req_parts = lines[0].split(" ")
    if len(req_parts) < 2:
        writer.close()
        return
    method, full_path = req_parts[0].upper(), req_parts[1]
    parsed = urlparse(full_path)
    path = parsed.path
    qparams = parse_qs(parsed.query)

    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    client_ip = get_client_ip(writer, headers)

    content_len = int(headers.get("content-length", "0") or "0")
    if content_len > 16384:
        await send_http(writer, "413 Payload Too Large", "text/plain", "Too large")
        return
    body_bytes = await asyncio.wait_for(reader.readexactly(content_len), timeout=10.0) if content_len > 0 else b""

    # WebSocket upgrade check
    if headers.get("upgrade", "").lower() == "websocket":
        ws_key = headers.get("sec-websocket-key", "")
        if not ws_key:
            await send_stealth_404(writer)
            return

        if path == "/ws/device":
            dev_key = headers.get("x-device-key", "") or qparams.get("key", [""])[0]
            if not DEVICE_KEY or DEVICE_KEY == "***" or not hmac.compare_digest(dev_key, DEVICE_KEY):
                await send_stealth_404(writer)
                return
        elif path == "/ws/viewer":
            if not extract_auth_token(headers, qparams):
                accept = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
                resp = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    "Sec-WebSocket-Accept: {}\r\n\r\n".format(accept)
                )
                writer.write(resp.encode("ascii"))
                ws = WSConnection(reader, writer)
                await ws.send_frame(0x8, struct.pack("!H", 4401))
                await ws.close()
                return
        else:
            await send_stealth_404(writer)
            return

        accept = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
        resp = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: {}\r\n\r\n".format(accept)
        )
        writer.write(resp.encode("ascii"))
        await writer.drain()
        ws = WSConnection(reader, writer)
        if path == "/ws/device":
            await handle_device_ws(ws)
        else:
            await handle_viewer_ws(ws)
        return

    gate_path = "/gate-" + GATE_SLUG if (GATE_SLUG and GATE_SLUG != "***") else "/login"

    if method == "GET" and path == "/icon.svg":
        await send_http(writer, "200 OK", "image/svg+xml", ICON_SVG)
        return

    if method == "GET" and path == "/api/challenge":
        ban = SEC.check_ip_ban(client_ip)
        if ban > 0:
            await send_http(
                writer,
                "429 Too Many Requests",
                "application/json; charset=utf-8",
                json.dumps({"ok": False, "message": "失败次数过多，该 IP 已封禁 {} 分钟".format((ban + 59) // 60)}),
            )
            return
        await send_http(writer, "200 OK", "application/json; charset=utf-8", json.dumps({"ok": True, "nonce": SEC.issue_challenge()}))
        return

    if method == "GET" and path == gate_path:
        tok = extract_auth_token(headers, qparams)
        if tok:
            await send_http(writer, "302 Found", "text/plain", "", ["Location: /"])
            return
        await send_http(writer, "200 OK", "text/html; charset=utf-8", LOGIN_HTML)
        return

    if method == "POST" and path == "/api/login":
        try:
            data = json.loads(body_bytes.decode("utf-8", "replace"))
        except Exception:
            data = {}
        ok, ban = SEC.verify_login_challenge(
            client_ip,
            str(data.get("user", "")),
            str(data.get("nonce", "")),
            str(data.get("proof", "")),
        )
        if not ok:
            if ban > 0:
                mins = (ban + 59) // 60
                msg = "错误次数过多，当前 IP 已被封禁 {} 分钟".format(mins) if mins < 120 else "检测到暴力破解风险，当前 IP 已封禁 24 小时"
                await send_http(writer, "429 Too Many Requests", "application/json; charset=utf-8", json.dumps({"ok": False, "message": msg}))
            elif ban == -1:
                await send_http(writer, "400 Bad Request", "application/json; charset=utf-8", json.dumps({"ok": False, "message": "挑战令牌已过期，请重新点击绑定"}))
            else:
                await send_http(writer, "401 Unauthorized", "application/json; charset=utf-8", json.dumps({"ok": False, "message": "管理员账号或密码错误"}))
            return
        ttl = TRUST_TTL_SEC if data.get("trust", True) else 86400
        tok = SEC.issue_token(ttl_sec=ttl)
        cookie = "Set-Cookie: sl_trust={}; Max-Age={}; Path=/; HttpOnly; SameSite=Lax".format(tok, ttl)
        await send_http(writer, "200 OK", "application/json; charset=utf-8", json.dumps({"ok": True, "token": tok}), [cookie])
        return

    if method == "POST" and path == "/api/logout":
        cookie = "Set-Cookie: sl_trust=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax"
        await send_http(writer, "200 OK", "application/json; charset=utf-8", json.dumps({"ok": True}), [cookie])
        return

    # Everything else (including GET / and /manifest.json) REQUIRES a valid trusted device token; otherwise stealth 404!
    tok = extract_auth_token(headers, qparams)
    if not tok:
        await send_stealth_404(writer)
        return

    if method == "GET" and path == "/manifest.json":
        manifest = {
            "name": "ESP32 智能门锁",
            "short_name": "智能门锁",
            "start_url": "/?auth=" + tok,
            "display": "standalone",
            "background_color": "#17332e",
            "theme_color": "#17332e",
            "icons": [{"src": "/icon.svg", "sizes": "192x192", "type": "image/svg+xml"}],
        }
        await send_http(writer, "200 OK", "application/manifest+json; charset=utf-8", json.dumps(manifest, ensure_ascii=False))
        return

    if method == "GET" and path == "/":
        extra = []
        if "auth" in qparams:
            extra.append("Set-Cookie: sl_trust={}; Max-Age={}; Path=/; HttpOnly; SameSite=Lax".format(tok, TRUST_TTL_SEC))
        html = (
            INDEX_HTML.replace("__TRUST_TOKEN__", tok)
            .replace("__ADMIN_USER__", SEC.user)
            .replace("__PIN_LEN__", str(SEC.pin_len))
        )
        await send_http(writer, "200 OK", "text/html; charset=utf-8", html, extra)
        return

    if method == "POST" and path == "/api/revoke_all":
        SEC.revoke_all_devices()
        cookie = "Set-Cookie: sl_trust=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax"
        await send_http(writer, "200 OK", "application/json; charset=utf-8", json.dumps({"ok": True}), [cookie])
        return

    if method == "POST" and path == "/api/change_password":
        try:
            data = json.loads(body_bytes.decode("utf-8", "replace"))
        except Exception:
            data = {}
        ok, err_msg = SEC.change_password_hashed(
            client_ip,
            str(data.get("nonce", "")),
            str(data.get("old_proof", "")),
            str(data.get("new_login_key", "")),
        )
        if not ok:
            await send_http(writer, "400 Bad Request", "application/json; charset=utf-8", json.dumps({"ok": False, "message": err_msg}))
            return
        cookie = "Set-Cookie: sl_trust=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax"
        await send_http(writer, "200 OK", "application/json; charset=utf-8", json.dumps({"ok": True}), [cookie])
        return

    if method == "POST" and path == "/api/change_pin":
        try:
            data = json.loads(body_bytes.decode("utf-8", "replace"))
        except Exception:
            data = {}
        ok, err_msg = SEC.change_pin_hashed(
            client_ip,
            str(data.get("nonce", "")),
            str(data.get("old_pin_proof", "")),
            str(data.get("new_pin_key", "")),
            data.get("new_pin_len", 6),
        )
        if not ok:
            await send_http(writer, "400 Bad Request", "application/json; charset=utf-8", json.dumps({"ok": False, "message": err_msg}))
            return
        await HUB.broadcast_status()
        await send_http(writer, "200 OK", "application/json; charset=utf-8", json.dumps({"ok": True}))
        return

    if method == "POST" and path == "/api/cmd":
        try:
            cmd = json.loads(body_bytes.decode("utf-8", "replace"))
        except Exception:
            await send_http(writer, "400 Bad Request", "application/json; charset=utf-8", json.dumps({"ok": False, "message": "请求格式错误"}))
            return

        cmd_name = str(cmd.get("cmd", ""))
        if cmd_name in PIN_PROTECTED_CMDS:
            nonce = str(cmd.get("nonce", ""))
            pin_proof = str(cmd.get("pin_proof", ""))
            ok_pin, pin_err = SEC.verify_pin_challenge(client_ip, cmd_name, nonce, pin_proof)
            if not ok_pin:
                await send_http(writer, "403 Forbidden", "application/json; charset=utf-8", json.dumps({"ok": False, "message": pin_err}))
                return
            cmd.pop("nonce", None)
            cmd.pop("pin_proof", None)

        timeout = 14.0 if cmd_name in ("enroll", "cam_reset") else 8.0
        res = await HUB.send_device_cmd(cmd, timeout=timeout)
        status = "200 OK" if res.get("ok") else "502 Bad Gateway"
        await send_http(writer, status, "application/json; charset=utf-8", json.dumps(res, ensure_ascii=False))
        return

    await send_stealth_404(writer)


async def keepalive_loop():
    while True:
        await asyncio.sleep(15.0)
        if HUB.device_ws and not HUB.device_ws.closed:
            await HUB.device_ws.send_frame(0x9, b"ping")
        for v in list(HUB.viewers):
            if not await v.send_frame(0x9, b"ping"):
                HUB.viewers.discard(v)


def main():
    loop = asyncio.get_event_loop()
    server = loop.run_until_complete(asyncio.start_server(handle_client, HOST, PORT))
    print("[cloud] Hardened SmartLock Cloud Gateway listening on {}:{}".format(HOST, PORT), flush=True)
    loop.create_task(keepalive_loop())
    try:
        loop.run_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.close()
        loop.run_until_complete(server.wait_closed())


if __name__ == "__main__":
    main()
