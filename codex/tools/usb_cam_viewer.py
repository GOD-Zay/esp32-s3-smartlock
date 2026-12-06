#!/usr/bin/env python3
"""ESP32-S3 dual-port camera viewer.

COM5 (USB Serial/JTAG) carries framed JPEG data, camera commands, and face/unlock logs.
COM6 (CH340 UART) is an optional ESP_LOG fallback.
"""

from __future__ import annotations

import argparse
import json
import re
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import serial
from serial.tools import list_ports


DATA_PORT_FALLBACK = "COM5"
LOG_PORT_FALLBACK = "COM6"
DATA_VID = 0x303A
LOG_VID = 0x1A86
DATA_BAUD = 460800
LOG_BAUD = 460800
HTTP_HOST = "127.0.0.1"
HTTP_PORT = 8765

JPEG_MAGIC = b"\xaa\x55JP"
JPEG_HEADER_SIZE = len(JPEG_MAGIC) + 4
JPEG_TRAILER = b"\r\n"
JPEG_MIN_LEN = 100
JPEG_MAX_LEN = 512 * 1024
CMD_BEGIN = "<<<CMD_RES>>>"
CMD_END = "<<<CMD_END>>>"
LOG_BEGIN = "<<<LOG>>>"
LOG_END = "<<<LOG_END>>>"

ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
SOF_MARKERS = frozenset(
    range(0xC0, 0xD0)
) - {0xC4, 0xC8, 0xCC}


INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SmartLock Camera</title>
<style>
:root{--ink:#15211f;--muted:#66736f;--line:#d8dfdc;--paper:#f2f5f3;--panel:#fff;
--accent:#08786f;--accent-dark:#05645d;--amber:#b76518;--danger:#a13d36}
*{box-sizing:border-box}
html,body{margin:0;min-height:100%;background:var(--paper);color:var(--ink)}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei",sans-serif}
header{background:#142521;color:#fff;border-bottom:3px solid #d9904c}
.header-inner{max-width:1280px;margin:0 auto;padding:13px 20px;display:flex;align-items:center;
justify-content:space-between;gap:16px}
.brand{display:flex;align-items:center;gap:10px;min-width:0}
.brand-mark{width:9px;height:26px;background:#e29a55;border-radius:2px;flex:none}
h1{font-size:18px;line-height:1.2;margin:0;font-weight:650;letter-spacing:0}
.connection{display:flex;align-items:center;gap:7px;color:#c7d6d1;font-size:13px;
white-space:nowrap;min-width:0}
#connectionText{overflow:hidden;text-overflow:ellipsis}
.status-dot{width:8px;height:8px;border-radius:50%;background:#d26a47;flex:none;
box-shadow:0 0 0 3px rgba(210,106,71,.18)}
.status-dot.online{background:#59c49e;box-shadow:0 0 0 3px rgba(89,196,158,.18)}
main{max-width:1280px;margin:0 auto;padding:18px 20px 32px;display:grid;
grid-template-columns:minmax(0,1.9fr) minmax(310px,.9fr);gap:16px;align-items:start}
.camera-panel{background:#091411;border:1px solid #2a3b36;border-radius:8px;overflow:hidden;
box-shadow:0 10px 26px rgba(17,42,35,.13)}
.camera-wrap{position:relative;background:#091411}
.camera{display:block;width:100%;aspect-ratio:4/3;object-fit:contain}
.camera-overlay{position:absolute;left:12px;right:12px;top:12px;display:flex;
justify-content:space-between;align-items:center;gap:12px;pointer-events:none}
.live-label,.fps{display:inline-flex;align-items:center;min-height:25px;padding:4px 8px;
border-radius:5px;background:rgba(8,20,17,.76);color:#f2f7f5;font-size:12px;
font-variant-numeric:tabular-nums;backdrop-filter:blur(5px)}
.live-label:before{content:"";width:6px;height:6px;margin-right:6px;border-radius:50%;
background:#e29a55}
.camera-footer{display:flex;justify-content:space-between;gap:12px;padding:10px 12px;
border-top:1px solid #273a34;color:#a9bbb5;font-size:12px;min-width:0}
.camera-footer span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.side{display:grid;gap:14px;min-width:0}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:8px}
.panel-head{display:flex;align-items:center;justify-content:space-between;gap:10px;
padding:13px 14px;border-bottom:1px solid var(--line)}
.panel-title{font-size:14px;line-height:1.2;font-weight:700}
.badge{padding:3px 7px;border-radius:4px;background:#edf2ef;color:#60716b;font-size:11px;
font-weight:650;letter-spacing:0;white-space:nowrap}
.badge.online{background:#e4f4ed;color:#17745b}
.controls{padding:12px;display:grid;gap:9px}
.servo-current{display:flex;align-items:center;justify-content:space-between;gap:12px;
padding:11px 13px;border-bottom:1px solid var(--line);font-size:12px;color:var(--muted)}
.servo-current strong{font-size:19px;line-height:1;color:var(--accent-dark);
font-variant-numeric:tabular-nums}
.servo-presets{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:7px;padding:11px}
.servo-presets button{min-height:44px;padding:7px 5px;text-align:center;font-size:12px;
line-height:1.2;white-space:normal}
.servo-presets button.active{background:#e4f4ed;border-color:var(--accent);color:var(--accent-dark)}
.servo-presets button.servo-test{border-color:#e1b78f;color:var(--amber)}
.ble-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1px;
background:var(--line);border-bottom:1px solid var(--line)}
.ble-metric{background:#fff;padding:11px 13px;min-width:0}
.ble-metric span{display:block;color:var(--muted);font-size:11px;margin-bottom:5px}
.ble-metric strong{display:block;font-size:16px;line-height:1.25;white-space:nowrap;
font-variant-numeric:tabular-nums}
.ble-metric strong.ok{color:#17745b}.ble-metric strong.warn{color:var(--danger)}
.ble-actions{padding:12px;display:grid;gap:9px}
.threshold-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:7px}
button.threshold{min-height:50px;padding:7px 6px;text-align:center;font-size:12px;
line-height:1.25;white-space:normal}
button.threshold.active{background:#e4f4ed;border-color:var(--accent);color:var(--accent-dark)}
button{appearance:none;width:100%;min-height:44px;padding:10px 12px;border:1px solid #c8d2ce;
border-radius:6px;background:#fff;color:var(--ink);font:inherit;font-size:14px;font-weight:650;
text-align:left;cursor:pointer;transition:background .15s,border-color .15s,transform .1s}
button:hover:not(:disabled){background:#f7faf8;border-color:#96aaa2}
button:active:not(:disabled){transform:translateY(1px)}
button:disabled{opacity:.55;cursor:wait}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
button.primary:hover:not(:disabled){background:var(--accent-dark);border-color:var(--accent-dark)}
button.danger{border-color:#ddb2ae;color:var(--danger)}
button.rf-off{border-color:#e1b78f;color:var(--amber)}
.section-label{margin:2px 0 -1px;color:var(--muted);font-size:11px;font-weight:700;
text-transform:uppercase;letter-spacing:0}
.log-panel{overflow:hidden}
.logs{height:255px;margin:0;padding:12px 13px;overflow:auto;background:#101b18;color:#cfe1da;
font:12px/1.55 "Cascadia Mono","Consolas",monospace;white-space:pre-wrap;overflow-wrap:anywhere;
tab-size:4}
.logs-empty{color:#7f9890}
.toast{position:fixed;left:50%;bottom:22px;transform:translate(-50%,16px);opacity:0;
pointer-events:none;max-width:calc(100% - 32px);padding:10px 15px;border-radius:6px;
background:#142521;color:#fff;box-shadow:0 8px 24px rgba(0,0,0,.22);font-size:13px;
transition:opacity .18s,transform .18s;z-index:10}
.toast.show{opacity:1;transform:translate(-50%,0)}
.toast.error{background:#8f3731}
@media(max-width:880px){
main{grid-template-columns:1fr;padding:14px 12px 24px}.side{grid-template-columns:
 minmax(0,1fr) minmax(0,1fr)}.ble-panel,.log-panel{grid-column:1/-1}
}
@media(max-width:600px){
.header-inner{padding:12px 14px}h1{font-size:16px}.connection{font-size:12px}
main{padding:10px 9px 20px;gap:10px}.side{grid-template-columns:1fr;gap:10px}
.camera-panel,.panel{border-radius:7px}.controls{padding:10px}.logs{height:220px}
.threshold-grid{grid-template-columns:1fr}.ble-actions{padding:10px}
.servo-presets{grid-template-columns:repeat(2,minmax(0,1fr))}
}
</style>
</head>
<body>
<header>
  <div class="header-inner">
    <div class="brand"><span class="brand-mark"></span><h1>SmartLock Camera</h1></div>
    <div class="connection"><span class="status-dot" id="statusDot"></span>
      <span id="connectionText">Connecting to data port</span></div>
  </div>
</header>
<main>
  <section class="camera-panel" aria-label="Camera stream">
    <div class="camera-wrap">
      <img class="camera" id="live" src="/stream" alt="ESP32 live camera">
      <div class="camera-overlay">
        <span class="live-label">Live</span>
        <span class="fps" id="fps">0.0 FPS</span>
      </div>
    </div>
    <div class="camera-footer">
      <span id="dataPort">USB Serial/JTAG</span>
      <span id="frameState">Waiting for frame</span>
    </div>
  </section>
  <div class="side">
    <section class="panel">
      <div class="panel-head"><span class="panel-title">Controls</span>
        <span class="badge" id="rfState">RF unknown</span></div>
      <div class="controls">
        <span class="section-label">Face</span>
        <button class="primary" data-endpoint="/api/enroll">Enroll face</button>
        <button class="danger" data-endpoint="/api/clear">Clear faces</button>
        <span class="section-label">RF test</span>
        <button class="rf-off" data-endpoint="/api/rf_off">Disable Wi-Fi / BLE</button>
        <button data-endpoint="/api/rf_on">Enable Wi-Fi / BLE</button>
      </div>
    </section>
    <section class="panel">
      <div class="panel-head"><span class="panel-title">Servo angle</span>
        <span class="badge">DS3218 PRO</span></div>
      <div class="servo-current"><span>&#x5F53;&#x524D;&#x89D2;&#x5EA6;</span>
        <strong><span id="servoAngleCurrent">--</span>&deg;</strong></div>
      <div class="servo-presets">
        <button data-servo-angle="200">200&deg;</button>
        <button data-servo-angle="230">230&deg;</button>
        <button data-servo-angle="260">260&deg;</button>
        <button class="servo-test" id="servoTest">&#x6D4B;&#x8BD5;&#x8235;&#x673A;</button>
      </div>
    </section>
    <section class="panel ble-panel">
      <div class="panel-head"><span class="panel-title">蓝牙无感验证 (IRK)</span>
        <span class="badge" id="bleBadge">等待状态</span></div>
      <div class="ble-grid">
        <div class="ble-metric"><span>已绑定手机数</span><strong id="bleBonded">--</strong></div>
        <div class="ble-metric"><span>实时信号 (dBm)</span><strong id="bleRssi">--</strong></div>
        <div class="ble-metric"><span>当前近场阈值 (dBm)</span>
          <strong id="bleThreshold">--</strong></div>
        <div class="ble-metric"><span>验证状态</span>
          <strong class="warn" id="bleVerify">未达阈值</strong></div>
      </div>
      <div class="ble-actions">
        <button class="primary" data-endpoint="/api/ble_pair">配对手机 (120秒)</button>
        <button class="danger" data-endpoint="/api/ble_clear">清空绑定</button>
        <div class="threshold-grid">
          <button class="threshold" data-threshold="-50">极近贴门 (-50 dBm)</button>
          <button class="threshold" data-threshold="-58">门前1米 (-58 dBm)</button>
          <button class="threshold" data-threshold="-65">门前2米 (-65 dBm)</button>
        </div>
      </div>
    </section>
    <section class="panel">
      <div class="panel-head"><span class="panel-title">设备恢复</span>
        <span class="badge">USB only</span></div>
      <div class="controls">
        <button class="danger" data-endpoint="/api/web_pwd_reset">重置后台密码</button>
      </div>
    </section>
    <section class="panel log-panel">
      <div class="panel-head"><span class="panel-title">ESP_LOG console</span>
        <span class="badge" id="logPort">COM5 logs</span></div>
      <pre class="logs logs-empty" id="logs">Waiting for UART output...</pre>
    </section>
  </div>
</main>
<div class="toast" id="toast" role="status" aria-live="polite"></div>
<script>
const live=document.getElementById('live');
const logs=document.getElementById('logs');
const toast=document.getElementById('toast');
const thresholdButtons=[...document.querySelectorAll('button[data-threshold]')];
const servoButtons=[...document.querySelectorAll('button[data-servo-angle]')];
let toastTimer=0;

function showToast(message,isError=false){
  toast.textContent=message;
  toast.className='toast show'+(isError?' error':'');
  clearTimeout(toastTimer);
  toastTimer=setTimeout(()=>{toast.className='toast'},2800);
}

async function postCommand(endpoint,button){
  const buttons=document.querySelectorAll('button[data-endpoint]');
  buttons.forEach(item=>{item.disabled=true});
  try{
    const response=await fetch(endpoint,{method:'POST',cache:'no-store'});
    let data={};
    try{data=await response.json()}catch(_){}
    if(!response.ok||data.ok===false){
      throw new Error(data.message||('Command failed: HTTP '+response.status));
    }
    showToast(data.message||'Command completed');
  }catch(error){
    showToast(error.message||'Command failed',true);
  }finally{
    buttons.forEach(item=>{item.disabled=false});
    button.blur();
    refreshStatus();
    refreshBleStatus();
    refreshLogs();
  }
}

document.querySelectorAll('button[data-endpoint]').forEach(button=>{
  button.addEventListener('click',()=>postCommand(button.dataset.endpoint,button));
});

async function refreshLogs(){
  try{
    const response=await fetch('/api/logs',{cache:'no-store'});
    if(!response.ok)return;
    const data=await response.json();
    const nearBottom=logs.scrollHeight-logs.scrollTop-logs.clientHeight<40;
    if(data.lines.length){
      logs.textContent=data.lines.join('\\n');
      logs.classList.remove('logs-empty');
    }else{
      logs.textContent='Waiting for UART output...';
      logs.classList.add('logs-empty');
    }
    if(nearBottom)logs.scrollTop=logs.scrollHeight;
  }catch(_){}
}

async function refreshStatus(){
  try{
    const response=await fetch('/api/status',{cache:'no-store'});
    if(!response.ok)return;
    const data=await response.json();
    document.getElementById('statusDot').className='status-dot'+(data.serial_connected?' online':'');
    document.getElementById('connectionText').textContent=data.serial_connected
      ? data.data_port+' data connected' : data.data_port+' data disconnected';
    document.getElementById('fps').textContent=Number(data.fps||0).toFixed(1)+' FPS';
    document.getElementById('dataPort').textContent=data.data_port+' / USB Serial-JTAG';
    document.getElementById('logPort').textContent=data.log_connected
      ? data.log_port+' / CH340' : 'COM5 logs';
    document.getElementById('logPort').className='badge'+(data.log_connected?' online':'');
    const frameInfo=data.jpeg_width&&data.jpeg_height
      ? data.jpeg_width+'x'+data.jpeg_height+' / '+data.jpeg_size+' B / '
      : '';
    document.getElementById('frameState').textContent=data.frame_age_ms===null
      ? 'Waiting for frame' : frameInfo+Math.round(data.frame_age_ms)+' ms';
    document.getElementById('rfState').textContent=data.rf_enabled
      ? 'RF enabled' : (data.rf_enabled===false?'RF disabled':'RF unknown');
  }catch(_){
    document.getElementById('statusDot').className='status-dot';
    document.getElementById('connectionText').textContent='Viewer server unavailable';
  }
}

function updateBleStatus(data){
  const bonded=Number(data.bonded??0);
  const rssi=Number(data.rssi??-127);
  const threshold=Number(data.threshold??-58);
  const servoAngle=Number(data.servo_angle);
  const verified=Boolean(data.ble_ok);
  const pairing=Boolean(data.pairing);
  document.getElementById('servoAngleCurrent').textContent=Number.isFinite(servoAngle)
    ? String(servoAngle) : '--';
  servoButtons.forEach(button=>{
    button.classList.toggle('active',Number(button.dataset.servoAngle)===servoAngle);
  });
  document.getElementById('bleBonded').textContent=String(bonded);
  document.getElementById('bleRssi').textContent=rssi<=-126?'-- dBm':rssi+' dBm';
  document.getElementById('bleThreshold').textContent=threshold+' dBm';
  const verify=document.getElementById('bleVerify');
  verify.textContent=verified?'通过':'未达阈值';
  verify.className=verified?'ok':'warn';
  const badge=document.getElementById('bleBadge');
  badge.textContent=pairing?'配对中':(verified?'近场通过':(bonded?'等待近场':'待绑定'));
  badge.className='badge'+(verified?' online':'');
  thresholdButtons.forEach(button=>{
    button.classList.toggle('active',Number(button.dataset.threshold)===threshold);
  });
}

async function refreshBleStatus(){
  try{
    const response=await fetch('/api/ble_status',{cache:'no-store'});
    if(!response.ok)throw new Error('BLE status unavailable');
    updateBleStatus(await response.json());
  }catch(_){
    document.getElementById('servoAngleCurrent').textContent='--';
    document.getElementById('bleBonded').textContent='--';
    document.getElementById('bleRssi').textContent='-- dBm';
    document.getElementById('bleThreshold').textContent='-- dBm';
    const verify=document.getElementById('bleVerify');
    verify.textContent='未达阈值';
    verify.className='warn';
    const badge=document.getElementById('bleBadge');
    badge.textContent='状态离线';
    badge.className='badge';
  }
}

async function setBleThreshold(button){
  thresholdButtons.forEach(item=>item.disabled=true);
  try{
    const value=Number(button.dataset.threshold);
    const response=await fetch('/api/ble_rssi?v='+value,{method:'POST',cache:'no-store'});
    const data=await response.json();
    if(!response.ok||data.ok===false)throw new Error(data.message||'阈值设置失败');
    updateBleStatus(data);
    showToast('近场阈值已设为 '+value+' dBm');
    refreshLogs();
  }catch(error){
    showToast(error.message||'阈值设置失败',true);
  }finally{
    thresholdButtons.forEach(item=>item.disabled=false);
    button.blur();
  }
}

thresholdButtons.forEach(button=>{
  button.addEventListener('click',()=>setBleThreshold(button));
});

async function setServoAngle(button){
  servoButtons.forEach(item=>{item.disabled=true});
  try{
    const value=Number(button.dataset.servoAngle);
    const response=await fetch('/api/servo_angle?a='+value,{method:'POST',cache:'no-store'});
    const data=await response.json();
    if(!response.ok||data.ok===false){
      throw new Error(data.message||'Servo angle update failed');
    }
    document.getElementById('servoAngleCurrent').textContent=String(data.angle);
    servoButtons.forEach(item=>item.classList.toggle('active',item===button));
    showToast('Servo angle set to '+data.angle+' deg');
    refreshLogs();
  }catch(error){
    showToast(error.message||'Servo angle update failed',true);
  }finally{
    servoButtons.forEach(item=>{item.disabled=false});
    button.blur();
  }
}

async function testServo(){
  const buttons=[...servoButtons,document.getElementById('servoTest')];
  buttons.forEach(item=>{item.disabled=true});
  try{
    const response=await fetch('/api/servo_test',{method:'POST',cache:'no-store'});
    const data=await response.json();
    if(!response.ok||data.ok===false){
      throw new Error(data.message||'Servo test failed');
    }
    showToast('Servo test completed');
    refreshLogs();
  }catch(error){
    showToast(error.message||'Servo test failed',true);
  }finally{
    buttons.forEach(item=>{item.disabled=false});
  }
}

servoButtons.forEach(button=>{
  button.addEventListener('click',()=>setServoAngle(button));
});
document.getElementById('servoTest').addEventListener('click',testServo);

live.addEventListener('error',()=>{
  setTimeout(()=>{live.src='/stream?t='+Date.now()},1500);
});
refreshLogs();
refreshStatus();
refreshBleStatus();
setInterval(refreshLogs,1000);
setInterval(refreshStatus,1000);
setInterval(refreshBleStatus,2000);
</script>
</body>
</html>
"""


def resolve_port(preferred: str | None, vid: int, fallback: str) -> str:
    """Resolve an explicit port or select the first USB device with the requested VID."""
    if preferred:
        return preferred
    for port in list_ports.comports():
        if port.vid == vid:
            return port.device
    return fallback


def jpeg_dimensions(jpeg: bytes) -> tuple[int | None, int | None]:
    pos = 2
    while pos + 9 < len(jpeg):
        if jpeg[pos] != 0xFF:
            pos += 1
            continue
        while pos < len(jpeg) and jpeg[pos] == 0xFF:
            pos += 1
        if pos >= len(jpeg):
            break
        marker = jpeg[pos]
        pos += 1
        if marker in SOF_MARKERS and pos + 7 <= len(jpeg):
            height = int.from_bytes(jpeg[pos + 3 : pos + 5], "big")
            width = int.from_bytes(jpeg[pos + 5 : pos + 7], "big")
            return width, height
        if marker in {0xD8, 0xD9} or 0xD0 <= marker <= 0xD7:
            continue
        if pos + 2 > len(jpeg):
            break
        segment_len = int.from_bytes(jpeg[pos : pos + 2], "big")
        if segment_len < 2:
            break
        pos += segment_len
    return None, None


class SerialBridge:
    def __init__(
        self,
        data_port: str | None,
        data_baud: int,
        log_port: str | None,
        log_baud: int,
    ) -> None:
        self._configured_data_port = data_port
        self._configured_log_port = log_port
        self.data_baud = data_baud
        self.log_baud = log_baud
        self.data_port = data_port or DATA_PORT_FALLBACK
        self.log_port = log_port or LOG_PORT_FALLBACK

        self._stop_event = threading.Event()
        self._data_lock = threading.Lock()
        self._log_serial_lock = threading.Lock()
        self._command_lock = threading.Lock()
        self._result_lock = threading.Lock()
        self._result_event = threading.Event()
        self._frame_condition = threading.Condition()
        self._data_serial: serial.Serial | None = None
        self._log_serial: serial.Serial | None = None
        self._data_connected = False
        self._log_connected = False
        self._streaming = False
        self._rf_enabled: bool | None = None
        self._last_result: dict | None = None
        self._latest_jpeg: bytes | None = None
        self._latest_frame_seq = 0
        self._latest_jpeg_size = 0
        self._latest_jpeg_width: int | None = None
        self._latest_jpeg_height: int | None = None
        self._last_frame_time: float | None = None
        self._frame_times: deque[float] = deque(maxlen=120)
        self._rx_buffer = bytearray()
        self._log_rx_buffer = bytearray()
        self._logs: deque[str] = deque(maxlen=80)
        self._logs_lock = threading.Lock()
        self._log_sequence = 0
        self._data_thread = threading.Thread(
            target=self._data_loop, name="jpeg-data", daemon=True
        )
        self._log_thread = threading.Thread(
            target=self._log_loop, name="ch340-log", daemon=True
        )

    def start(self) -> None:
        self._data_thread.start()
        self._log_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        with self._data_lock:
            data_serial = self._data_serial
            self._data_serial = None
            self._data_connected = False
        with self._log_serial_lock:
            log_serial = self._log_serial
            self._log_serial = None
            self._log_connected = False
        for port in (data_serial, log_serial):
            if port is not None:
                try:
                    port.close()
                except (serial.SerialException, OSError):
                    pass
        with self._frame_condition:
            self._frame_condition.notify_all()
        self._data_thread.join(timeout=2)
        self._log_thread.join(timeout=2)

    def port_summary(self) -> str:
        return f"data={self.data_port} log={self.log_port}"

    def add_log(self, line: str) -> None:
        clean = ANSI_RE.sub("", line).replace("\x00", "").strip()
        clean = "".join(ch for ch in clean if ch == "\t" or ch.isprintable())
        if not clean or "\ufffd" in clean:
            return
        with self._logs_lock:
            self._logs.append(clean)
            self._log_sequence += 1

    def get_logs(self) -> list[str]:
        with self._logs_lock:
            return list(self._logs)

    def get_status(self) -> dict:
        with self._frame_condition:
            frame_age_ms = None
            if self._last_frame_time is not None:
                frame_age_ms = max(0.0, (time.monotonic() - self._last_frame_time) * 1000)
            return {
                "serial_connected": self._data_connected,
                "log_connected": self._log_connected,
                "data_port": self.data_port,
                "log_port": self.log_port,
                "streaming": self._streaming,
                "rf_enabled": self._rf_enabled,
                "fps": self._current_fps_locked(),
                "frame_age_ms": frame_age_ms,
                "jpeg_size": self._latest_jpeg_size,
                "jpeg_width": self._latest_jpeg_width,
                "jpeg_height": self._latest_jpeg_height,
                "log_sequence": self._log_sequence,
            }

    def wait_for_frame(
        self, last_sequence: int, timeout: float
    ) -> tuple[bytes | None, int]:
        deadline = time.monotonic() + timeout
        with self._frame_condition:
            while (
                not self._stop_event.is_set()
                and self._latest_frame_seq == last_sequence
            ):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._frame_condition.wait(remaining)
            return self._latest_jpeg, self._latest_frame_seq

    def send_command(self, command: str, timeout: float) -> dict:
        if not self.is_connected():
            raise ConnectionError(f"{self.data_port} is not connected")
        with self._command_lock:
            with self._result_lock:
                self._last_result = None
            self._result_event.clear()
            self._write_line(command)
            if not self._result_event.wait(timeout):
                raise TimeoutError(f"Timed out waiting for {command} response")
            with self._result_lock:
                if self._last_result is None:
                    raise RuntimeError("Serial command returned no result")
                return dict(self._last_result)

    def is_connected(self) -> bool:
        with self._data_lock:
            return self._data_serial is not None and self._data_connected

    def _write_line(self, command: str) -> None:
        payload = (command + "\n").encode("ascii")
        with self._data_lock:
            port = self._data_serial
            if port is None:
                raise ConnectionError(f"{self.data_port} is not connected")
            try:
                port.write(payload)
                port.flush()
            except (serial.SerialException, serial.SerialTimeoutException) as exc:
                raise ConnectionError(f"{self.data_port} write failed: {exc}") from exc

    @staticmethod
    def _open_serial(port_name: str, baud: int, timeout: float) -> serial.Serial:
        port = serial.Serial()
        port.port = port_name
        port.baudrate = baud
        port.timeout = timeout
        port.write_timeout = 2
        port.dtr = False
        port.rts = False
        port.open()
        return port

    def _data_loop(self) -> None:
        last_error = ""
        while not self._stop_event.is_set():
            port: serial.Serial | None = None
            self.data_port = resolve_port(self._configured_data_port, DATA_VID, DATA_PORT_FALLBACK)
            try:
                port = self._open_serial(self.data_port, self.data_baud, 0.1)
                try:
                    port.reset_input_buffer()
                except (serial.SerialException, OSError):
                    pass
                self._rx_buffer.clear()
                with self._data_lock:
                    self._data_serial = port
                    self._data_connected = True
                self.add_log(
                    f"{self.data_port} JPEG data connected; sending STREAM_ON"
                )
                self._write_line("STREAM_ON")

                while not self._stop_event.is_set():
                    raw = port.read(max(1, port.in_waiting))
                    if raw:
                        self._process_serial_data(raw)
            except (serial.SerialException, ConnectionError, OSError) as exc:
                message = str(exc)
                if message != last_error and not self._stop_event.is_set():
                    self.add_log(f"{self.data_port} data connection failed: {message}")
                    last_error = message
            finally:
                with self._data_lock:
                    self._data_connected = False
                    if self._data_serial is port:
                        self._data_serial = None
                if port is not None:
                    try:
                        port.close()
                    except (serial.SerialException, OSError):
                        pass
            if not self._stop_event.is_set():
                self._stop_event.wait(1.5)

    def _log_loop(self) -> None:
        while not self._stop_event.is_set():
            port: serial.Serial | None = None
            self.log_port = resolve_port(self._configured_log_port, LOG_VID, LOG_PORT_FALLBACK)
            try:
                port = self._open_serial(self.log_port, self.log_baud, 0.2)
                try:
                    port.reset_input_buffer()
                except (serial.SerialException, OSError):
                    pass
                self._log_rx_buffer.clear()
                with self._log_serial_lock:
                    self._log_serial = port
                    self._log_connected = True
                self.add_log(f"{self.log_port} ESP_LOG console connected at {self.log_baud} baud")

                while not self._stop_event.is_set():
                    raw = port.read(max(1, port.in_waiting))
                    if raw:
                        self._process_log_data(raw)
            except (serial.SerialException, OSError):
                pass
            finally:
                with self._log_serial_lock:
                    self._log_connected = False
                    if self._log_serial is port:
                        self._log_serial = None
                if port is not None:
                    try:
                        port.close()
                    except (serial.SerialException, OSError):
                        pass
            if not self._stop_event.is_set():
                self._stop_event.wait(1.5)

    def _process_log_data(self, data: bytes) -> None:
        self._log_rx_buffer.extend(data)
        while True:
            newline_pos = self._log_rx_buffer.find(b"\n")
            if newline_pos < 0:
                if len(self._log_rx_buffer) > 16384:
                    self._log_rx_buffer.clear()
                break
            raw_line = bytes(self._log_rx_buffer[:newline_pos])
            del self._log_rx_buffer[: newline_pos + 1]
            self.add_log(raw_line.decode("utf-8", errors="replace"))

    def _process_serial_data(self, data: bytes) -> None:
        self._rx_buffer.extend(data)

        while self._rx_buffer:
            magic_pos = self._rx_buffer.find(JPEG_MAGIC)
            if magic_pos < 0:
                newline_pos = self._rx_buffer.find(b"\n")
                if newline_pos < 0:
                    if len(self._rx_buffer) > 16384:
                        self._rx_buffer.clear()
                    break
                raw_line = bytes(self._rx_buffer[:newline_pos])
                del self._rx_buffer[: newline_pos + 1]
                self._handle_text_line(raw_line.decode("utf-8", errors="replace"))
                continue

            if magic_pos > 0:
                prefix = bytes(self._rx_buffer[:magic_pos])
                del self._rx_buffer[:magic_pos]
                for raw_line in prefix.split(b"\n"):
                    self._handle_text_line(raw_line.decode("utf-8", errors="replace"))
                continue

            if len(self._rx_buffer) < JPEG_HEADER_SIZE:
                return

            jpg_len = int.from_bytes(self._rx_buffer[4:JPEG_HEADER_SIZE], "little")
            if not JPEG_MIN_LEN <= jpg_len <= JPEG_MAX_LEN:
                del self._rx_buffer[0]
                continue

            frame_size = JPEG_HEADER_SIZE + jpg_len + len(JPEG_TRAILER)
            if len(self._rx_buffer) < frame_size:
                return

            jpeg_start = JPEG_HEADER_SIZE
            jpeg_end = jpeg_start + jpg_len
            jpeg = bytes(self._rx_buffer[jpeg_start:jpeg_end])
            trailer = bytes(self._rx_buffer[jpeg_end:frame_size])
            if (
                not jpeg.startswith(b"\xff\xd8")
                or not jpeg.endswith(b"\xff\xd9")
                or trailer != JPEG_TRAILER
            ):
                self.add_log("Invalid JPEG frame; resynchronizing")
                del self._rx_buffer[0]
                continue

            del self._rx_buffer[:frame_size]
            self._publish_jpeg(jpeg)

    def _handle_text_line(self, raw_line: str) -> None:
        clean = ANSI_RE.sub("", raw_line).strip()
        if not clean:
            return

        log_begin_pos = clean.find(LOG_BEGIN)
        if log_begin_pos >= 0:
            payload_start = log_begin_pos + len(LOG_BEGIN)
            log_end_pos = clean.find(LOG_END, payload_start)
            if log_end_pos >= 0:
                payload = clean[payload_start:log_end_pos].strip()
                if payload:
                    self.add_log(payload)
                return
            self.add_log(clean)
            return

        begin_pos = clean.find(CMD_BEGIN)
        if begin_pos >= 0:
            payload_start = begin_pos + len(CMD_BEGIN)
            end_pos = clean.find(CMD_END, payload_start)
            if end_pos >= 0:
                payload = clean[payload_start:end_pos].strip()
                try:
                    result = json.loads(payload)
                except json.JSONDecodeError:
                    self.add_log(clean)
                else:
                    self._accept_command_result(result)
                return

        self.add_log(clean)

    def _accept_command_result(self, result: dict) -> None:
        if "streaming" in result:
            self._streaming = bool(result["streaming"])
        if "rf" in result and result.get("ok"):
            self._rf_enabled = bool(result["rf"])
        if result.get("message") != "BLE status":
            self.add_log(
                "Command result: "
                + json.dumps(result, ensure_ascii=False, separators=(",", ":"))
            )
        with self._result_lock:
            self._last_result = result
        self._result_event.set()

    def _publish_jpeg(self, jpeg: bytes) -> None:
        now = time.monotonic()
        width, height = jpeg_dimensions(jpeg)
        with self._frame_condition:
            self._latest_jpeg = jpeg
            self._latest_frame_seq += 1
            self._latest_jpeg_size = len(jpeg)
            self._latest_jpeg_width = width
            self._latest_jpeg_height = height
            self._last_frame_time = now
            self._frame_times.append(now)
            self._frame_condition.notify_all()

    def _current_fps_locked(self) -> float:
        if len(self._frame_times) < 2:
            return 0.0
        elapsed = self._frame_times[-1] - self._frame_times[0]
        if elapsed <= 0:
            return 0.0
        return (len(self._frame_times) - 1) / elapsed


class ViewerServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], bridge: SerialBridge) -> None:
        super().__init__(address, ViewerHandler)
        self.bridge = bridge


class ViewerHandler(BaseHTTPRequestHandler):
    server: ViewerServer

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send_bytes(200, INDEX_HTML.encode("utf-8"), "text/html; charset=utf-8")
        elif path == "/stream":
            self._serve_stream()
        elif path == "/api/logs":
            self._send_json(200, {"lines": self.server.bridge.get_logs()})
        elif path == "/api/status":
            self._send_json(200, self.server.bridge.get_status())
        elif path == "/api/ble_status":
            self._run_command("BLE_STATUS", 2.5)
        else:
            self._send_json(404, {"ok": False, "message": "Not found"})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        commands = {
            "/api/enroll": ("ENROLL", 15.0),
            "/api/clear": ("CLEAR", 10.0),
            "/api/rf_off": ("RF_OFF", 15.0),
            "/api/rf_on": ("RF_ON", 15.0),
            "/api/ble_pair": ("BLE_PAIR", 5.0),
            "/api/ble_clear": ("BLE_CLEAR", 5.0),
            "/api/servo_test": ("SERVO_TEST", 5.0),
            "/api/web_pwd_reset": ("WEB_PWD_RESET", 5.0),
        }
        if path == "/api/ble_rssi":
            value = parse_qs(urlparse(self.path).query).get("v", [""])[0]
            try:
                threshold = int(value)
            except ValueError:
                self._send_json(400, {"ok": False, "message": "v must be an integer"})
                return
            if threshold < -85 or threshold > -35:
                self._send_json(
                    400, {"ok": False, "message": "threshold must be -85..-35 dBm"}
                )
                return
            self._run_command(f"BLE_RSSI {threshold}", 4.0)
            return

        if path == "/api/servo_angle":
            value = parse_qs(urlparse(self.path).query).get("a", [""])[0]
            try:
                angle = int(value)
            except ValueError:
                self._send_json(400, {"ok": False, "message": "a must be an integer"})
                return
            if angle < 60 or angle > 270:
                self._send_json(
                    400, {"ok": False, "message": "angle must be 60..270"}
                )
                return
            self._run_command(f"SERVO_ANGLE {angle}", 4.0)
            return

        command_info = commands.get(path)
        if command_info is None:
            self._send_json(404, {"ok": False, "message": "Not found"})
            return

        command, timeout = command_info
        self._run_command(command, timeout)

    def _run_command(self, command: str, timeout: float) -> None:
        try:
            result = self.server.bridge.send_command(command, timeout)
        except ConnectionError as exc:
            self._send_json(503, {"ok": False, "message": str(exc)})
        except TimeoutError as exc:
            self._send_json(504, {"ok": False, "message": str(exc)})
        except Exception as exc:
            self._send_json(500, {"ok": False, "message": str(exc)})
        else:
            self._send_json(200 if result.get("ok") else 409, result)

    def _serve_stream(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()

        last_sequence = -1
        try:
            while True:
                jpeg, sequence = self.server.bridge.wait_for_frame(last_sequence, 2.0)
                if jpeg is None or sequence == last_sequence:
                    continue
                last_sequence = sequence
                header = (
                    b"--frame\r\n"
                    b"Content-Type: image/jpeg\r\n"
                    + f"Content-Length: {len(jpeg)}\r\n\r\n".encode("ascii")
                )
                self.wfile.write(header)
                self.wfile.write(jpeg)
                self.wfile.write(b"\r\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            self.close_connection = True

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_bytes(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, format: str, *args: object) -> None:
        path = self.path.split("?", 1)[0]
        if path in {
            "/stream",
            "/api/logs",
            "/api/status",
            "/api/ble_status",
            "/api/servo_angle",
            "/api/servo_test",
        }:
            return
        super().log_message(format, *args)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="ESP32-S3 dual-port USB camera viewer")
    parser.add_argument(
        "--data-port",
        "--serial-port",
        dest="data_port",
        default=None,
        help="USB Serial/JTAG port (auto-detects VID 303A, fallback COM5)",
    )
    parser.add_argument(
        "--log-port",
        default=None,
        help="CH340 UART port (auto-detects VID 1A86, fallback COM6)",
    )
    parser.add_argument("--baud", dest="data_baud", type=int, default=DATA_BAUD)
    parser.add_argument("--log-baud", type=int, default=LOG_BAUD)
    parser.add_argument("--http-port", type=int, default=HTTP_PORT)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    bridge = SerialBridge(
        args.data_port,
        args.data_baud,
        args.log_port,
        args.log_baud,
    )
    server = ViewerServer((HTTP_HOST, args.http_port), bridge)
    bridge.start()
    print(
        f"Camera viewer: http://{HTTP_HOST}:{args.http_port}/ ({bridge.port_summary()})",
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        bridge.stop()


if __name__ == "__main__":
    main()
