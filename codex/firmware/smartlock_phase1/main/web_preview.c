#include "web_preview.h"

#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ble_ibeacon_scan.h"
#include "camera_ctrl.h"
#include "esp_event.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "esp_wifi_default.h"
#include "face_hook.h"
#include "face_recog.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "nvs.h"
#include "sdkconfig.h"
#include "servo_ctrl.h"
#include "web_auth.h"

static const char *TAG = "web_preview";

#define CAPTURE_JPEG_QUALITY 30
#define STREAM_JPEG_QUALITY  28
#define WEB_BODY_MAX         512
#define WEB_COOKIE_MAX       256
#define WEB_PASSWORD_MAX     63
#define WIFI_CFG_NAMESPACE   "wifi_cfg"
#define WIFI_CFG_SSID_KEY    "sta_ssid"
#define WIFI_CFG_PASS_KEY    "sta_pass"
#define WIFI_SSID_MAX        32
#define WIFI_PASS_MAX        63
#define WIFI_AP_FALLBACK_US  (20LL * 1000 * 1000)
#define WIFI_STA_RETRY_US    (5LL * 1000 * 1000)

static const char DEFAULT_AP_PASSWORD[] = "12345678";

static httpd_handle_t s_http_server;
static httpd_handle_t s_stream_server;
static bool s_started;
static int s_ap_client_count;
static volatile bool s_stream_active;
static portMUX_TYPE s_ap_client_lock = portMUX_INITIALIZER_UNLOCKED;
static portMUX_TYPE s_wifi_state_lock = portMUX_INITIALIZER_UNLOCKED;
static char s_ap_password[64];
static char s_sta_ssid[WIFI_SSID_MAX + 1];
static char s_sta_password[WIFI_PASS_MAX + 1];
static bool s_wifi_initialized;
static bool s_sta_credentials_configured;
static bool s_sta_connected;
static esp_timer_handle_t s_ap_fallback_timer;
static esp_timer_handle_t s_sta_retry_timer;

static const char LOGIN_HTML[] =
    "<!doctype html>"
    "<html lang=\"zh-CN\"><head>"
    "<meta charset=\"utf-8\">"
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\">"
    "<meta name=\"theme-color\" content=\"#17332e\">"
    "<title>ESP32 智能门锁后台登录</title>"
    "<style>"
    ":root{--ink:#172521;--muted:#687772;--line:#d5dfda;--paper:#edf3f0;"
    "--panel:#fff;--accent:#08766d;--accent-dark:#075d57;--danger:#a13e37}"
    "*{box-sizing:border-box}"
    "body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px 16px;"
    "color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,\"Segoe UI\","
    "\"Microsoft YaHei\",sans-serif;background:linear-gradient(150deg,#dce9e4,#f5f7f5 58%,#e8efec)}"
    ".login{width:min(100%,390px);background:var(--panel);border:1px solid var(--line);"
    "border-radius:8px;padding:28px 24px;box-shadow:0 18px 48px rgba(25,55,47,.14)}"
    ".brand{display:flex;align-items:center;gap:11px;margin-bottom:24px}"
    ".mark{width:9px;height:31px;border-radius:3px;background:#df8c43;flex:none}"
    "h1{font-size:21px;line-height:1.35;margin:0;font-weight:700;letter-spacing:0}"
    "label{display:block;margin:15px 0 7px;color:#40534d;font-size:13px;font-weight:650}"
    "input{width:100%;min-height:48px;border:1px solid #bdcbc5;border-radius:7px;"
    "padding:11px 13px;background:#fbfdfc;color:var(--ink);font:inherit;font-size:16px}"
    "input:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px rgba(8,118,109,.12)}"
    "button{width:100%;min-height:49px;margin-top:20px;border:1px solid var(--accent);"
    "border-radius:7px;background:var(--accent);color:#fff;font:inherit;font-size:15px;"
    "font-weight:700;cursor:pointer}"
    "button:hover:not(:disabled){background:var(--accent-dark);border-color:var(--accent-dark)}"
    "button:disabled{opacity:.6;cursor:wait}"
    ".error{min-height:22px;margin:13px 0 0;color:var(--danger);font-size:13px;line-height:1.5}"
    ".hint{margin:12px 0 0;color:var(--muted);font-size:12px;line-height:1.6}"
    "</style></head><body>"
    "<main class=\"login\">"
    "<div class=\"brand\"><span class=\"mark\"></span><h1>ESP32 智能门锁后台登录</h1></div>"
    "<form id=\"loginForm\">"
    "<label for=\"user\">用户名</label>"
    "<input id=\"user\" name=\"user\" value=\"admin\" autocomplete=\"username\" required>"
    "<label for=\"pass\">密码</label>"
    "<input id=\"pass\" name=\"pass\" type=\"password\" autocomplete=\"current-password\" required>"
    "<button id=\"submit\" type=\"submit\">登录</button>"
    "<p class=\"error\" id=\"error\" role=\"alert\"></p>"
    "<p class=\"hint\">仅允许受信任的局域网设备访问。</p>"
    "</form></main>"
    "<script>"
    "const form=document.getElementById('loginForm'),submit=document.getElementById('submit'),"
    "error=document.getElementById('error');"
    "form.addEventListener('submit',async event=>{event.preventDefault();submit.disabled=true;"
    "error.textContent='';"
    "try{const response=await fetch('/api/login',{method:'POST',cache:'no-store',"
    "headers:{'Content-Type':'application/x-www-form-urlencoded'},"
    "body:new URLSearchParams(new FormData(form))});"
    "let data={};try{data=await response.json()}catch(_){}"
    "if(response.ok&&data.ok){location.replace('/');return}"
    "error.textContent=data.message||(response.status===429?"
    "'登录失败次数过多，请稍后重试':'用户名或密码错误')}"
    "catch(_){error.textContent='无法连接后台，请检查网络'}"
    "finally{submit.disabled=false}});"
    "</script></body></html>";

static const char INDEX_HTML[] =
    "<!doctype html>"
    "<html lang=\"zh-CN\"><head>"
    "<meta charset=\"utf-8\">"
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\">"
    "<meta name=\"theme-color\" content=\"#17332e\">"
    "<title>ESP32 智能门锁后台</title>"
    "<style>"
    ":root{--ink:#172521;--muted:#687772;--paper:#eef3f1;--panel:#fff;"
    "--line:#d3ddd8;--accent:#08766d;--accent-dark:#075d57;--warm:#c86d25;"
    "--danger:#a13e37;--ok:#18745c}"
    "*{box-sizing:border-box}"
    "html{background:var(--paper)}"
    "body{margin:0;color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,\"Segoe UI\","
    "\"Microsoft YaHei\",sans-serif;background:#eef3f1}"
    "header{background:#17332e;color:#fff}"
    ".header-inner{max-width:900px;margin:0 auto;padding:17px 20px;display:flex;"
    "align-items:center;justify-content:space-between;gap:14px}"
    ".brand{display:flex;align-items:center;gap:10px;min-width:0}"
    ".mark{width:9px;height:28px;border-radius:3px;background:#e69a54;flex:none}"
    "h1{font-size:19px;line-height:1.2;margin:0;font-weight:700;letter-spacing:0}"
    ".header-state{font-size:13px;color:#c5d8d1;white-space:nowrap}"
    "main{max-width:900px;margin:0 auto;padding:18px 16px 46px}"
    ".viewer{position:relative;overflow:hidden;border:1px solid #263c36;border-radius:8px;"
    "background:#091512;box-shadow:0 12px 28px rgba(15,40,33,.15)}"
    ".camera{display:block;width:100%;aspect-ratio:4/3;object-fit:contain;background:#091512}"
    ".view-meta{position:absolute;left:12px;right:12px;bottom:10px;display:flex;"
    "justify-content:space-between;gap:12px;color:#edf7f3;font-size:12px;text-shadow:0 1px 4px #000}"
    ".live-dot{display:inline-block;width:7px;height:7px;border-radius:50%;"
    "background:#e69a54;margin-right:6px}"
    ".toolbar{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin:12px 0}"
    ".toolbar button{min-height:39px;font-size:12px;line-height:1.2;white-space:normal}"
    ".toolbar button.active{border-color:var(--accent);background:#dcece7;color:var(--accent-dark)}"
    ".metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:9px}"
    ".metric,.panel{background:var(--panel);border:1px solid var(--line);border-radius:8px}"
    ".metric{padding:12px 13px;min-width:0}"
    ".metric span{display:block;margin-bottom:7px;color:var(--muted);font-size:12px}"
    ".metric strong{display:block;color:#53645e;font-size:17px;line-height:1.2;white-space:nowrap}"
    ".metric strong.ok{color:var(--ok)}.metric strong.warn{color:var(--danger)}"
    ".grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:12px}"
    ".panel{padding:14px;min-width:0}"
    ".panel h2{margin:0 0 12px;font-size:15px;line-height:1.25;font-weight:700}"
    ".actions{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}"
    ".servo-value{display:flex;align-items:center;justify-content:space-between;gap:12px;"
    "margin-bottom:10px;color:var(--muted);font-size:13px}"
    ".servo-value strong{color:var(--accent-dark);font-size:21px;font-variant-numeric:tabular-nums}"
    ".servo-actions{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:7px}"
    ".servo-actions button{min-height:42px;padding:7px 5px;font-size:12px;line-height:1.2}"
    ".servo-actions button.active{border-color:var(--accent);background:#dcece7;color:var(--accent-dark)}"
    ".security{margin-top:12px}"
    ".security-form{display:grid;grid-template-columns:1fr 1fr auto auto;gap:9px;align-items:end}"
    ".field label{display:block;margin-bottom:6px;color:var(--muted);font-size:12px}"
    ".field input{width:100%;min-height:44px;border:1px solid #bdcbc5;border-radius:7px;"
    "padding:9px 11px;background:#fbfdfc;color:var(--ink);font:inherit;font-size:14px}"
    ".field input:focus{outline:none;border-color:var(--accent);"
    "box-shadow:0 0 0 3px rgba(8,118,109,.12)}"
    "button{appearance:none;min-height:42px;border:1px solid #bdcbc5;border-radius:7px;"
    "padding:9px 12px;background:#fff;color:var(--ink);font:inherit;font-size:13px;"
    "font-weight:650;cursor:pointer}"
    "button:hover:not(:disabled){border-color:#8da9a0;background:#f8fbfa}"
    "button:disabled{opacity:.55;cursor:wait}"
    "button.primary{border-color:var(--accent);background:var(--accent);color:#fff}"
    "button.primary:hover:not(:disabled){border-color:var(--accent-dark);background:var(--accent-dark)}"
    "button.warm{border-color:#e7b38f;color:#994817}"
    "button.danger{border-color:#dfb1ad;color:var(--danger)}"
    ".snapshot{margin-top:12px;overflow:hidden}"
    ".snapshot-head{display:flex;align-items:center;justify-content:space-between;"
    "padding:10px 12px;border-bottom:1px solid var(--line);font-size:13px;font-weight:650}"
    ".snapshot img{display:block;width:100%;max-height:70vh;object-fit:contain;background:#091512}"
    ".link-button{min-height:30px;border:0;background:transparent;color:var(--muted);padding:3px 7px}"
    ".toast{position:fixed;left:50%;bottom:max(22px,env(safe-area-inset-bottom));"
    "transform:translate(-50%,18px);max-width:calc(100% - 32px);padding:11px 16px;"
    "border-radius:7px;background:#17332e;color:#fff;font-size:14px;"
    "box-shadow:0 8px 22px rgba(0,0,0,.22);opacity:0;pointer-events:none;"
    "transition:opacity .2s,transform .2s}"
    ".toast.show{opacity:1;transform:translate(-50%,0)}"
    ".toast.error{background:#87372f}"
    "@media(max-width:680px){"
    ".grid{grid-template-columns:1fr}.security-form{grid-template-columns:1fr 1fr}"
    ".security-form button{width:100%}"
    "}"
    "@media(max-width:520px){"
    ".header-inner{padding:14px 15px}.brand h1{font-size:17px}main{padding:12px 10px 34px}"
    ".metrics{grid-template-columns:1fr}.toolbar{grid-template-columns:1fr 1fr}"
    ".actions{grid-template-columns:1fr}.servo-actions{grid-template-columns:1fr 1fr}"
    ".security-form{grid-template-columns:1fr}"
    "}"
    "</style></head><body>"
    "<header><div class=\"header-inner\"><div class=\"brand\"><span class=\"mark\"></span>"
    "<h1>ESP32 智能门锁后台</h1></div><span class=\"header-state\" id=\"mode\">模式 --</span>"
    "</div></header><main>"
    "<section class=\"viewer\"><img class=\"camera\" id=\"live\" alt=\"摄像头实时画面\">"
    "<div class=\"view-meta\"><span><i class=\"live-dot\"></i>实时画面</span>"
    "<span id=\"cameraState\">连接中</span></div></section>"
    "<section class=\"toolbar\" aria-label=\"摄像头画面预设\">"
    "<button class=\"active\" data-preset=\"0\">抗横纹 默认</button>"
    "<button data-preset=\"1\">极慢抗干扰</button>"
    "<button data-preset=\"2\">夜间提亮 16X</button>"
    "<button data-preset=\"3\">较快帧率</button></section>"
    "<section class=\"toolbar\" style=\"grid-template-columns:1fr;margin-top:0\">"
    "<button id=\"camFlip\">画面翻转 180°：读取中</button></section>"
    "<section class=\"metrics\">"
    "<div class=\"metric\"><span>BLE iBeacon</span><strong id=\"ble\">--</strong></div>"
    "<div class=\"metric\"><span>人脸验证</span><strong id=\"face\">--</strong></div>"
    "<div class=\"metric\"><span>已录入人脸</span><strong id=\"enrolled\">--</strong></div>"
    "</section>"
    "<div class=\"panel\" style=\"margin-top:9px;padding:10px 13px;font-size:13px\">"
    "识别诊断：<b id=\"faceDiag\">--</b></div>"
    "<div class=\"grid\">"
    "<section class=\"panel\"><h2>门锁操作</h2><div class=\"actions\">"
    "<button class=\"primary\" id=\"capture\">刷新抓拍</button>"
    "<button class=\"warm\" id=\"verify\">模拟人脸通过</button>"
    "<button id=\"enroll\">人脸录入</button>"
    "<button class=\"danger\" id=\"clear\">清空人脸</button>"
    "</div></section>"
    "<section class=\"panel\"><h2>舵机角度（30&deg;~270&deg; 精调）</h2>"
    "<div class=\"servo-value\"><span>当前开锁角度</span>"
    "<strong><span id=\"servoAngle\">--</span>&deg;</strong></div>"
    "<div style=\"display:flex;align-items:center;gap:8px;margin-bottom:10px\">"
    "<input id=\"servoRange\" type=\"range\" min=\"30\" max=\"270\" step=\"5\" value=\"120\" "
    "style=\"flex:1;accent-color:var(--accent)\">"
    "<button class=\"primary\" id=\"servoSave\" style=\"min-height:36px;padding:6px 12px\">保存</button></div>"
    "<div class=\"servo-actions\" style=\"margin-bottom:8px\">"
    "<button data-servo-angle=\"80\">80&deg;</button>"
    "<button data-servo-angle=\"100\">100&deg;</button>"
    "<button data-servo-angle=\"120\">120&deg;</button>"
    "<button data-servo-angle=\"140\">140&deg;</button></div>"
    "<div class=\"servo-actions\">"
    "<button data-servo-angle=\"160\">160&deg;</button>"
    "<button data-servo-angle=\"180\">180&deg;</button>"
    "<button data-servo-angle=\"200\">200&deg;</button>"
    "<button class=\"warm\" id=\"servoTest\">测试舵机</button>"
    "</div></section></div>"
    "<section class=\"panel security\"><h2>蓝牙近场配对（手机免插电脑）</h2>"
    "<div class=\"servo-value\"><span>已绑定手机 <strong id=\"bleBonded\">--</strong> 台 · "
    "状态：<b id=\"blePairState\">未开启</b></span>"
    "<strong><span id=\"bleRssiThr\">--</span> dBm</strong></div>"
    "<div class=\"actions\" style=\"margin-bottom:10px\">"
    "<button class=\"primary\" id=\"blePair\">开启蓝牙配对 (120秒)</button>"
    "<button class=\"danger\" id=\"bleClear\">清空已绑设备</button></div>"
    "<div class=\"servo-actions\" style=\"margin-bottom:8px\">"
    "<button data-ble-rssi=\"-50\">-50 贴门</button>"
    "<button data-ble-rssi=\"-55\">-55 近距</button>"
    "<button data-ble-rssi=\"-60\">-60 适中</button>"
    "<button data-ble-rssi=\"-65\">-65 隔门1</button></div>"
    "<div class=\"servo-actions\">"
    "<button data-ble-rssi=\"-70\">-70 隔门2</button>"
    "<button data-ble-rssi=\"-75\">-75 厚门</button>"
    "<button data-ble-rssi=\"-80\">-80 极远</button>"
    "<button data-ble-rssi=\"-85\">-85 最大</button></div></section>"
    "<section class=\"panel security\"><h2>门锁家用 Wi-Fi 配置</h2>"
    "<form class=\"security-form\" id=\"wifiForm\">"
    "<div class=\"field\"><label for=\"staSsid\">2.4GHz Wi-Fi 名称</label>"
    "<input id=\"staSsid\" name=\"ssid\" maxlength=\"32\" required></div>"
    "<div class=\"field\"><label for=\"staPass\">Wi-Fi 密码</label>"
    "<input id=\"staPass\" name=\"pass\" type=\"password\" minlength=\"8\" maxlength=\"63\" required></div>"
    "<button class=\"primary\" id=\"saveWifi\" type=\"submit\">保存并重连</button>"
    "</form></section>"
    "<section class=\"panel security\"><h2>后台安全设置</h2>"
    "<form class=\"security-form\" id=\"passwordForm\">"
    "<div class=\"field\"><label for=\"oldPass\">原密码</label>"
    "<input id=\"oldPass\" name=\"old_pass\" type=\"password\" "
    "autocomplete=\"current-password\" required></div>"
    "<div class=\"field\"><label for=\"newPass\">新密码</label>"
    "<input id=\"newPass\" name=\"new_pass\" type=\"password\" minlength=\"6\" maxlength=\"63\" "
    "autocomplete=\"new-password\" required></div>"
    "<button class=\"primary\" id=\"changePassword\" type=\"submit\">修改密码</button>"
    "<button class=\"danger\" id=\"logout\" type=\"button\">退出登录</button>"
    "</form></section>"
    "<section class=\"panel snapshot\" id=\"snapshotPanel\" hidden>"
    "<div class=\"snapshot-head\"><span>最近抓拍</span>"
    "<button class=\"link-button\" id=\"closeSnapshot\">关闭</button></div>"
    "<img id=\"snapshot\" alt=\"最近一次抓拍\"></section>"
    "<div class=\"toast\" id=\"toast\" role=\"status\" aria-live=\"polite\"></div>"
    "</main><script>"
    "const $=id=>document.getElementById(id);"
    "let toastTimer=0,snapshotUrl='',frameTimer=0,frameRequest=0,previewPaused=false;"
    "function toast(message,error=false){const el=$('toast');el.textContent=message;"
    "el.className='toast show'+(error?' error':'');clearTimeout(toastTimer);"
    "toastTimer=setTimeout(()=>el.className='toast',2800)}"
    "function authRedirect(response){if(response.status===401){"
    "location.replace('/login');throw new Error('未登录或会话已过期')}return response}"
    "function setState(id,ok,yes,no){const el=$(id);el.textContent=ok?yes:no;"
    "el.className=ok?'ok':'warn'}"
    "async function requestJson(url,options={}){const response=authRedirect(await fetch(url,"
    "{cache:'no-store',...options}));let data={};try{data=await response.json()}catch(_){}"
    "return {response,data}}"
    "async function refreshStatus(){try{const {response,data}=await requestJson('/status');"
    "if(!response.ok)throw new Error('status');setState('ble',data.ble_ok,'已匹配','未匹配');"
    "setState('face',data.face_ok,'已通过','未通过');$('enrolled').textContent=String(data.enrolled);"
    "if(typeof data.face_faces==='number'){let t;if(data.face_age<0)t='尚未识别';"
    "else if(data.face_faces===0)t='未检测到人脸（太暗/太远/角度偏）';"
    "else if(data.face_score<0)t='检测到人脸，无相似度';"
    "else t='检测到人脸，相似度 '+(data.face_score/100).toFixed(2)+"
    "' / 阈值 '+(data.face_thr/100).toFixed(2)+(data.face_score>=data.face_thr?' ✔ 匹配':' ✘ 不匹配');"
    "if(data.face_age>=0)t+='（'+Math.round(data.face_age/1000)+'秒前）';$('faceDiag').textContent=t}"
    "$('mode').textContent='模式 '+(data.mode||'--');"
    "const angle=Number(data.servo_angle);$('servoAngle').textContent=String(angle);"
    "if($('servoRange')&&document.activeElement!==$('servoRange'))$('servoRange').value=String(angle);"
    "document.querySelectorAll('[data-servo-angle]').forEach(item=>item.classList.toggle("
    "'active',Number(item.dataset.servoAngle)===angle));"
    "if(typeof data.ble_bonded==='number')$('bleBonded').textContent=String(data.ble_bonded);"
    "$('blePairState').textContent=data.ble_pairing?'配对广播中（去手机设置-蓝牙连接）':'未开启';"
    "const rssi=Number(data.ble_rssi_thr);if(!Number.isNaN(rssi)){$('bleRssiThr').textContent=String(rssi);"
    "document.querySelectorAll('[data-ble-rssi]').forEach(item=>item.classList.toggle("
    "'active',Number(item.dataset.bleRssi)===rssi))}"
    "if(typeof data.cam_flip180==='boolean'){const fb=$('camFlip');"
    "fb.dataset.flip=data.cam_flip180?'1':'0';"
    "fb.textContent=data.cam_flip180?'画面翻转 180°：已开启（倒装模式）':'画面翻转 180°：未开启（正装模式）';"
    "fb.classList.toggle('active',data.cam_flip180)}}catch(_){"
    "setState('ble',false,'已匹配','离线');setState('face',false,'已通过','离线')}}"
    "function nextFrame(){if(previewPaused)return;const request=++frameRequest,image=$('live');"
    "image.onload=()=>{if(request!==frameRequest)return;$('cameraState').textContent='实时'};"
    "image.onerror=()=>{if(request!==frameRequest)return;"
    "$('cameraState').textContent='重连中';frameTimer=setTimeout(nextFrame,1500)};"
    "image.src=location.protocol+'//'+location.hostname+':81/stream?t='+Date.now();"
    "setTimeout(()=>{if(request===frameRequest&&image.naturalWidth>0)"
    "$('cameraState').textContent='实时'},2000)}"
    "function pausePreview(paused){previewPaused=paused;clearTimeout(frameTimer);"
    "if(paused){frameRequest++;$('live').removeAttribute('src')}else nextFrame()}"
    "async function capture(){pausePreview(true);const button=$('capture');button.disabled=true;"
    "$('cameraState').textContent='抓拍中';try{const response=authRedirect(await fetch("
    "'/capture?t='+Date.now(),{cache:'no-store'}));if(!response.ok)throw new Error('capture');"
    "const blob=await response.blob();if(snapshotUrl)URL.revokeObjectURL(snapshotUrl);"
    "snapshotUrl=URL.createObjectURL(blob);$('snapshot').src=snapshotUrl;"
    "$('snapshotPanel').hidden=false;$('cameraState').textContent='实时';"
    "toast('抓拍已更新')}catch(error){$('cameraState').textContent='抓拍失败';"
    "toast(error.message||'抓拍失败，请检查摄像头连接',true)}"
    "finally{button.disabled=false;pausePreview(false)}}"
    "async function postAction(url,successText){try{const {response,data}=await requestJson("
    "url,{method:'POST'});if(!response.ok||data.ok===false)"
    "throw new Error(data.message||'操作失败');toast(data.message||successText);"
    "await refreshStatus()}catch(error){toast(error.message||'操作失败',true)}}"
    "async function applyTune(button){const buttons=document.querySelectorAll('[data-preset]');"
    "buttons.forEach(item=>item.disabled=true);try{const {response,data}=await requestJson("
    "'/api/cam_tune?p='+button.dataset.preset,{method:'POST'});"
    "if(!response.ok||data.ok===false)throw new Error(data.message||'切换失败');"
    "buttons.forEach(item=>item.classList.toggle('active',item===button));"
    "toast(button.textContent+' 已切换')}catch(error){toast(error.message||'切换失败',true)}"
    "finally{buttons.forEach(item=>item.disabled=false)}}"
    "async function applyServoAngleValue(val){const buttons=document.querySelectorAll('[data-servo-angle],#servoSave');"
    "buttons.forEach(item=>item.disabled=true);try{const {response,data}=await requestJson("
    "'/api/servo_angle?a='+val,{method:'POST'});"
    "if(!response.ok||data.ok===false)throw new Error(data.message||'角度设置失败');"
    "$('servoAngle').textContent=String(data.angle);$('servoRange').value=String(data.angle);"
    "document.querySelectorAll('[data-servo-angle]').forEach(item=>item.classList.toggle("
    "'active',Number(item.dataset.servoAngle)===Number(data.angle)));"
    "toast('角度已设为 '+data.angle+'°')}catch(error){"
    "toast(error.message||'角度设置失败',true)}"
    "finally{buttons.forEach(item=>item.disabled=false)}}"
    "function setServoAngle(button){applyServoAngleValue(button.dataset.servoAngle)}"
    "async function testServo(){const buttons=document.querySelectorAll("
    "'[data-servo-angle],#servoTest');buttons.forEach(item=>item.disabled=true);try{"
    "const {response,data}=await requestJson('/api/servo_test',{method:'POST'});"
    "if(!response.ok||data.ok===false)throw new Error(data.message||'舵机测试失败');"
    "toast('测试已发送')}catch(error){toast(error.message||'舵机测试失败',true)}"
    "finally{buttons.forEach(item=>item.disabled=false)}}"
    "$('capture').addEventListener('click',capture);"
    "$('verify').addEventListener('click',()=>postAction('/api/face_verify','已触发人脸验证'));"
    "$('enroll').addEventListener('click',async()=>{pausePreview(true);"
    "try{await postAction('/api/enroll','录入完成')}finally{pausePreview(false)}});"
    "$('clear').addEventListener('click',()=>postAction('/api/clear_faces','人脸已清空'));"
    "document.querySelectorAll('[data-preset]').forEach(button=>"
    "button.addEventListener('click',()=>applyTune(button)));"
    "document.querySelectorAll('[data-servo-angle]').forEach(button=>"
    "button.addEventListener('click',()=>setServoAngle(button)));"
    "async function setBleRssi(button){const buttons=document.querySelectorAll('[data-ble-rssi]');"
    "buttons.forEach(item=>item.disabled=true);try{const {response,data}=await requestJson("
    "'/api/ble_rssi?r='+button.dataset.bleRssi,{method:'POST'});"
    "if(!response.ok||data.ok===false)throw new Error(data.message||'阈值设置失败');"
    "$('bleRssiThr').textContent=String(data.rssi_thr);"
    "buttons.forEach(item=>item.classList.toggle('active',item===button));"
    "toast('蓝牙近场阈值已设为 '+data.rssi_thr+' dBm')}catch(error){"
    "toast(error.message||'阈值设置失败',true)}"
    "finally{buttons.forEach(item=>item.disabled=false)}}"
    "$('blePair').addEventListener('click',()=>postAction('/api/ble_pair',"
    "'配对广播已开启，请到手机设置→蓝牙连接 ESP32-SmartLock'));"
    "$('bleClear').addEventListener('click',()=>{if(confirm('确定清空所有已绑定手机吗？'))"
    "postAction('/api/ble_clear','已清空所有绑定手机')});"
    "document.querySelectorAll('[data-ble-rssi]').forEach(button=>"
    "button.addEventListener('click',()=>setBleRssi(button)));"
    "$('camFlip').addEventListener('click',async()=>{const fb=$('camFlip');"
    "const next=fb.dataset.flip==='1'?'0':'1';fb.disabled=true;try{"
    "await postAction('/api/cam_flip?f='+next,next==='1'?'已开启画面 180° 翻转':'已关闭画面翻转')"
    "}finally{fb.disabled=false}});"
    "$('servoRange').addEventListener('input',()=>{$('servoAngle').textContent=$('servoRange').value});"
    "$('servoSave').addEventListener('click',()=>applyServoAngleValue($('servoRange').value));"
    "$('servoTest').addEventListener('click',testServo);"
    "$('closeSnapshot').addEventListener('click',()=>{$('snapshotPanel').hidden=true});"
    "$('passwordForm').addEventListener('submit',async event=>{event.preventDefault();"
    "const button=$('changePassword');button.disabled=true;try{const {response,data}="
    "await requestJson('/api/change_password',{method:'POST',"
    "headers:{'Content-Type':'application/x-www-form-urlencoded'},"
    "body:new URLSearchParams({old_pass:$('oldPass').value,new_pass:$('newPass').value})});"
    "if(!response.ok||data.ok===false)throw new Error(data.message||'密码修改失败');"
    "toast(data.message||'密码修改成功，请重新登录');"
    "setTimeout(()=>location.replace('/login'),900)}"
    "catch(error){toast(error.message||'密码修改失败',true)}"
    "finally{button.disabled=false}});"
    "$('wifiForm').addEventListener('submit',async event=>{event.preventDefault();"
    "const button=$('saveWifi');button.disabled=true;try{const {response,data}="
    "await requestJson('/api/wifi_set',{method:'POST',"
    "headers:{'Content-Type':'application/x-www-form-urlencoded'},"
    "body:new URLSearchParams({ssid:$('staSsid').value.trim(),pass:$('staPass').value})});"
    "if(!response.ok||data.ok===false)throw new Error(data.message||'Wi-Fi 设置失败');"
    "toast(data.message||'已保存，门锁正在连接新 Wi-Fi...')}catch(error){"
    "toast(error.message||'Wi-Fi 设置失败',true)}finally{button.disabled=false}});"
    "$('logout').addEventListener('click',async()=>{try{await requestJson('/api/logout',"
    "{method:'POST'})}finally{location.replace('/login')}});"
    "refreshStatus();nextFrame();setInterval(refreshStatus,3000);"
    "</script></body></html>";

static const char UNAUTHORIZED_JSON[] =
    "{\"ok\":false,\"message\":\"未登录或会话已过期\"}";

static esp_err_t send_json(httpd_req_t *req, const char *json, const char *status)
{
    if (status != NULL) {
        httpd_resp_set_status(req, status);
    }
    httpd_resp_set_type(req, "application/json; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    return httpd_resp_sendstr(req, json);
}

static esp_err_t send_unauthorized(httpd_req_t *req)
{
    return send_json(req, UNAUTHORIZED_JSON, "401 Unauthorized");
}

static bool get_cookie_header(httpd_req_t *req, char *buffer, size_t capacity)
{
    size_t length = httpd_req_get_hdr_value_len(req, "Cookie");
    if (length == 0 || length >= capacity) {
        return false;
    }
    return httpd_req_get_hdr_value_str(req, "Cookie", buffer, capacity) == ESP_OK;
}

static bool request_is_authenticated(httpd_req_t *req)
{
    char cookie[WEB_COOKIE_MAX];
    return get_cookie_header(req, cookie, sizeof(cookie)) &&
           web_auth_check_cookie(cookie);
}

static esp_err_t read_request_body(httpd_req_t *req, char *buffer, size_t capacity)
{
    if (req->content_len == 0 || req->content_len >= capacity) {
        return ESP_ERR_INVALID_SIZE;
    }

    size_t received = 0;
    while (received < req->content_len) {
        int result = httpd_req_recv(req, buffer + received,
                                    req->content_len - received);
        if (result == HTTPD_SOCK_ERR_TIMEOUT) {
            continue;
        }
        if (result <= 0) {
            return ESP_FAIL;
        }
        received += (size_t)result;
    }
    buffer[received] = '\0';
    return ESP_OK;
}

static int hex_digit_value(char ch)
{
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return ch - 'a' + 10;
    }
    if (ch >= 'A' && ch <= 'F') {
        return ch - 'A' + 10;
    }
    return -1;
}

static bool url_decode(const char *source, size_t source_len,
                       char *dest, size_t dest_capacity)
{
    size_t out = 0;
    for (size_t i = 0; i < source_len; i++) {
        unsigned char ch = (unsigned char)source[i];
        if (ch == '+') {
            ch = ' ';
        } else if (ch == '%' && i + 2 < source_len) {
            int high = hex_digit_value(source[i + 1]);
            int low = hex_digit_value(source[i + 2]);
            if (high < 0 || low < 0) {
                return false;
            }
            ch = (unsigned char)((high << 4) | low);
            i += 2;
        }
        if (ch == '\0' || out + 1 >= dest_capacity) {
            return false;
        }
        dest[out++] = (char)ch;
    }
    dest[out] = '\0';
    return true;
}

static bool form_get_value(const char *body, const char *key,
                           char *out, size_t out_capacity)
{
    size_t key_len = strlen(key);
    const char *cursor = body;

    while (*cursor != '\0') {
        const char *segment_end = strchr(cursor, '&');
        if (segment_end == NULL) {
            segment_end = cursor + strlen(cursor);
        }
        const char *equals = memchr(cursor, '=', (size_t)(segment_end - cursor));
        if (equals != NULL &&
            (size_t)(equals - cursor) == key_len &&
            memcmp(cursor, key, key_len) == 0) {
            return url_decode(equals + 1, (size_t)(segment_end - equals - 1),
                              out, out_capacity);
        }
        if (*segment_end == '\0') {
            break;
        }
        cursor = segment_end + 1;
    }
    return false;
}

static bool append_utf8(uint32_t codepoint, char *out, size_t capacity, size_t *out_pos)
{
    char encoded[4];
    size_t encoded_len;

    if (codepoint <= 0x7f) {
        encoded[0] = (char)codepoint;
        encoded_len = 1;
    } else if (codepoint <= 0x7ff) {
        encoded[0] = (char)(0xc0 | (codepoint >> 6));
        encoded[1] = (char)(0x80 | (codepoint & 0x3f));
        encoded_len = 2;
    } else if (codepoint <= 0xffff) {
        if (codepoint >= 0xd800 && codepoint <= 0xdfff) {
            return false;
        }
        encoded[0] = (char)(0xe0 | (codepoint >> 12));
        encoded[1] = (char)(0x80 | ((codepoint >> 6) & 0x3f));
        encoded[2] = (char)(0x80 | (codepoint & 0x3f));
        encoded_len = 3;
    } else if (codepoint <= 0x10ffff) {
        encoded[0] = (char)(0xf0 | (codepoint >> 18));
        encoded[1] = (char)(0x80 | ((codepoint >> 12) & 0x3f));
        encoded[2] = (char)(0x80 | ((codepoint >> 6) & 0x3f));
        encoded[3] = (char)(0x80 | (codepoint & 0x3f));
        encoded_len = 4;
    } else {
        return false;
    }

    if (*out_pos + encoded_len + 1 > capacity) {
        return false;
    }
    memcpy(out + *out_pos, encoded, encoded_len);
    *out_pos += encoded_len;
    return true;
}

static bool parse_json_unicode_escape(const char **cursor, uint32_t *codepoint)
{
    const char *p = *cursor;
    uint32_t value = 0;
    for (int i = 0; i < 4; i++) {
        int digit = hex_digit_value(*p++);
        if (digit < 0) {
            return false;
        }
        value = (value << 4) | (uint32_t)digit;
    }

    if (value >= 0xd800 && value <= 0xdbff &&
        p[0] == '\\' && p[1] == 'u') {
        const char *low_start = p + 2;
        uint32_t low = 0;
        bool valid = true;
        for (int i = 0; i < 4; i++) {
            int digit = hex_digit_value(low_start[i]);
            if (digit < 0) {
                valid = false;
                break;
            }
            low = (low << 4) | (uint32_t)digit;
        }
        if (valid && low >= 0xdc00 && low <= 0xdfff) {
            value = 0x10000 + ((value - 0xd800) << 10) + (low - 0xdc00);
            p = low_start + 4;
        }
    }

    *cursor = p;
    *codepoint = value;
    return true;
}

static bool json_get_string(const char *body, const char *key,
                            char *out, size_t out_capacity)
{
    char pattern[32];
    int pattern_len = snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    if (pattern_len <= 0 || (size_t)pattern_len >= sizeof(pattern)) {
        return false;
    }

    const char *cursor = strstr(body, pattern);
    if (cursor == NULL) {
        return false;
    }
    cursor += strlen(pattern);
    while (isspace((unsigned char)*cursor)) {
        cursor++;
    }
    if (*cursor++ != ':') {
        return false;
    }
    while (isspace((unsigned char)*cursor)) {
        cursor++;
    }
    if (*cursor++ != '"') {
        return false;
    }

    size_t out_pos = 0;
    while (*cursor != '\0') {
        unsigned char ch = (unsigned char)*cursor++;
        if (ch == '"') {
            out[out_pos] = '\0';
            return true;
        }
        if (ch == '\\') {
            ch = (unsigned char)*cursor++;
            switch (ch) {
            case '"':
            case '\\':
            case '/':
                break;
            case 'b':
                ch = '\b';
                break;
            case 'f':
                ch = '\f';
                break;
            case 'n':
                ch = '\n';
                break;
            case 'r':
                ch = '\r';
                break;
            case 't':
                ch = '\t';
                break;
            case 'u': {
                uint32_t codepoint;
                if (!parse_json_unicode_escape(&cursor, &codepoint) ||
                    !append_utf8(codepoint, out, out_capacity, &out_pos)) {
                    return false;
                }
                continue;
            }
            default:
                return false;
            }
        }
        if (ch == '\0' || out_pos + 1 >= out_capacity) {
            return false;
        }
        out[out_pos++] = (char)ch;
    }
    return false;
}

static esp_err_t parse_body_fields(httpd_req_t *req,
                                   const char *first_key, char *first_out,
                                   size_t first_capacity,
                                   const char *second_key, char *second_out,
                                   size_t second_capacity)
{
    char body[WEB_BODY_MAX];
    esp_err_t err = read_request_body(req, body, sizeof(body));
    if (err != ESP_OK) {
        return err;
    }

    size_t content_type_len = httpd_req_get_hdr_value_len(req, "Content-Type");
    char content_type[96] = {0};
    if (content_type_len > 0 && content_type_len < sizeof(content_type)) {
        httpd_req_get_hdr_value_str(req, "Content-Type", content_type, sizeof(content_type));
    }

    const char *first = body;
    while (isspace((unsigned char)*first)) {
        first++;
    }
    bool is_json = strstr(content_type, "application/json") != NULL || *first == '{';
    bool first_found = is_json ?
        json_get_string(body, first_key, first_out, first_capacity) :
        form_get_value(body, first_key, first_out, first_capacity);
    bool second_found = is_json ?
        json_get_string(body, second_key, second_out, second_capacity) :
        form_get_value(body, second_key, second_out, second_capacity);
    return first_found && second_found ? ESP_OK : ESP_ERR_NOT_FOUND;
}

static esp_err_t login_page_handler(httpd_req_t *req)
{
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    return httpd_resp_send(req, LOGIN_HTML, HTTPD_RESP_USE_STRLEN);
}

static esp_err_t login_post_handler(httpd_req_t *req)
{
    char user[65] = {0};
    char pass[WEB_PASSWORD_MAX + 1] = {0};
    if (parse_body_fields(req, "user", user, sizeof(user),
                          "pass", pass, sizeof(pass)) != ESP_OK) {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"用户名或密码不能为空\"}",
                         HTTPD_400);
    }

    char token[WEB_AUTH_TOKEN_SIZE] = {0};
    int lockout_sec = 0;
    if (!web_auth_verify_login(user, pass, token, sizeof(token), &lockout_sec)) {
        if (lockout_sec > 0) {
            char json[160];
            snprintf(json, sizeof(json),
                     "{\"ok\":false,\"message\":\"登录失败次数过多，请在%d秒后重试\","
                     "\"lockout_sec\":%d}",
                     lockout_sec, lockout_sec);
            return send_json(req, json, "429 Too Many Requests");
        }
        return send_json(req,
                         "{\"ok\":false,\"message\":\"用户名或密码错误\"}",
                         "401 Unauthorized");
    }

    char cookie[96];
    snprintf(cookie, sizeof(cookie),
             "sl_sid=%s; Path=/; HttpOnly; SameSite=Strict", token);
    httpd_resp_set_hdr(req, "Set-Cookie", cookie);
    return send_json(req, "{\"ok\":true}", HTTPD_200);
}

static esp_err_t index_handler(httpd_req_t *req)
{
    if (!request_is_authenticated(req)) {
        httpd_resp_set_status(req, "302 Found");
        httpd_resp_set_hdr(req, "Location", "/login");
        httpd_resp_set_hdr(req, "Cache-Control", "no-store");
        return httpd_resp_send(req, NULL, 0);
    }

    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    return httpd_resp_send(req, INDEX_HTML, HTTPD_RESP_USE_STRLEN);
}

static esp_err_t logout_handler(httpd_req_t *req)
{
    char cookie[WEB_COOKIE_MAX];
    if (get_cookie_header(req, cookie, sizeof(cookie))) {
        web_auth_logout(cookie);
    }
    httpd_resp_set_hdr(req, "Set-Cookie", "sl_sid=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict");
    return send_json(req, "{\"ok\":true}", HTTPD_200);
}

static esp_err_t change_password_handler(httpd_req_t *req)
{
    if (!request_is_authenticated(req)) {
        return send_unauthorized(req);
    }

    char old_pass[64] = {0};
    char new_pass[64] = {0};
    if (parse_body_fields(req, "old_pass", old_pass, sizeof(old_pass),
                          "new_pass", new_pass, sizeof(new_pass)) != ESP_OK) {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"原密码和新密码不能为空\"}",
                         HTTPD_400);
    }

    esp_err_t err = web_auth_change_password(old_pass, new_pass);
    if (err != ESP_OK) {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"原密码错误或新密码长度必须为6到63位\"}",
                         HTTPD_400);
    }

    httpd_resp_set_hdr(req, "Set-Cookie", "sl_sid=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict");
    return send_json(req,
                     "{\"ok\":true,\"message\":\"密码修改成功，请重新登录\"}",
                     HTTPD_200);
}

static esp_err_t capture_handler(httpd_req_t *req)
{
    if (!request_is_authenticated(req)) {
        return send_unauthorized(req);
    }

    uint8_t *jpg_buf = NULL;
    size_t jpg_len = 0;
    int64_t t0 = esp_timer_get_time();
    esp_err_t err = camera_ctrl_capture_jpeg(&jpg_buf, &jpg_len, CAPTURE_JPEG_QUALITY);
    int64_t t1 = esp_timer_get_time();
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "/capture jpeg failed: %s (%ld ms)",
                 esp_err_to_name(err), (long)((t1 - t0) / 1000));
        return send_json(req,
                         "{\"ok\":false,\"message\":\"摄像头抓拍失败\"}",
                         HTTPD_500);
    }

    httpd_resp_set_type(req, "image/jpeg");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    err = httpd_resp_send(req, (const char *)jpg_buf, (ssize_t)jpg_len);
    int64_t t2 = esp_timer_get_time();
    free(jpg_buf);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "/capture send failed: len=%u cap=%ldms send=%ldms err=%s",
                 (unsigned)jpg_len, (long)((t1 - t0) / 1000),
                 (long)((t2 - t1) / 1000), esp_err_to_name(err));
    }
    return err;
}

#define STREAM_BOUNDARY "123456789000000000000987654321"
static const char STREAM_CONTENT_TYPE[] =
    "multipart/x-mixed-replace;boundary=" STREAM_BOUNDARY;
static const char STREAM_PART_FMT[] =
    "\r\n--" STREAM_BOUNDARY "\r\nContent-Type: image/jpeg\r\nContent-Length: %u\r\n\r\n";

static esp_err_t stream_handler(httpd_req_t *req)
{
    if (!request_is_authenticated(req)) {
        return send_unauthorized(req);
    }

    int sockfd = httpd_req_to_sockfd(req);
    if (sockfd >= 0) {
        int nodelay = 1;
        setsockopt(sockfd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    }

    esp_err_t err = httpd_resp_set_type(req, STREAM_CONTENT_TYPE);
    if (err != ESP_OK) {
        return err;
    }
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    httpd_resp_set_hdr(req, "Access-Control-Allow-Origin", "*");

    char part_buf[128];
    s_stream_active = true;
    ble_ibeacon_set_enabled(false);
    while (true) {
        portENTER_CRITICAL(&s_ap_client_lock);
        bool has_sta = (s_ap_client_count > 0);
        portEXIT_CRITICAL(&s_ap_client_lock);
        if (!has_sta) {
            break;
        }
        uint8_t *jpg_buf = NULL;
        size_t jpg_len = 0;
        err = camera_ctrl_capture_jpeg(&jpg_buf, &jpg_len, STREAM_JPEG_QUALITY);
        if (err != ESP_OK) {
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }

        int hlen = snprintf(part_buf, sizeof(part_buf), STREAM_PART_FMT, (unsigned)jpg_len);
        err = httpd_resp_send_chunk(req, part_buf, hlen);
        if (err == ESP_OK) {
            err = httpd_resp_send_chunk(req, (const char *)jpg_buf, (ssize_t)jpg_len);
        }
        free(jpg_buf);
        if (err != ESP_OK) {
            break;
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    s_stream_active = false;
    ble_ibeacon_set_enabled(true);

    return err;
}

static esp_err_t status_handler(httpd_req_t *req)
{
    if (!request_is_authenticated(req)) {
        return send_unauthorized(req);
    }

    bool ble_ok = ble_ibeacon_is_valid((uint32_t)CONFIG_SMARTLOCK_BLE_WINDOW_SEC);
    bool face_ok = face_hook_is_verified();
    const char *mode = "dual_verify";

#if CONFIG_SMARTLOCK_BOOT_BYPASS_BLE_TEST
    mode = "phase1_test";
#endif

    char json[384];
    int face_faces = 0, face_score = -1, face_age = -1;
    face_recog_get_last(&face_faces, &face_score, &face_age);
    snprintf(json, sizeof(json),
             "{\"ble_ok\":%s,\"face_ok\":%s,\"enrolled\":%d,\"mode\":\"%s\","
             "\"servo_angle\":%d,\"ble_bonded\":%d,\"ble_pairing\":%s,\"ble_rssi_thr\":%d,"
             "\"cam_flip180\":%s,\"face_faces\":%d,\"face_score\":%d,\"face_age\":%d,"
             "\"face_thr\":%d}",
             ble_ok ? "true" : "false",
             face_ok ? "true" : "false",
             face_recog_enrolled_count(),
             mode,
             servo_ctrl_get_press_angle(),
             ble_ibeacon_get_bonded_count(),
             ble_ibeacon_is_pairing() ? "true" : "false",
             (int)ble_ibeacon_get_rssi_threshold(),
             camera_ctrl_get_flip180() ? "true" : "false",
             face_faces, face_score, face_age, face_recog_threshold_x100());
    return send_json(req, json, HTTPD_200);
}

static esp_err_t face_verify_handler(httpd_req_t *req)
{
    if (!request_is_authenticated(req)) {
        return send_unauthorized(req);
    }
    face_hook_set_verified(true);
    return send_json(req,
                     "{\"ok\":true,\"face_ok\":true,\"message\":\"已触发人脸验证\"}",
                     HTTPD_200);
}

static esp_err_t enroll_handler(httpd_req_t *req)
{
    if (!request_is_authenticated(req)) {
        return send_unauthorized(req);
    }

    char message[128] = {0};
    esp_err_t err = face_recog_enroll_once(message, sizeof(message));
    char json[256];
    snprintf(json, sizeof(json),
             "{\"ok\":%s,\"enrolled\":%d,\"message\":\"%s\"}",
             err == ESP_OK ? "true" : "false",
             face_recog_enrolled_count(),
             message);

    const char *status = HTTPD_200;
    if (err == ESP_ERR_NOT_FOUND) {
        status = HTTPD_404;
    } else if (err != ESP_OK) {
        status = HTTPD_500;
    }
    return send_json(req, json, status);
}

static esp_err_t clear_faces_handler(httpd_req_t *req)
{
    if (!request_is_authenticated(req)) {
        return send_unauthorized(req);
    }

    esp_err_t err = face_recog_clear_all();
    if (err == ESP_OK) {
        face_hook_clear();
    }

    char json[192];
    snprintf(json, sizeof(json),
             "{\"ok\":%s,\"enrolled\":%d,\"message\":\"%s\"}",
             err == ESP_OK ? "true" : "false",
             face_recog_enrolled_count(),
             err == ESP_OK ? "人脸库已清空" : "清空人脸库失败");
    return send_json(req, json, err == ESP_OK ? HTTPD_200 : HTTPD_500);
}

static esp_err_t cam_tune_handler(httpd_req_t *req)
{
    if (!request_is_authenticated(req)) {
        return send_unauthorized(req);
    }

    char query[32];
    char preset_value[8];
    esp_err_t err = httpd_req_get_url_query_str(req, query, sizeof(query));
    if (err != ESP_OK ||
        httpd_query_key_value(query, "p", preset_value, sizeof(preset_value)) != ESP_OK ||
        preset_value[0] < '0' || preset_value[0] > '3' || preset_value[1] != '\0') {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"preset必须为0到3\"}",
                         HTTPD_400);
    }

    int preset = preset_value[0] - '0';
    err = camera_ctrl_apply_preset(preset);
    if (err != ESP_OK) {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"摄像头预设应用失败\"}",
                         HTTPD_500);
    }

    char json[40];
    snprintf(json, sizeof(json), "{\"ok\":true,\"preset\":%d}", preset);
    return send_json(req, json, HTTPD_200);
}

static esp_err_t servo_angle_handler(httpd_req_t *req)
{
    if (!request_is_authenticated(req)) {
        return send_unauthorized(req);
    }

    char query[32];
    char angle_value[12];
    esp_err_t err = httpd_req_get_url_query_str(req, query, sizeof(query));
    if (err != ESP_OK ||
        httpd_query_key_value(query, "a", angle_value, sizeof(angle_value)) != ESP_OK) {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"角度必须为30到270\"}",
                         HTTPD_400);
    }

    char *end = NULL;
    long angle = strtol(angle_value, &end, 10);
    if (end == angle_value || end == NULL || *end != '\0' || angle < 30 || angle > 270) {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"角度必须为30到270\"}",
                         HTTPD_400);
    }

    err = servo_ctrl_set_press_angle((int)angle);
    if (err != ESP_OK) {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"舵机角度保存失败\"}",
                         HTTPD_500);
    }

    char json[48];
    snprintf(json, sizeof(json), "{\"ok\":true,\"angle\":%ld}", angle);
    return send_json(req, json, HTTPD_200);
}

static esp_err_t servo_test_handler(httpd_req_t *req)
{
    if (!request_is_authenticated(req)) {
        return send_unauthorized(req);
    }

    servo_ctrl_request_unlock();
    return send_json(req, "{\"ok\":true}", HTTPD_200);
}

static esp_err_t ble_pair_handler(httpd_req_t *req)
{
    if (!request_is_authenticated(req)) {
        return send_unauthorized(req);
    }

    esp_err_t err = ble_ibeacon_start_pairing(120);
    if (err != ESP_OK) {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"开启蓝牙配对广播失败\"}",
                         HTTPD_500);
    }
    return send_json(req,
                     "{\"ok\":true,\"message\":\"已开启120秒蓝牙配对广播，请去手机设置→蓝牙连接 ESP32-SmartLock\"}",
                     HTTPD_200);
}

static esp_err_t ble_clear_handler(httpd_req_t *req)
{
    if (!request_is_authenticated(req)) {
        return send_unauthorized(req);
    }

    esp_err_t err = ble_ibeacon_clear_bonds();
    if (err != ESP_OK) {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"清空蓝牙绑定失败\"}",
                         HTTPD_500);
    }
    return send_json(req,
                     "{\"ok\":true,\"message\":\"已清空所有蓝牙绑定设备\"}",
                     HTTPD_200);
}

static esp_err_t ble_rssi_handler(httpd_req_t *req)
{
    if (!request_is_authenticated(req)) {
        return send_unauthorized(req);
    }

    char query[32];
    char rssi_value[12];
    esp_err_t err = httpd_req_get_url_query_str(req, query, sizeof(query));
    if (err != ESP_OK ||
        httpd_query_key_value(query, "r", rssi_value, sizeof(rssi_value)) != ESP_OK) {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"阈值必须为-85到-35\"}",
                         HTTPD_400);
    }

    char *end = NULL;
    long rssi = strtol(rssi_value, &end, 10);
    if (end == rssi_value || end == NULL || *end != '\0' || rssi < -85 || rssi > -35) {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"阈值必须为-85到-35\"}",
                         HTTPD_400);
    }

    err = ble_ibeacon_set_rssi_threshold((int8_t)rssi);
    if (err != ESP_OK) {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"保存蓝牙阈值失败\"}",
                         HTTPD_500);
    }

    char json[64];
    snprintf(json, sizeof(json), "{\"ok\":true,\"rssi_thr\":%ld}", rssi);
    return send_json(req, json, HTTPD_200);
}

static esp_err_t cam_flip_handler(httpd_req_t *req)
{
    if (!request_is_authenticated(req)) {
        return send_unauthorized(req);
    }

    char query[32];
    char flip_value[8];
    esp_err_t err = httpd_req_get_url_query_str(req, query, sizeof(query));
    if (err != ESP_OK ||
        httpd_query_key_value(query, "f", flip_value, sizeof(flip_value)) != ESP_OK ||
        (flip_value[0] != '0' && flip_value[0] != '1') || flip_value[1] != '\0') {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"参数必须为0或1\"}",
                         HTTPD_400);
    }

    bool enable = (flip_value[0] == '1');
    err = camera_ctrl_set_flip180(enable);
    if (err != ESP_OK) {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"设置画面翻转失败\"}",
                         HTTPD_500);
    }
    return send_json(req,
                     enable ? "{\"ok\":true,\"cam_flip180\":true,\"message\":\"已开启180°倒装翻正\"}"
                            : "{\"ok\":true,\"cam_flip180\":false,\"message\":\"已切换为正装画面\"}",
                     HTTPD_200);
}

static esp_err_t wifi_set_handler(httpd_req_t *req)
{
    if (!request_is_authenticated(req)) {
        return send_unauthorized(req);
    }

    char ssid[WIFI_SSID_MAX + 1] = {0};
    char pass[WIFI_PASS_MAX + 1] = {0};
    if (parse_body_fields(req, "ssid", ssid, sizeof(ssid),
                          "pass", pass, sizeof(pass)) != ESP_OK) {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"Wi-Fi名称和密码不能为空\"}",
                         HTTPD_400);
    }

    esp_err_t err = web_preview_set_sta_credentials(ssid, pass);
    if (err != ESP_OK) {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"Wi-Fi名称需1-32位且密码需8-63位\"}",
                         HTTPD_400);
    }
    return send_json(req,
                     "{\"ok\":true,\"message\":\"已保存并开始连接家用 Wi-Fi\"}",
                     HTTPD_200);
}

static bool wifi_value_is_configured(const char *value)
{
    return value != NULL && value[0] != '\0' && strcmp(value, "***") != 0;
}

static bool wifi_ssid_is_valid(const char *ssid)
{
    if (ssid == NULL) {
        return false;
    }
    size_t length = strlen(ssid);
    return length >= 1 && length <= WIFI_SSID_MAX;
}

static bool wifi_password_is_valid(const char *password)
{
    if (password == NULL) {
        return false;
    }
    size_t length = strlen(password);
    return length >= 8 && length <= WIFI_PASS_MAX;
}

static void load_wifi_credentials(void)
{
    memset(s_sta_ssid, 0, sizeof(s_sta_ssid));
    memset(s_sta_password, 0, sizeof(s_sta_password));

    const char *config_ssid = CONFIG_SMARTLOCK_WIFI_STA_SSID;
    const char *config_password = CONFIG_SMARTLOCK_WIFI_STA_PASSWORD;
    if (wifi_value_is_configured(config_ssid) && wifi_ssid_is_valid(config_ssid)) {
        memcpy(s_sta_ssid, config_ssid, strlen(config_ssid) + 1);
    }
    if (wifi_value_is_configured(config_password) &&
        wifi_password_is_valid(config_password)) {
        memcpy(s_sta_password, config_password, strlen(config_password) + 1);
    }

    nvs_handle_t nvs;
    esp_err_t err = nvs_open(WIFI_CFG_NAMESPACE, NVS_READONLY, &nvs);
    if (err == ESP_OK) {
        char stored_ssid[WIFI_SSID_MAX + 2] = {0};
        size_t ssid_len = sizeof(stored_ssid);
        err = nvs_get_str(nvs, WIFI_CFG_SSID_KEY, stored_ssid, &ssid_len);
        if (err == ESP_OK && wifi_value_is_configured(stored_ssid) &&
            wifi_ssid_is_valid(stored_ssid)) {
            memcpy(s_sta_ssid, stored_ssid, strlen(stored_ssid) + 1);
        } else if (err == ESP_OK && wifi_value_is_configured(stored_ssid)) {
            ESP_LOGW(TAG, "Ignoring invalid saved STA SSID");
        }

        char stored_password[WIFI_PASS_MAX + 2] = {0};
        size_t password_len = sizeof(stored_password);
        err = nvs_get_str(nvs, WIFI_CFG_PASS_KEY, stored_password, &password_len);
        if (err == ESP_OK && wifi_value_is_configured(stored_password) &&
            wifi_password_is_valid(stored_password)) {
            memcpy(s_sta_password, stored_password, strlen(stored_password) + 1);
        } else if (err == ESP_OK && wifi_value_is_configured(stored_password)) {
            ESP_LOGW(TAG, "Ignoring invalid saved STA password");
        }
        nvs_close(nvs);
    }

    s_sta_credentials_configured =
        wifi_value_is_configured(s_sta_ssid) &&
        wifi_value_is_configured(s_sta_password) &&
        wifi_ssid_is_valid(s_sta_ssid) &&
        wifi_password_is_valid(s_sta_password);
    if (!s_sta_credentials_configured) {
        s_sta_ssid[0] = '\0';
        s_sta_password[0] = '\0';
    }
}

static void fill_ap_config(wifi_config_t *config)
{
    memset(config, 0, sizeof(*config));
    size_t ssid_len = strlen(CONFIG_SMARTLOCK_WIFI_AP_SSID);
    size_t password_len = strlen(s_ap_password);
    memcpy(config->ap.ssid, CONFIG_SMARTLOCK_WIFI_AP_SSID, ssid_len);
    config->ap.ssid_len = (uint8_t)ssid_len;
    memcpy(config->ap.password, s_ap_password, password_len);
    config->ap.channel = 6;
    config->ap.authmode = WIFI_AUTH_WPA2_PSK;
    config->ap.pairwise_cipher = WIFI_CIPHER_TYPE_CCMP;
    config->ap.max_connection = 4;
    config->ap.pmf_cfg.required = false;
    config->ap.pmf_cfg.capable = false;
}

static void fill_sta_config(wifi_config_t *config, const char *ssid,
                            const char *password)
{
    memset(config, 0, sizeof(*config));
    memcpy(config->sta.ssid, ssid, strlen(ssid));
    memcpy(config->sta.password, password, strlen(password));
    config->sta.threshold.authmode = WIFI_AUTH_WPA_WPA2_PSK;
    config->sta.pmf_cfg.capable = false;
    config->sta.pmf_cfg.required = false;
}

static bool wifi_mode_has_sta(wifi_mode_t mode)
{
    return mode == WIFI_MODE_STA || mode == WIFI_MODE_APSTA;
}

static void start_ap_fallback_timer(void)
{
    if (s_ap_fallback_timer == NULL || esp_timer_is_active(s_ap_fallback_timer)) {
        return;
    }
    esp_err_t err = esp_timer_start_once(s_ap_fallback_timer, WIFI_AP_FALLBACK_US);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Failed to start AP fallback timer: %s", esp_err_to_name(err));
    }
}

static void start_sta_retry_timer(void)
{
    if (s_sta_retry_timer == NULL || esp_timer_is_active(s_sta_retry_timer)) {
        return;
    }
    esp_err_t err = esp_timer_start_once(s_sta_retry_timer, WIFI_STA_RETRY_US);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Failed to start STA retry timer: %s", esp_err_to_name(err));
    }
}

static esp_err_t enable_ap_fallback(void)
{
    wifi_mode_t mode;
    esp_err_t err = esp_wifi_get_mode(&mode);
    if (err != ESP_OK) {
        return err;
    }
    if (mode != WIFI_MODE_APSTA) {
        err = esp_wifi_set_mode(WIFI_MODE_APSTA);
        if (err != ESP_OK) {
            return err;
        }
    }

    wifi_config_t ap_config;
    fill_ap_config(&ap_config);
    err = esp_wifi_set_config(WIFI_IF_AP, &ap_config);
    if (err != ESP_OK) {
        return err;
    }
    err = esp_wifi_set_bandwidth(WIFI_IF_AP, WIFI_BW20);
    if (err != ESP_OK) {
        return err;
    }
    ESP_LOGI(TAG, "Emergency SoftAP enabled: SSID=\"%s\" IP=192.168.4.1",
             CONFIG_SMARTLOCK_WIFI_AP_SSID);
    return ESP_OK;
}

static void ap_fallback_timer_cb(void *arg)
{
    (void)arg;
    bool configured;
    bool connected;
    portENTER_CRITICAL(&s_wifi_state_lock);
    configured = s_sta_credentials_configured;
    connected = s_sta_connected;
    portEXIT_CRITICAL(&s_wifi_state_lock);
    if (!configured || connected) {
        return;
    }

    esp_err_t err = enable_ap_fallback();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Emergency SoftAP fallback failed: %s", esp_err_to_name(err));
        start_ap_fallback_timer();
    }
}

static void sta_retry_timer_cb(void *arg)
{
    (void)arg;
    bool configured;
    bool connected;
    portENTER_CRITICAL(&s_wifi_state_lock);
    configured = s_sta_credentials_configured;
    connected = s_sta_connected;
    portEXIT_CRITICAL(&s_wifi_state_lock);
    if (!configured || connected) {
        return;
    }

    wifi_mode_t mode;
    if (esp_wifi_get_mode(&mode) == ESP_OK && wifi_mode_has_sta(mode)) {
        esp_err_t err = esp_wifi_connect();
        if (err != ESP_OK) {
            ESP_LOGD(TAG, "Wi-Fi reconnect attempt: %s", esp_err_to_name(err));
        }
    }
}

static void wifi_event_handler(void *arg, esp_event_base_t event_base,
                               int32_t event_id, void *event_data)
{
    (void)arg;

    if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
        const ip_event_got_ip_t *event = (const ip_event_got_ip_t *)event_data;
        char ssid[sizeof(s_sta_ssid)];

        portENTER_CRITICAL(&s_wifi_state_lock);
        s_sta_connected = true;
        memcpy(ssid, s_sta_ssid, sizeof(ssid));
        portEXIT_CRITICAL(&s_wifi_state_lock);

        if (s_ap_fallback_timer != NULL && esp_timer_is_active(s_ap_fallback_timer)) {
            (void)esp_timer_stop(s_ap_fallback_timer);
        }
        if (s_sta_retry_timer != NULL && esp_timer_is_active(s_sta_retry_timer)) {
            (void)esp_timer_stop(s_sta_retry_timer);
        }

        ESP_LOGI(TAG, "Wi-Fi station connected: SSID=\"%s\" IP=" IPSTR,
                 ssid, IP2STR(&event->ip_info.ip));

        int ap_clients;
        portENTER_CRITICAL(&s_ap_client_lock);
        ap_clients = s_ap_client_count;
        portEXIT_CRITICAL(&s_ap_client_lock);
        wifi_mode_t mode;
        if (ap_clients == 0 && esp_wifi_get_mode(&mode) == ESP_OK &&
            mode == WIFI_MODE_APSTA) {
            esp_err_t err = esp_wifi_set_mode(WIFI_MODE_STA);
            if (err == ESP_OK) {
                ESP_LOGI(TAG, "Station connected; disabling emergency SoftAP");
            } else {
                ESP_LOGW(TAG, "Failed to disable emergency SoftAP: %s",
                         esp_err_to_name(err));
            }
        }
        return;
    }

    if (event_base != WIFI_EVENT) {
        return;
    }

    if (event_id == WIFI_EVENT_AP_START) {
        ESP_LOGI(TAG, "SoftAP started: SSID=\"%s\" IP=192.168.4.1",
                 CONFIG_SMARTLOCK_WIFI_AP_SSID);
    } else if (event_id == WIFI_EVENT_AP_STACONNECTED) {
        const wifi_event_ap_staconnected_t *event =
            (const wifi_event_ap_staconnected_t *)event_data;
        portENTER_CRITICAL(&s_ap_client_lock);
        s_ap_client_count++;
        portEXIT_CRITICAL(&s_ap_client_lock);
        ESP_LOGI(TAG, "SoftAP client connected: " MACSTR, MAC2STR(event->mac));
    } else if (event_id == WIFI_EVENT_AP_STADISCONNECTED) {
        const wifi_event_ap_stadisconnected_t *event =
            (const wifi_event_ap_stadisconnected_t *)event_data;
        portENTER_CRITICAL(&s_ap_client_lock);
        if (s_ap_client_count > 0) {
            s_ap_client_count--;
        }
        portEXIT_CRITICAL(&s_ap_client_lock);
        ESP_LOGI(TAG, "SoftAP client disconnected: " MACSTR, MAC2STR(event->mac));
    } else if (event_id == WIFI_EVENT_AP_STOP) {
        portENTER_CRITICAL(&s_ap_client_lock);
        s_ap_client_count = 0;
        portEXIT_CRITICAL(&s_ap_client_lock);
    } else if (event_id == WIFI_EVENT_STA_DISCONNECTED) {
        const wifi_event_sta_disconnected_t *event =
            (const wifi_event_sta_disconnected_t *)event_data;
        bool configured;
        portENTER_CRITICAL(&s_wifi_state_lock);
        s_sta_connected = false;
        configured = s_sta_credentials_configured;
        portEXIT_CRITICAL(&s_wifi_state_lock);
        if (configured) {
            ESP_LOGW(TAG, "Wi-Fi station disconnected (reason=%d); retrying",
                     event != NULL ? event->reason : -1);
            start_ap_fallback_timer();
            start_sta_retry_timer();
        }
    }
}

bool web_preview_has_client(void)
{
    return s_stream_active;
}

bool web_preview_is_sta_connected(void)
{
    bool connected;
    portENTER_CRITICAL(&s_wifi_state_lock);
    connected = s_sta_connected;
    portEXIT_CRITICAL(&s_wifi_state_lock);
    return connected;
}

void web_preview_get_sta_ssid(char *out, size_t cap)
{
    if (out == NULL || cap == 0) {
        return;
    }
    portENTER_CRITICAL(&s_wifi_state_lock);
    snprintf(out, cap, "%s", s_sta_ssid);
    portEXIT_CRITICAL(&s_wifi_state_lock);
}

esp_err_t web_preview_set_sta_credentials(const char *ssid, const char *password)
{
    if (!wifi_ssid_is_valid(ssid) || !wifi_password_is_valid(password)) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!s_wifi_initialized) {
        return ESP_ERR_INVALID_STATE;
    }

    nvs_handle_t nvs;
    esp_err_t err = nvs_open(WIFI_CFG_NAMESPACE, NVS_READWRITE, &nvs);
    if (err != ESP_OK) {
        return err;
    }
    err = nvs_set_str(nvs, WIFI_CFG_SSID_KEY, ssid);
    if (err == ESP_OK) {
        err = nvs_set_str(nvs, WIFI_CFG_PASS_KEY, password);
    }
    if (err == ESP_OK) {
        err = nvs_commit(nvs);
    }
    nvs_close(nvs);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to persist Wi-Fi credentials: %s", esp_err_to_name(err));
        return err;
    }

    err = esp_wifi_disconnect();
    if (err != ESP_OK && err != ESP_ERR_WIFI_NOT_STARTED) {
        ESP_LOGW(TAG, "Wi-Fi disconnect before credential update failed: %s",
                 esp_err_to_name(err));
    }

    wifi_mode_t mode;
    err = esp_wifi_get_mode(&mode);
    if (err != ESP_OK) {
        return err;
    }
    if (!wifi_mode_has_sta(mode)) {
        err = esp_wifi_set_mode(WIFI_MODE_APSTA);
        if (err != ESP_OK) {
            return err;
        }
    }

    wifi_config_t sta_config;
    fill_sta_config(&sta_config, ssid, password);
    err = esp_wifi_set_config(WIFI_IF_STA, &sta_config);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to apply Wi-Fi station config: %s", esp_err_to_name(err));
        return err;
    }

    portENTER_CRITICAL(&s_wifi_state_lock);
    memset(s_sta_ssid, 0, sizeof(s_sta_ssid));
    memset(s_sta_password, 0, sizeof(s_sta_password));
    memcpy(s_sta_ssid, ssid, strlen(ssid) + 1);
    memcpy(s_sta_password, password, strlen(password) + 1);
    s_sta_credentials_configured = true;
    s_sta_connected = false;
    portEXIT_CRITICAL(&s_wifi_state_lock);

    if (s_ap_fallback_timer != NULL && esp_timer_is_active(s_ap_fallback_timer)) {
        (void)esp_timer_stop(s_ap_fallback_timer);
    }
    if (s_sta_retry_timer != NULL && esp_timer_is_active(s_sta_retry_timer)) {
        (void)esp_timer_stop(s_sta_retry_timer);
    }
    start_ap_fallback_timer();

    err = esp_wifi_connect();
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Wi-Fi connect after credential update failed: %s",
                 esp_err_to_name(err));
        start_sta_retry_timer();
    }
    return err;
}

static esp_err_t register_uri(httpd_handle_t server, const httpd_uri_t *uri)
{
    esp_err_t err = httpd_register_uri_handler(server, uri);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to register %s: %s", uri->uri, esp_err_to_name(err));
    }
    return err;
}

static esp_err_t start_http_server(void)
{
    static const httpd_uri_t login_page_uri = {
        .uri = "/login",
        .method = HTTP_GET,
        .handler = login_page_handler,
    };
    static const httpd_uri_t login_post_uri = {
        .uri = "/api/login",
        .method = HTTP_POST,
        .handler = login_post_handler,
    };
    static const httpd_uri_t logout_uri = {
        .uri = "/api/logout",
        .method = HTTP_POST,
        .handler = logout_handler,
    };
    static const httpd_uri_t change_password_uri = {
        .uri = "/api/change_password",
        .method = HTTP_POST,
        .handler = change_password_handler,
    };
    static const httpd_uri_t index_uri = {
        .uri = "/",
        .method = HTTP_GET,
        .handler = index_handler,
    };
    static const httpd_uri_t capture_uri = {
        .uri = "/capture",
        .method = HTTP_GET,
        .handler = capture_handler,
    };
    static const httpd_uri_t status_uri = {
        .uri = "/status",
        .method = HTTP_GET,
        .handler = status_handler,
    };
    static const httpd_uri_t face_verify_uri = {
        .uri = "/api/face_verify",
        .method = HTTP_POST,
        .handler = face_verify_handler,
    };
    static const httpd_uri_t enroll_uri = {
        .uri = "/api/enroll",
        .method = HTTP_POST,
        .handler = enroll_handler,
    };
    static const httpd_uri_t clear_faces_uri = {
        .uri = "/api/clear_faces",
        .method = HTTP_POST,
        .handler = clear_faces_handler,
    };
    static const httpd_uri_t cam_tune_uri = {
        .uri = "/api/cam_tune",
        .method = HTTP_POST,
        .handler = cam_tune_handler,
    };
    static const httpd_uri_t servo_angle_uri = {
        .uri = "/api/servo_angle",
        .method = HTTP_POST,
        .handler = servo_angle_handler,
    };
    static const httpd_uri_t servo_test_uri = {
        .uri = "/api/servo_test",
        .method = HTTP_POST,
        .handler = servo_test_handler,
    };
    static const httpd_uri_t ble_pair_uri = {
        .uri = "/api/ble_pair",
        .method = HTTP_POST,
        .handler = ble_pair_handler,
    };
    static const httpd_uri_t ble_clear_uri = {
        .uri = "/api/ble_clear",
        .method = HTTP_POST,
        .handler = ble_clear_handler,
    };
    static const httpd_uri_t ble_rssi_uri = {
        .uri = "/api/ble_rssi",
        .method = HTTP_POST,
        .handler = ble_rssi_handler,
    };
    static const httpd_uri_t cam_flip_uri = {
        .uri = "/api/cam_flip",
        .method = HTTP_POST,
        .handler = cam_flip_handler,
    };
    static const httpd_uri_t wifi_set_uri = {
        .uri = "/api/wifi_set",
        .method = HTTP_POST,
        .handler = wifi_set_handler,
    };

    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    config.server_port = 80;
    config.stack_size = 8192;
    config.max_uri_handlers = 24;
    config.max_open_sockets = 4;
    config.lru_purge_enable = true;
    config.recv_wait_timeout = 5;
    config.send_wait_timeout = 5;

    esp_err_t err = httpd_start(&s_http_server, &config);
    if (err != ESP_OK) {
        return err;
    }

    const httpd_uri_t *uris[] = {
        &login_page_uri,
        &login_post_uri,
        &logout_uri,
        &change_password_uri,
        &index_uri,
        &capture_uri,
        &status_uri,
        &face_verify_uri,
        &enroll_uri,
        &clear_faces_uri,
        &cam_tune_uri,
        &servo_angle_uri,
        &servo_test_uri,
        &ble_pair_uri,
        &ble_clear_uri,
        &ble_rssi_uri,
        &cam_flip_uri,
        &wifi_set_uri,
    };
    for (size_t i = 0; i < sizeof(uris) / sizeof(uris[0]); i++) {
        err = register_uri(s_http_server, uris[i]);
        if (err != ESP_OK) {
            httpd_stop(s_http_server);
            s_http_server = NULL;
            return err;
        }
    }

    ESP_LOGI(TAG, "HTTP admin ready at http://192.168.4.1/");

    httpd_config_t stream_config = HTTPD_DEFAULT_CONFIG();
    stream_config.server_port = 81;
    stream_config.ctrl_port = 32769;
    stream_config.stack_size = 8192;
    stream_config.max_uri_handlers = 2;
    stream_config.max_open_sockets = 1;
    stream_config.lru_purge_enable = true;
    stream_config.recv_wait_timeout = 5;
    stream_config.send_wait_timeout = 5;

    static const httpd_uri_t stream_uri = {
        .uri = "/stream",
        .method = HTTP_GET,
        .handler = stream_handler,
    };

    err = httpd_start(&s_stream_server, &stream_config);
    if (err == ESP_OK) {
        err = register_uri(s_stream_server, &stream_uri);
        if (err != ESP_OK) {
            httpd_stop(s_stream_server);
            s_stream_server = NULL;
        } else {
            ESP_LOGI(TAG, "MJPEG stream ready at http://192.168.4.1:81/stream");
        }
    } else {
        ESP_LOGW(TAG, "Failed to start MJPEG stream server on port 81: %s (free internal=%u)",
                 esp_err_to_name(err),
                 (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
    }

    return ESP_OK;
}

esp_err_t web_preview_start(void)
{
    if (s_started) {
        return ESP_OK;
    }

    size_t ssid_len = strlen(CONFIG_SMARTLOCK_WIFI_AP_SSID);
    if (ssid_len == 0 || ssid_len > WIFI_SSID_MAX) {
        ESP_LOGE(TAG, "Invalid SoftAP SSID: length must be 1-32 bytes");
        return ESP_ERR_INVALID_ARG;
    }

    memset(s_ap_password, 0, sizeof(s_ap_password));
    const char *configured_ap_password = CONFIG_SMARTLOCK_WIFI_AP_PASSWORD;
    if (wifi_value_is_configured(configured_ap_password) &&
        wifi_password_is_valid(configured_ap_password)) {
        memcpy(s_ap_password, configured_ap_password,
               strlen(configured_ap_password) + 1);
    } else {
        memcpy(s_ap_password, DEFAULT_AP_PASSWORD, strlen(DEFAULT_AP_PASSWORD) + 1);
        ESP_LOGW(TAG, "SoftAP password placeholder/invalid; using development password");
    }

    esp_err_t err = web_auth_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Web authentication initialization failed: %s", esp_err_to_name(err));
        return err;
    }

    err = esp_netif_init();
    if (err != ESP_OK) {
        return err;
    }

    err = esp_event_loop_create_default();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        return err;
    }

    if (esp_netif_create_default_wifi_ap() == NULL) {
        ESP_LOGE(TAG, "Failed to create default Wi-Fi AP netif");
        return ESP_FAIL;
    }
    if (esp_netif_create_default_wifi_sta() == NULL) {
        ESP_LOGE(TAG, "Failed to create default Wi-Fi STA netif");
        return ESP_FAIL;
    }

    wifi_init_config_t wifi_init_config = WIFI_INIT_CONFIG_DEFAULT();
    err = esp_wifi_init(&wifi_init_config);
    if (err != ESP_OK) {
        return err;
    }
    s_wifi_initialized = true;

    err = esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                              wifi_event_handler, NULL, NULL);
    if (err != ESP_OK) {
        return err;
    }
    err = esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                              wifi_event_handler, NULL, NULL);
    if (err != ESP_OK) {
        return err;
    }

    esp_timer_create_args_t fallback_timer_args = {
        .callback = ap_fallback_timer_cb,
        .arg = NULL,
        .dispatch_method = ESP_TIMER_TASK,
        .name = "wifi_ap_fallback",
    };
    err = esp_timer_create(&fallback_timer_args, &s_ap_fallback_timer);
    if (err != ESP_OK) {
        return err;
    }
    esp_timer_create_args_t retry_timer_args = {
        .callback = sta_retry_timer_cb,
        .arg = NULL,
        .dispatch_method = ESP_TIMER_TASK,
        .name = "wifi_sta_retry",
    };
    err = esp_timer_create(&retry_timer_args, &s_sta_retry_timer);
    if (err != ESP_OK) {
        esp_timer_delete(s_ap_fallback_timer);
        s_ap_fallback_timer = NULL;
        return err;
    }

    load_wifi_credentials();
    if (s_sta_credentials_configured) {
        wifi_config_t sta_config;
        fill_sta_config(&sta_config, s_sta_ssid, s_sta_password);

        err = esp_wifi_set_mode(WIFI_MODE_STA);
        if (err == ESP_OK) {
            err = esp_wifi_set_config(WIFI_IF_STA, &sta_config);
        }
        if (err == ESP_OK) {
            err = esp_wifi_start();
        }
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Wi-Fi station startup failed: %s", esp_err_to_name(err));
            return err;
        }

        err = esp_wifi_set_max_tx_power(60);
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "Failed to set Wi-Fi TX power: %s", esp_err_to_name(err));
        }
        err = esp_wifi_connect();
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "Initial Wi-Fi station connect failed: %s",
                     esp_err_to_name(err));
            start_sta_retry_timer();
        }
        start_ap_fallback_timer();
        ESP_LOGI(TAG, "Wi-Fi station startup requested for SSID=\"%s\"", s_sta_ssid);
    } else {
        wifi_config_t ap_config;
        fill_ap_config(&ap_config);

        err = esp_wifi_set_mode(WIFI_MODE_AP);
        if (err == ESP_OK) {
            err = esp_wifi_set_config(WIFI_IF_AP, &ap_config);
        }
        if (err == ESP_OK) {
            err = esp_wifi_start();
        }
        if (err != ESP_OK) {
            return err;
        }
        esp_err_t bandwidth_err = esp_wifi_set_bandwidth(WIFI_IF_AP, WIFI_BW20);
        if (bandwidth_err != ESP_OK) {
            ESP_LOGW(TAG, "Failed to set SoftAP bandwidth: %s",
                     esp_err_to_name(bandwidth_err));
        }
        esp_err_t power_err = esp_wifi_set_max_tx_power(52);
        if (power_err != ESP_OK) {
            ESP_LOGW(TAG, "Failed to set SoftAP TX power: %s",
                     esp_err_to_name(power_err));
        }
    }

    err = start_http_server();
    if (err != ESP_OK) {
        return err;
    }

    s_started = true;
    return ESP_OK;
}
