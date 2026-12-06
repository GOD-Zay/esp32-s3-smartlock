#include "web_preview.h"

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
#include "esp_wifi.h"
#include "esp_wifi_default.h"
#include "face_hook.h"
#include "face_recog.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include "freertos/task.h"
#include "sdkconfig.h"
#include "servo_ctrl.h"

static const char *TAG = "web_preview";

#define CAPTURE_JPEG_QUALITY 45

static httpd_handle_t s_http_server;
static bool s_started;

static const char INDEX_HTML[] =
    "<!doctype html>"
    "<html lang=\"zh-CN\">"
    "<head>"
    "<meta charset=\"utf-8\">"
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\">"
    "<meta name=\"theme-color\" content=\"#132a27\">"
    "<title>ESP32 智能锁</title>"
    "<style>"
    ":root{--ink:#142523;--muted:#62736f;--paper:#f3f6f4;--panel:#fff;--line:#d5dfda;"
    "--accent:#087a72;--accent-dark:#075f59;--warm:#d96c27;--danger:#aa3d36;--ok:#17735d}"
    "*{box-sizing:border-box}"
    "html{background:var(--paper)}"
    "body{margin:0;color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,\"Segoe UI\","
    "\"Microsoft YaHei\",sans-serif;background:linear-gradient(180deg,#e7efeb 0,#f7f8f7 360px)}"
    "header{background:#132a27;color:#fff}"
    ".header-inner{max-width:880px;margin:0 auto;padding:18px 20px;display:flex;align-items:center;"
    "justify-content:space-between;gap:16px}"
    ".brand{display:flex;align-items:center;gap:11px;min-width:0}"
    ".mark{width:10px;height:28px;border-radius:3px;background:#f0a35e;flex:none}"
    ".brand h1{font-size:19px;line-height:1.2;margin:0;font-weight:650;letter-spacing:0}"
    ".header-state{font-size:13px;color:#bcd2cb;white-space:nowrap}"
    "main{max-width:880px;margin:0 auto;padding:20px 16px 44px}"
    ".viewer{position:relative;background:#091613;border:1px solid #263b37;border-radius:8px;"
    "overflow:hidden;box-shadow:0 12px 28px rgba(10,37,32,.16)}"
    ".camera{display:block;width:100%;aspect-ratio:4/3;object-fit:contain;background:#091613}"
    ".view-meta{position:absolute;left:12px;right:12px;bottom:11px;display:flex;justify-content:"
    "space-between;gap:12px;color:#eef8f4;font-size:12px;text-shadow:0 1px 4px #000}"
    ".live-dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:#f0a35e;"
    "margin-right:6px;vertical-align:1px}"
    ".metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin:14px 0}"
    ".metric{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:13px 14px;"
    "min-width:0}"
    ".metric span{display:block;color:var(--muted);font-size:12px;margin-bottom:7px}"
    ".metric strong{display:block;font-size:17px;line-height:1.2;color:#53635f;white-space:nowrap}"
    ".metric strong.ok{color:var(--ok)}"
    ".metric strong.warn{color:var(--danger)}"
    ".servo-panel{margin-top:14px;background:var(--panel);border:1px solid var(--line);"
    "border-radius:8px;overflow:hidden}"
    ".servo-head{display:flex;align-items:center;justify-content:space-between;gap:12px;"
    "padding:11px 13px;border-bottom:1px solid var(--line);font-size:13px}"
    ".servo-head span{color:var(--muted)}"
    ".servo-head strong{font-size:19px;line-height:1;color:var(--accent-dark);"
    "font-variant-numeric:tabular-nums}"
    ".servo-actions{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:7px;padding:10px}"
    ".servo-actions button{min-height:42px;padding:7px 8px;text-align:center;font-size:12px;"
    "line-height:1.2;white-space:normal}"
    ".servo-actions button.active{background:#dcece7;border-color:var(--accent);color:var(--accent-dark)}"
    ".servo-actions button.servo-test{border-color:#e7b38f;color:#9a4712}"
    ".controls{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}"
    ".tune{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:7px;margin-top:10px}"
    ".tune button{min-height:38px;padding:7px 8px;border-color:#c9d5d0;font-size:12px;"
    "line-height:1.25;white-space:normal}"
    ".tune button.active{background:#dcece7;border-color:var(--accent);color:var(--accent-dark)}"
    "button{appearance:none;border:1px solid #bfcec8;border-radius:7px;background:#fff;color:var(--ink);"
    "min-height:46px;padding:10px 13px;font:inherit;font-size:14px;font-weight:600;cursor:pointer;"
    "transition:background .15s,border-color .15s,transform .15s}"
    "button:active{transform:translateY(1px)}"
    "button:disabled{opacity:.55;cursor:wait}"
    "button:hover:not(:disabled){border-color:#8da9a0;background:#f8fbfa}"
    "button.primary{background:var(--accent);border-color:var(--accent);color:#fff;grid-column:1/-1}"
    "button.primary:hover:not(:disabled){background:var(--accent-dark);border-color:var(--accent-dark)}"
    "button.warm{border-color:#e7b38f;color:#9a4712}"
    "button.danger{border-color:#e0b2ae;color:var(--danger)}"
    ".snapshot{margin-top:14px;background:var(--panel);border:1px solid var(--line);border-radius:8px;"
    "overflow:hidden}"
    ".snapshot-head{display:flex;align-items:center;justify-content:space-between;padding:10px 12px;"
    "border-bottom:1px solid var(--line);font-size:13px;font-weight:650}"
    ".snapshot img{display:block;width:100%;max-height:70vh;object-fit:contain;background:#091613}"
    ".link-button{border:0;background:transparent;color:var(--muted);min-height:32px;padding:4px 8px;"
    "font-size:13px}"
    ".toast{position:fixed;left:50%;bottom:max(22px,env(safe-area-inset-bottom));transform:"
    "translate(-50%,20px);max-width:calc(100% - 32px);padding:11px 16px;border-radius:7px;"
    "background:#132a27;color:#fff;font-size:14px;box-shadow:0 8px 22px rgba(0,0,0,.22);"
    "opacity:0;pointer-events:none;transition:opacity .2s,transform .2s}"
    ".toast.show{opacity:1;transform:translate(-50%,0)}"
    ".toast.error{background:#87362f}"
    "@media(max-width:560px){"
    ".header-inner{padding:15px 16px}.brand h1{font-size:17px}main{padding-top:14px}"
    ".metrics{gap:7px}.metric{padding:11px 10px}.metric strong{font-size:15px}"
    ".tune{grid-template-columns:repeat(2,minmax(0,1fr))}"
    ".servo-actions{grid-template-columns:repeat(2,minmax(0,1fr))}"
    ".controls{grid-template-columns:1fr}button.primary{grid-column:auto}"
    "}"
    "</style>"
    "</head>"
    "<body>"
    "<header><div class=\"header-inner\"><div class=\"brand\"><span class=\"mark\"></span>"
    "<h1>ESP32 智能锁</h1></div><span class=\"header-state\" id=\"mode\">模式 --</span></div></header>"
    "<main>"
    "<section class=\"viewer\" aria-label=\"实时摄像头画面\">"
    "<img class=\"camera\" id=\"live\" alt=\"摄像头实时画面\">"
    "<div class=\"view-meta\"><span><i class=\"live-dot\"></i>实时画面</span>"
    "<span id=\"cameraState\">连接中</span></div>"
    "</section>"
    "<section class=\"tune\" aria-label=\"摄像头画面调节\">"
    "<button class=\"active\" data-preset=\"0\">抗横纹(默认div7)</button>"
    "<button data-preset=\"1\">极慢抗干扰(div15)</button>"
    "<button data-preset=\"2\">提亮(4X增益)</button>"
    "<button data-preset=\"3\">较快帧率(div3)</button>"
    "</section>"
    "<section class=\"metrics\" aria-label=\"设备状态\">"
    "<div class=\"metric\"><span>BLE iBeacon</span><strong id=\"ble\">--</strong></div>"
    "<div class=\"metric\"><span>人脸验证</span><strong id=\"face\">--</strong></div>"
    "<div class=\"metric\"><span>已录入人脸</span><strong id=\"enrolled\">--</strong></div>"
    "</section>"
    "<section class=\"controls\" aria-label=\"摄像头与开锁操作\">"
    "<button class=\"primary\" id=\"capture\">刷新抓拍</button>"
    "<button class=\"warm\" id=\"verify\">模拟人脸通过 (触发开锁测试)</button>"
    "<button id=\"enroll\">人脸录入</button>"
    "<button class=\"danger\" id=\"clear\">清空人脸</button>"
    "</section>"
    "<section class=\"servo-panel\" aria-label=\"Servo angle tuning\">"
    "<div class=\"servo-head\"><span>&#x5F53;&#x524D;&#x8235;&#x673A;&#x89D2;&#x5EA6;</span>"
    "<strong><span id=\"servoAngle\">--</span>&deg;</strong></div>"
    "<div class=\"servo-actions\">"
    "<button data-servo-angle=\"200\">200&deg;</button>"
    "<button data-servo-angle=\"230\">230&deg;</button>"
    "<button data-servo-angle=\"260\">260&deg;</button>"
    "<button class=\"servo-test\" id=\"servoTest\">"
    "&#x6D4B;&#x8BD5;&#x8235;&#x673A;&#x62C9;&#x52A8;</button>"
    "</div></section>"
    "<section class=\"snapshot\" id=\"snapshotPanel\" hidden>"
    "<div class=\"snapshot-head\"><span>最近抓拍</span>"
    "<button class=\"link-button\" id=\"closeSnapshot\">关闭</button></div>"
    "<img id=\"snapshot\" alt=\"最近一次抓拍\">"
    "</section>"
    "<div class=\"toast\" id=\"toast\" role=\"status\" aria-live=\"polite\"></div>"
    "</main>"
    "<script>"
    "const $=id=>document.getElementById(id);"
    "let toastTimer=0,snapshotUrl='',frameTimer=0,frameRequest=0,previewPaused=false;"
    "function toast(message,error=false){const el=$('toast');el.textContent=message;"
    "el.className='toast show'+(error?' error':'');clearTimeout(toastTimer);"
    "toastTimer=setTimeout(()=>el.className='toast',2600)}"
    "function setState(id,ok,yes,no){const el=$(id);el.textContent=ok?yes:no;"
    "el.className=ok?'ok':'warn'}"
    "async function requestJson(url,options={}){const response=await fetch(url,"
    "{cache:'no-store',...options});let data={};try{data=await response.json()}catch(_){}"
    "return {response,data}}"
    "async function refreshStatus(){try{const {response,data}=await requestJson('/status');"
    "if(!response.ok)throw new Error('status');setState('ble',data.ble_ok,'已匹配','未匹配');"
    "setState('face',data.face_ok,'已通过','未通过');$('enrolled').textContent=String(data.enrolled);"
    "$('mode').textContent='模式 '+(data.mode||'--');}catch(_){"
    "setState('ble',false,'已匹配','离线');setState('face',false,'已通过','离线')}}"
    "function nextFrame(){if(previewPaused)return;const request=++frameRequest,image=$('live');"
    "image.onload=()=>{if(request!==frameRequest)return;$('cameraState').textContent='实时';"
    "frameTimer=setTimeout(nextFrame,30)};image.onerror=()=>{if(request!==frameRequest)return;"
    "$('cameraState').textContent='重连中';frameTimer=setTimeout(nextFrame,1200)};"
    "image.src='/capture?t='+Date.now()}"
    "function pausePreview(paused){previewPaused=paused;clearTimeout(frameTimer);"
    "if(paused){frameRequest++;$('live').removeAttribute('src')}else nextFrame()}"
    "async function capture(){pausePreview(true);const button=$('capture');button.disabled=true;"
    "$('cameraState').textContent='抓拍中';try{const response=await fetch('/capture?t='+Date.now(),"
    "{cache:'no-store'});if(!response.ok)throw new Error('capture');const blob=await response.blob();"
    "if(snapshotUrl)URL.revokeObjectURL(snapshotUrl);snapshotUrl=URL.createObjectURL(blob);"
    "$('snapshot').src=snapshotUrl;$('snapshotPanel').hidden=false;$('cameraState').textContent='实时';"
    "toast('抓拍已更新')}catch(_){$('cameraState').textContent='抓拍失败';"
    "toast('抓拍失败，请检查摄像头连接',true)}finally{button.disabled=false;pausePreview(false)}}"
    "async function postAction(url,successText){try{const {response,data}=await requestJson("
    "url,{method:'POST'});if(!response.ok||data.ok===false)throw new Error(data.message||'操作失败');"
    "toast(data.message||successText);await refreshStatus()}catch(error){"
    "toast(error.message||'操作失败',true)}}"
    "async function applyTune(button){const buttons=document.querySelectorAll('[data-preset]');"
    "buttons.forEach(item=>item.disabled=true);try{const {response,data}=await requestJson("
    "'/api/cam_tune?p='+button.dataset.preset,{method:'POST'});"
    "if(!response.ok||data.ok===false)throw new Error(data.message||'切换失败');"
    "buttons.forEach(item=>item.classList.toggle('active',item===button));"
    "toast(button.textContent+' 已切换')}catch(error){toast(error.message||'切换失败',true)}"
    "finally{buttons.forEach(item=>item.disabled=false)}}"
    "async function refreshServoAngle(){try{const {response,data}=await requestJson('/status');"
    "if(!response.ok)return;const angle=Number(data.servo_angle);$('servoAngle').textContent=String(angle);"
    "document.querySelectorAll('[data-servo-angle]').forEach(item=>item.classList.toggle("
    "'active',Number(item.dataset.servoAngle)===angle))}catch(_){}}"
    "async function setServoAngle(button){const buttons=document.querySelectorAll('[data-servo-angle]');"
    "buttons.forEach(item=>item.disabled=true);try{const {response,data}=await requestJson("
    "'/api/servo_angle?a='+button.dataset.servoAngle,{method:'POST'});"
    "if(!response.ok||data.ok===false)throw new Error(data.message||'Servo angle update failed');"
    "$('servoAngle').textContent=String(data.angle);"
    "buttons.forEach(item=>item.classList.toggle('active',item===button));"
    "toast('\\u89d2\\u5ea6\\u5df2\\u8bbe\\u4e3a '+data.angle+'\\u00b0')}catch(error){"
    "toast(error.message||'Servo angle update failed',true)}finally{"
    "buttons.forEach(item=>item.disabled=false)}}"
    "async function testServo(){const buttons=document.querySelectorAll("
    "'[data-servo-angle],#servoTest');buttons.forEach(item=>item.disabled=true);try{"
    "const {response,data}=await requestJson('/api/servo_test',{method:'POST'});"
    "if(!response.ok||data.ok===false)throw new Error(data.message||'Servo test failed');"
    "toast('\\u6d4b\\u8bd5\\u5df2\\u53d1\\u9001')}catch(error){"
    "toast(error.message||'Servo test failed',true)}finally{"
    "buttons.forEach(item=>item.disabled=false)}}"
    "$('capture').addEventListener('click',capture);"
    "$('verify').addEventListener('click',()=>postAction('/api/face_verify','已触发人脸验证'));"
    "$('enroll').addEventListener('click',async()=>{pausePreview(true);"
    "try{await postAction('/api/enroll','录入完成')}finally{pausePreview(false)}});"
    "$('clear').addEventListener('click',()=>postAction('/api/clear_faces','人脸已清空'));"
    "document.querySelectorAll('[data-preset]').forEach(button=>"
    "button.addEventListener('click',()=>applyTune(button)));"
    "document.querySelectorAll('[data-servo-angle]').forEach(button=>"
    "button.addEventListener('click',()=>setServoAngle(button)));"
    "$('servoTest').addEventListener('click',testServo);"
    "$('closeSnapshot').addEventListener('click',()=>{$('snapshotPanel').hidden=true});"
    "refreshStatus();refreshServoAngle();nextFrame();setInterval(refreshStatus,2500);"
    "setInterval(refreshServoAngle,2500);"
    "</script>"
    "</body>"
    "</html>";

static esp_err_t send_json(httpd_req_t *req, const char *json, const char *status)
{
    if (status != NULL) {
        httpd_resp_set_status(req, status);
    }
    httpd_resp_set_type(req, "application/json; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_sendstr(req, json);
}

static esp_err_t index_handler(httpd_req_t *req)
{
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, INDEX_HTML, HTTPD_RESP_USE_STRLEN);
}

static esp_err_t capture_handler(httpd_req_t *req)
{
    uint8_t *jpg_buf = NULL;
    size_t jpg_len = 0;
    esp_err_t err = camera_ctrl_capture_jpeg(&jpg_buf, &jpg_len, CAPTURE_JPEG_QUALITY);
    if (err != ESP_OK) {
        return send_json(req, "{\"ok\":false,\"message\":\"摄像头抓拍失败\"}", HTTPD_500);
    }

    httpd_resp_set_type(req, "image/jpeg");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    err = httpd_resp_send(req, (const char *)jpg_buf, (ssize_t)jpg_len);
    free(jpg_buf);
    return err;
}

static esp_err_t status_handler(httpd_req_t *req)
{
    bool ble_ok = ble_ibeacon_is_valid((uint32_t)CONFIG_SMARTLOCK_BLE_WINDOW_SEC);
    bool face_ok = face_hook_is_verified();
    const char *mode = "dual_verify";

#if CONFIG_SMARTLOCK_BOOT_BYPASS_BLE_TEST
    mode = "phase1_test";
#endif

    char json[192];
    snprintf(json, sizeof(json),
             "{\"ble_ok\":%s,\"face_ok\":%s,\"enrolled\":%d,\"mode\":\"%s\","
             "\"servo_angle\":%d}",
             ble_ok ? "true" : "false",
             face_ok ? "true" : "false",
             face_recog_enrolled_count(),
             mode,
             servo_ctrl_get_press_angle());
    return send_json(req, json, HTTPD_200);
}

static esp_err_t face_verify_handler(httpd_req_t *req)
{
    face_hook_set_verified(true);
    return send_json(req,
                     "{\"ok\":true,\"face_ok\":true,\"message\":\"已触发人脸验证\"}",
                     HTTPD_200);
}

static esp_err_t enroll_handler(httpd_req_t *req)
{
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
    char query[32];
    char preset_value[8];
    esp_err_t err = httpd_req_get_url_query_str(req, query, sizeof(query));
    if (err != ESP_OK ||
        httpd_query_key_value(query, "p", preset_value, sizeof(preset_value)) != ESP_OK ||
        preset_value[0] < '0' || preset_value[0] > '3' || preset_value[1] != '\0') {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"preset must be 0..3\"}",
                         HTTPD_400);
    }

    int preset = preset_value[0] - '0';
    err = camera_ctrl_apply_preset(preset);
    if (err != ESP_OK) {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"camera preset apply failed\"}",
                         HTTPD_500);
    }

    char json[40];
    snprintf(json, sizeof(json), "{\"ok\":true,\"preset\":%d}", preset);
    return send_json(req, json, HTTPD_200);
}

static esp_err_t servo_angle_handler(httpd_req_t *req)
{
    char query[32];
    char angle_value[12];
    esp_err_t err = httpd_req_get_url_query_str(req, query, sizeof(query));
    if (err != ESP_OK ||
        httpd_query_key_value(query, "a", angle_value, sizeof(angle_value)) != ESP_OK) {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"angle must be 60..270\"}",
                         HTTPD_400);
    }

    char *end = NULL;
    long angle = strtol(angle_value, &end, 10);
    if (end == angle_value || end == NULL || *end != '\0' || angle < 60 || angle > 270) {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"angle must be 60..270\"}",
                         HTTPD_400);
    }

    err = servo_ctrl_set_press_angle((int)angle);
    if (err != ESP_OK) {
        return send_json(req,
                         "{\"ok\":false,\"message\":\"failed to persist servo angle\"}",
                         HTTPD_500);
    }

    char json[48];
    snprintf(json, sizeof(json), "{\"ok\":true,\"angle\":%ld}", angle);
    return send_json(req, json, HTTPD_200);
}

static esp_err_t servo_test_handler(httpd_req_t *req)
{
    servo_ctrl_trigger_unlock();
    return send_json(req, "{\"ok\":true}", HTTPD_200);
}

static void wifi_event_handler(void *arg, esp_event_base_t event_base,
                               int32_t event_id, void *event_data)
{
    (void)arg;
    (void)event_base;

    if (event_id == WIFI_EVENT_AP_START) {
        ESP_LOGI(TAG, "SoftAP started: SSID=\"%s\" IP=192.168.4.1",
                 CONFIG_SMARTLOCK_WIFI_AP_SSID);
    } else if (event_id == WIFI_EVENT_AP_STACONNECTED) {
        const wifi_event_ap_staconnected_t *event =
            (const wifi_event_ap_staconnected_t *)event_data;
        ESP_LOGI(TAG, "Station connected: " MACSTR, MAC2STR(event->mac));
    } else if (event_id == WIFI_EVENT_AP_STADISCONNECTED) {
        const wifi_event_ap_stadisconnected_t *event =
            (const wifi_event_ap_stadisconnected_t *)event_data;
        ESP_LOGI(TAG, "Station disconnected: " MACSTR, MAC2STR(event->mac));
    }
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

    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    config.server_port = 80;
    config.stack_size = 8192;
    config.max_open_sockets = 7;
    config.lru_purge_enable = true;

    esp_err_t err = httpd_start(&s_http_server, &config);
    if (err != ESP_OK) {
        return err;
    }

    const httpd_uri_t *uris[] = {
        &index_uri,
        &capture_uri,
        &status_uri,
        &face_verify_uri,
        &enroll_uri,
        &clear_faces_uri,
        &cam_tune_uri,
        &servo_angle_uri,
        &servo_test_uri,
    };
    for (size_t i = 0; i < sizeof(uris) / sizeof(uris[0]); i++) {
        err = register_uri(s_http_server, uris[i]);
        if (err != ESP_OK) {
            httpd_stop(s_http_server);
            s_http_server = NULL;
            return err;
        }
    }

    ESP_LOGI(TAG, "HTTP camera preview ready at http://192.168.4.1/");
    return ESP_OK;
}

esp_err_t web_preview_start(void)
{
    if (s_started) {
        return ESP_OK;
    }

    size_t ssid_len = strlen(CONFIG_SMARTLOCK_WIFI_AP_SSID);
    size_t password_len = strlen(CONFIG_SMARTLOCK_WIFI_AP_PASSWORD);
    if (ssid_len == 0 || ssid_len > 32 || password_len < 8 || password_len > 63) {
        ESP_LOGE(TAG, "Invalid SoftAP credentials: SSID must be 1-32 bytes and password 8-63 bytes");
        return ESP_ERR_INVALID_ARG;
    }

    esp_err_t err = esp_netif_init();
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

    wifi_init_config_t wifi_init_config = WIFI_INIT_CONFIG_DEFAULT();
    err = esp_wifi_init(&wifi_init_config);
    if (err != ESP_OK) {
        return err;
    }

    err = esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                              wifi_event_handler, NULL, NULL);
    if (err != ESP_OK) {
        return err;
    }

    wifi_config_t wifi_config = {0};
    memcpy(wifi_config.ap.ssid, CONFIG_SMARTLOCK_WIFI_AP_SSID, ssid_len);
    wifi_config.ap.ssid_len = (uint8_t)ssid_len;
    memcpy(wifi_config.ap.password, CONFIG_SMARTLOCK_WIFI_AP_PASSWORD, password_len);
    wifi_config.ap.password[password_len] = '\0';
    wifi_config.ap.channel = 6;
    wifi_config.ap.authmode = WIFI_AUTH_WPA2_PSK;
    wifi_config.ap.pairwise_cipher = WIFI_CIPHER_TYPE_CCMP;
    wifi_config.ap.max_connection = 4;
    wifi_config.ap.pmf_cfg.required = false;
    wifi_config.ap.pmf_cfg.capable = false;

    err = esp_wifi_set_mode(WIFI_MODE_AP);
    if (err != ESP_OK) {
        return err;
    }
    err = esp_wifi_set_config(WIFI_IF_AP, &wifi_config);
    if (err != ESP_OK) {
        return err;
    }
    err = esp_wifi_start();
    if (err != ESP_OK) {
        return err;
    }
    esp_wifi_set_max_tx_power(68);

    err = start_http_server();
    if (err != ESP_OK) {
        return err;
    }

    s_started = true;
    return ESP_OK;
}
