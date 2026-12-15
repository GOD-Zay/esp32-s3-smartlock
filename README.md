# ESP32-S3 免打孔智能门锁（Phase 1 有线版）

基于 **ESP32-S3-N16R8** 的免打孔智能门锁原型，采用 **OV2640 本地人脸识别（ESP-DL） + iPhone 无感蓝牙近场身份解析（BLE IRK）** 双重验证，验证通过后驱动 **DS3218 PRO 20KG 270° 舵机**通过拉线机构下压室内门把手开锁，全程零打孔且不影响室内手动开门。

## 功能特性

- **本地人脸检测与识别（ESP-DL / ESP-WHO）**：集成 `MSRMNP_S8_V1` 人脸检测与 `MFN_S8_V1` 特征识别，支持网页一键录入/清空人脸，特征库持久化保存在 SPIFFS 分区（断电不丢失），单次识别约 0.4 秒。
- **iPhone 无感近场蓝牙双模校验（BLE IRK + HID 自动回连）**：手机在系统蓝牙配对一次后永久保存 128-bit `IRK` 密钥至 NVS；平时同时开启 30% 扫描窗口与低功耗 HID 背景广播，iPhone 锁屏揣兜里走进走廊即可自动解密 RPA 或由 iOS 底层自动静默回连并每 300ms 监测实时 RSSI（支持 `-50 ~ -85 dBm` 8 档隔门穿墙阈值）。
- **轻量云端免密桌面书签控制台（`cloud/`，免切 Wi-Fi / 免装 App + 四重公网金库加固）**：门锁直连家用 2.4GHz Wi-Fi（连不上时 20 秒自动开启应急热点 `192.168.4.1` 兜底配网），通过 RFC 6455 WebSocket 长连接接入自有云服务器（2核2G 仅占 ~13MB 内存）；公网侧启用 **私密入口隐藏（陌生扫描一律 `404`）+ 纯前端 `HMAC-SHA256` 零明文挑战认证 + 恶意 IP 24 小时阶梯封禁 + 远程开锁独立 4~8 位数字 PIN 软键盘保护（支持后台在线修改）**；已信任手机「添加到主屏幕」后点桌面书签 **0 秒免密直看画面**。
- **摄像头自愈看门狗与硬件 180° 翻转**：连续抓拍异常自动拉低 `GPIO13` 硬件重启 OV2640 并恢复预设与翻转状态，彻底解决 7×24 小时长期运行假死黑屏；支持倒装硬件 180° 翻转与舵机待机自动关断 PWM 防抖。
- **双重验证联动舵机开锁**：必须同时满足「人脸识别通过」与「主人手机近场蓝牙达标」才驱动舵机旋转 `0° → 180°`（保持 1.5 秒后复位 `0°`）。
- **后台管理登录与防爆破保护**：`http://192.168.4.1/` 后台全接口需登录认证（默认账号 `admin`、密码在本地 `sdkconfig` 中配置，公开仓库示例值为 `***`），支持后台在线修改密码（NVS 断电保存）与 5 次输错锁定 30 秒；忘记密码时可通过电脑连接原生 USB 口一键重置。
- **电脑端 USB 实时调试网页**：通过 ESP32-S3 原生 USB（Serial/JTAG）直连电脑，在本地 `http://127.0.0.1:8765/` 实时预览画面、录入人脸、配对手机、调节蓝牙阈值与舵机开锁角度、重置后台密码并查看实时识别日志。

## 硬件清单与接线

- **主控**：ESP32-S3-N16R8（16MB Flash + 8MB Octal PSRAM，避免占用 `GPIO35/36/37`）
- **摄像头**：OV2640 200mm 24P 软排线 + 蓝色驱动板（板载 24MHz 有源晶振，`XCLK=-1`）
  - `SDA=G4`, `SCL=G5`, `VSYNC=G6`, `HREF=G7`, `PCLK=G15`
  - `D0..D7`: `G16, G17, G18, G8, G9, G10, G11, G12`
  - `RST=G13`, `PWDN=G14`
- **舵机**：DS3218 PRO 20KG 270°（PWM 信号接 `GPIO2`，独立 5V PD 供电 + `1000µF` 电解电容缓冲，与开发板共地）
- **机械与原理图**：见 `codex/hardware/`（接线图生成脚本）与 `codex/mechanical/`（舵机支架 CAD 脚本与 STL/STEP 模型）

## 环境要求

- **ESP-IDF**：v6.0.2（目标芯片 `esp32s3`）
- **Python**：3.11+（安装 `pyserial` 用于电脑端 USB 预览工具）

## 编译与烧录

```powershell
# 1. 激活 ESP-IDF 环境并进入固件目录
cd codex/firmware/smartlock_phase1

# 2. 编译并烧录（请将 COMx 替换为实际端口，支持原生 USB OTG 端口）
idf.py -p COMx build flash
```

> **OV2640 分体杜邦线驱动补丁说明**：若使用板载 24MHz 晶振的 `BY-OV2640` 分体驱动板并通过 10cm 杜邦线连接，在 `espressif__esp32-camera` 组件拉取后建议做两处微调：
> 1. `driver/sccb-ng.c`：将 SCCB 速率设为 `40000 Hz` 并增加失败总线复位重试；
> 2. `sensors/ov2640.c`：`set_window()` 非 JPEG 分支关闭 2 倍频（`clk_2x=0, clk_div=3`），并在 `set_framesize()` 中跳过 `CIF` 改用 `SVGA` 硬件缩放至 QVGA 以消除模拟采样横纹。

## 使用方法

1. 将 ESP32-S3 原生 USB（`OTG` 口）接入电脑，启动本地调试网页：
   ```powershell
   python codex/tools/usb_cam_viewer.py
   ```
2. 浏览器打开 `http://127.0.0.1:8765/`：
   - 点击 **人脸录入** 完成人脸建库；
   - 点击 **配对手机 (60秒)**，在手机「设置 → 蓝牙」中连接 `ESP32-SmartLock` 完成一次配对（自动保存 `IRK`）；
   - 观察网页实时 `RSSI (dBm)` 读数，选择适合门前距离的阈值（`-50 / -58 / -65 dBm`）；
   - 接通舵机 5V 独立电源后，携带手机靠近门前正对摄像头，即可无感完成双重验证并自动开锁。

> 默认 SoftAP 调试热点、家用 Wi-Fi STA 以及云服务器地址与设备密钥均在本地 `.gitignore` 忽略的 `sdkconfig` 中配置（公开仓库默认值为 `***`）。

## 云端免密书签网关部署（可选，`cloud/`）

1. 将 `cloud/smartlock_cloud.py` 与 `cloud/smartlock-cloud.service` 部署至云服务器（仅依赖 Python 3.6+ 标准库，无需安装第三方包）：
   ```bash
   sudo mkdir -p /opt/smartlock-cloud /var/lib/smartlock-cloud
   sudo cp cloud/smartlock_cloud.py /opt/smartlock-cloud/
   sudo cp cloud/smartlock-cloud.service /etc/systemd/system/
   sudo cp cloud/smartlock-cloud.env.example /etc/smartlock-cloud.env
   # 编辑 /etc/smartlock-cloud.env 填入真实的管理员初始密码、设备密钥与应用签名密钥
   sudo chmod 600 /etc/smartlock-cloud.env
   sudo systemctl daemon-reload && sudo systemctl enable --now smartlock-cloud.service
   ```
2. 在本地固件 `sdkconfig` 中配置家用 2.4GHz Wi-Fi（`CONFIG_SMARTLOCK_WIFI_STA_SSID` / `PASSWORD`）及云服务器地址与 `CONFIG_SMARTLOCK_CLOUD_DEVICE_KEY` 后烧录。
3. 手机浏览器访问 `http://<服务器地址>:8780/` 登录一次（勾选「信任此手机」），点击浏览器 **分享 → 添加到主屏幕**，即可从手机桌面点击书签 0 秒免密进入控制台。
