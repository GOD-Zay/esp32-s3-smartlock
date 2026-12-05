# Task T1: Generate Phase 1 Wired Circuit Wiring Diagram

## Goal
Create a Python script `hardware/generate_wiring.py` (relative to `D:\ESP32-SmartLock\codex`) and execute it with `D:\ESP32-SmartLock\codex\tools\venv\Scripts\python.exe` to generate a clear, publication-grade Phase 1 wired schematic diagram.

## Exact Requirements
1. Script path: `D:\ESP32-SmartLock\codex\hardware\generate_wiring.py`
2. Output paths:
   - `D:\ESP32-SmartLock\codex\hardware\wiring_phase1_wired.png` (300 DPI)
   - `D:\ESP32-SmartLock\codex\hardware\wiring_phase1_wired.svg`
3. Use `matplotlib` (`matplotlib.use('Agg')`) with Windows CJK font fallback:
   `plt.rcParams['font.sans-serif'] = ['Microsoft YaHei', 'SimHei', 'DejaVu Sans']`
   `plt.rcParams['axes.unicode_minus'] = False`
4. Must clearly depict these components, nets, and rules without overlapping text:
   - **5V / 3A DC Adapter** -> **DC 5.5x2.1 Screw Terminal (+5V, GND)**
   - **Branch 1 (20AWG thick Red/Black)**: `+5V` and `GND` directly to **MG996R Servo (180 deg)**, with a **1000uF 16V Electrolytic Cap** in parallel across VCC/GND near the servo (polarized `+` / `-` clearly labeled).
   - **Branch 2**: `+5V` and `GND` to **ESP32-S3-N16R8-CAM** (`5V / V5IN` and `GND`).
   - **Signal Wire (Orange/Yellow)**: `ESP32-S3 GPIO2 (LEDC 50Hz PWM, 500-2500us)` -> `MG996R Signal`.
   - **OV2640 Camera (Outside Door)** --(24-pin FPC 15~20cm via Door Gap/Peephole)--> **ESP32-S3-N16R8-CAM (Indoor)**.
   - **Common GND Bus**: clearly drawn and labeled (`All GND Connected`).
   - **Key Notes / Warnings Box**:
     1. Do NOT power MG996R from ESP32-S3 onboard 5V pin.
     2. Servo signal uses `GPIO2` (avoids camera `GPIO4` SIOD and Octal PSRAM `GPIO35/36/37`).
     3. Standby 0 deg must not block manual indoor handle operation.

## Verification
Run `D:\ESP32-SmartLock\codex\tools\venv\Scripts\python.exe D:\ESP32-SmartLock\codex\hardware\generate_wiring.py` and confirm both `.png` and `.svg` exist and are non-empty.
