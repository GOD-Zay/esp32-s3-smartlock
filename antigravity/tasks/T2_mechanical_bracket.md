# Task T2: Generate MG996R Door-Mount Bracket 3D CAD & 2D Engineering Drawing

## Goal
Create `D:\ESP32-SmartLock\codex\mechanical\generate_bracket.py` using `build123d` and `matplotlib`, and execute it with `D:\ESP32-SmartLock\codex\tools\venv\Scripts\python.exe` to generate 3D printable STL/STEP files and a dimensioned 2D engineering drawing.

## Exact Dimensional Constraints
1. **MG996R Reference Specs**:
   - Body: `40.8 mm x 20.0 mm x 38.0 mm`
   - Mounting flange: `54.0 mm x 20.0 mm`
   - 4x mounting holes: `Ø4.2 mm`, pitch `49.5 mm` (lengthwise) x `10.0 mm` (widthwise).
2. **L-Shaped Door Bracket (`mg996r_bracket`)**:
   - Wall thickness: `4.0 mm`
   - **Door-bonding base plate**: `70.0 mm x 60.0 mm x 4.0 mm` flat back face for 3M VHB tape (NO drilling on door). Add two triangular gusset ribs connecting base plate and vertical flange for stiffness.
   - **Servo-mounting flange** (perpendicular to base plate): `68.0 mm x 36.0 mm x 4.0 mm` with a centered rectangular cutout `41.5 mm x 20.5 mm` for the MG996R body and 4x `Ø4.2 mm` mounting holes at `49.5 mm x 10.0 mm` pitch around the cutout.
3. **Parametric Lever Arm (`mg996r_lever_arm`)**:
   - Separate solid: `50.0 mm` center-to-tip length, `12.0 mm` width, `4.0 mm` thickness, `Ø6.0 mm` servo spline hub bore at origin + rounded tip (`R6.0 mm`) + two `Ø3.2 mm` M3 clamping/extension holes along centerline.
4. **Outputs**:
   - `D:\ESP32-SmartLock\codex\mechanical\mg996r_bracket.stl`
   - `D:\ESP32-SmartLock\codex\mechanical\mg996r_bracket.step`
   - `D:\ESP32-SmartLock\codex\mechanical\mg996r_lever_arm.stl`
   - `D:\ESP32-SmartLock\codex\mechanical\bracket_drawing_2d.png` (300 DPI, using `Microsoft YaHei`/`SimHei` font fallback): showing Front View, Side View, Top View of the bracket with key dimensions (`70x60mm`, `41.5x20.5mm`, `49.5x10mm`, `4mm` wall) PLUS an installation schematic comparing Standby (`0 deg`, clear of handle) vs Press (`90 deg`, pressing handle).

## Verification
Run `D:\ESP32-SmartLock\codex\tools\venv\Scripts\python.exe D:\ESP32-SmartLock\codex\mechanical\generate_bracket.py`, print bounding boxes/volumes of both solids, and confirm all 4 output files exist and are non-empty.
