"""Generate the Phase 1 wired ESP32-S3 smart lock schematic matching the ordered hardware."""

from pathlib import Path
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Circle, FancyBboxPatch, Rectangle

plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False


def draw_box(ax, x, y, w, h, title, subtitle="", fc="#F8FAFC", ec="#1E293B", title_color="#0F172A", lw=2.0):
    box = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.3,rounding_size=1.2",
        facecolor=fc,
        edgecolor=ec,
        linewidth=lw,
        zorder=3,
    )
    ax.add_patch(box)
    if subtitle:
        ax.text(x + w / 2, y + h * 0.72, title, ha="center", va="center", fontsize=11.0, fontweight="bold", color=title_color, zorder=4)
        ax.text(x + w / 2, y + h * 0.34, subtitle, ha="center", va="center", fontsize=8.4, color="#334155", linespacing=1.35, zorder=4)
    else:
        ax.text(x + w / 2, y + h / 2, title, ha="center", va="center", fontsize=11.0, fontweight="bold", color=title_color, zorder=4)


def draw_pin(ax, x, y, label, align="left", color="#0F172A"):
    ax.add_patch(Circle((x, y), 0.50, facecolor=color, edgecolor="#FFFFFF", linewidth=1.0, zorder=6))
    if label:
        dx = 1.0 if align == "left" else -1.0
        ha = "left" if align == "left" else "right"
        ax.text(x + dx, y, label, ha=ha, va="center", fontsize=8.2, fontweight="bold", color=color, zorder=6)


def draw_wire(ax, pts, color, lw=2.6, ls="-", label=None, label_pos=None, label_bg="#FFFFFF"):
    xs = [p[0] for p in pts]
    ys = [p[1] for p in pts]
    ax.plot(xs, ys, color=color, linewidth=lw, linestyle=ls, solid_capstyle="round", solid_joinstyle="round", zorder=2)
    if label and label_pos:
        ax.text(
            label_pos[0],
            label_pos[1],
            label,
            ha="center",
            va="center",
            fontsize=8.2,
            fontweight="bold",
            color=color,
            bbox=dict(boxstyle="round,pad=0.2", facecolor=label_bg, edgecolor=color, linewidth=0.9),
            zorder=7,
        )


def main():
    out_dir = Path(__file__).resolve().parent
    png_path = out_dir / "wiring_phase1_wired.png"
    svg_path = out_dir / "wiring_phase1_wired.svg"

    fig, ax = plt.subplots(figsize=(15.5, 9.5), dpi=300)
    ax.set_xlim(0, 102)
    ax.set_ylim(0, 64)
    ax.axis("off")
    fig.patch.set_facecolor("#FFFFFF")

    # Header
    ax.text(
        51,
        61.4,
        "ESP32-S3 智能门锁 — Phase 1 实采硬件接线图（有线雏形终版）",
        ha="center",
        va="center",
        fontsize=15.5,
        fontweight="bold",
        color="#0F172A",
    )
    ax.text(
        51,
        58.8,
        "Type-C 5V/3A 取电 + PCT-215 免焊并线 + 1000µF 电容 + DS3218 PRO 270° 下置拉绳 + GOOUUU N16R8 + 套 2A 摄像头底板",
        ha="center",
        va="center",
        fontsize=9.6,
        color="#475569",
    )

    # Door boundary
    ax.plot([79.5, 79.5], [16.5, 56.0], color="#64748B", linewidth=2.0, linestyle="--", zorder=1)
    ax.text(
        79.5,
        56.6,
        "门板 / 猫眼孔 / 门缝分界",
        ha="center",
        va="center",
        fontsize=9.2,
        fontweight="bold",
        color="#475569",
        bbox=dict(boxstyle="round,pad=0.22", facecolor="#F1F5F9", edgecolor="#94A3B8"),
    )
    ax.text(63, 55.4, "室内侧 (Indoor)", ha="center", va="center", fontsize=10, fontweight="bold", color="#1D4ED8")
    ax.text(90.5, 55.4, "室外侧 (Outdoor)", ha="center", va="center", fontsize=10, fontweight="bold", color="#B45309")

    # 1. 5V/3A Type-C Charger + Take-off Module
    draw_box(
        ax,
        2.0,
        40.5,
        17.5,
        12.5,
        "Type-C 5V 取电板",
        "接 5V/3A 手机充电头\n带 2P 螺丝端子输出\n(注意:锁死5V禁切9V+)",
        fc="#FEF2F2",
        ec="#DC2626",
        title_color="#991B1B",
    )
    draw_pin(ax, 19.5, 49.0, "+5V", align="right", color="#DC2626")
    draw_pin(ax, 19.5, 43.5, "GND", align="right", color="#1E293B")

    # 2. PCT-215 #1 (+5V Bus) & PCT-215 #2 (GND Bus)
    draw_box(
        ax,
        23.5,
        45.0,
        15.5,
        9.2,
        "PCT-215 #1 (+5V)",
        "五孔并线器\n(正极 +5V)",
        fc="#FFF1F2",
        ec="#E11D48",
        title_color="#9F1239",
    )
    draw_pin(ax, 23.5, 48.2, "IN+", align="left", color="#DC2626")
    draw_pin(ax, 39.0, 49.2, "5V_B", align="right", color="#DC2626")
    draw_pin(ax, 39.0, 46.2, "5V_A", align="right", color="#DC2626")

    draw_box(
        ax,
        23.5,
        32.5,
        15.5,
        9.2,
        "PCT-215 #2 (GND)",
        "五孔并线器\n(公共 GND)",
        fc="#F1F5F9",
        ec="#334155",
        title_color="#0F172A",
    )
    draw_pin(ax, 23.5, 36.2, "IN-", align="left", color="#1E293B")
    draw_pin(ax, 39.0, 37.2, "G_B", align="right", color="#1E293B")
    draw_pin(ax, 39.0, 34.2, "G_A", align="right", color="#1E293B")

    draw_wire(ax, [(19.5, 49.0), (21.5, 49.0), (21.5, 48.2), (23.5, 48.2)], color="#DC2626", lw=3.2)
    draw_wire(ax, [(19.5, 43.5), (21.5, 43.5), (21.5, 36.2), (23.5, 36.2)], color="#1E293B", lw=3.2)

    # 1000uF 16V Filter Cap directly plugged into PCT-215 #1 & #2
    cap_x = 31.2
    draw_wire(ax, [(cap_x, 45.0), (cap_x, 43.8)], color="#DC2626", lw=2.2)
    draw_wire(ax, [(cap_x, 42.3), (cap_x, 41.7)], color="#1E293B", lw=2.2)
    ax.plot([cap_x - 1.4, cap_x + 1.4], [43.8, 43.8], color="#DC2626", lw=2.6, zorder=5)
    ax.add_patch(Rectangle((cap_x - 1.4, 42.3), 2.8, 0.55, facecolor="#0F172A", edgecolor="#0F172A", zorder=5))
    ax.text(cap_x + 1.8, 44.3, "+", ha="left", va="center", fontsize=9.5, fontweight="bold", color="#DC2626")
    ax.text(cap_x + 1.8, 42.4, "-", ha="left", va="center", fontsize=10.5, fontweight="bold", color="#0F172A")
    ax.text(
        12.5,
        34.0,
        "1000µF 16V 电解电容\n(直接插进两排并线器\n长脚+ / 白条-)",
        ha="center",
        va="center",
        fontsize=8.1,
        fontweight="bold",
        color="#7C2D12",
        bbox=dict(boxstyle="round,pad=0.25", facecolor="#FFF7ED", edgecolor="#EA580C"),
        zorder=6,
    )
    draw_wire(ax, [(20.0, 34.0), (23.5, 34.0)], color="#EA580C", lw=1.2, ls=":")

    # 3. GOOUUU ESP32-S3-N16R8 V3
    draw_box(
        ax,
        44.5,
        36.5,
        18.0,
        16.5,
        "GOOUUU ESP32-S3",
        "N16R8 V3 (16M+8M)\nBLE 5.0 + 人脸识别\n预留屏脚: G38~42,47\n禁占: G35 / 36 / 37",
        fc="#EFF6FF",
        ec="#2563EB",
        title_color="#1E3A8A",
    )
    draw_pin(ax, 44.5, 50.8, "V5IN", align="left", color="#DC2626")
    draw_pin(ax, 44.5, 39.5, "GND", align="left", color="#1E293B")
    draw_pin(ax, 53.5, 36.5, "", align="left", color="#D97706")
    ax.text(53.5, 37.8, "G2 (PWM 舵机信号)", ha="center", va="center", fontsize=8.2, fontweight="bold", color="#B45309", zorder=6)
    draw_pin(ax, 62.5, 44.8, "18P", align="right", color="#0284C7")

    # 4. 套 2A (BY-OV2640-V1.4) Drive Board (Indoor)
    draw_box(
        ax,
        66.8,
        38.0,
        12.0,
        13.5,
        "套 2A 蓝底板",
        "BY-OV2640-V1.4\n弯排针 + 稳压芯片\n内置 24MHz 晶振",
        fc="#F0F9FF",
        ec="#0284C7",
        title_color="#0369A1",
    )
    draw_pin(ax, 66.8, 44.8, "18P", align="left", color="#0284C7")
    draw_pin(ax, 78.8, 44.8, "24P", align="right", color="#0F766E")

    # 5. OV2640 200mm 120° Non-Distortion Camera (Outdoor)
    draw_box(
        ax,
        83.5,
        38.5,
        16.5,
        12.5,
        "OV2640 摄像头",
        "200mm 加长排线\n120° 无畸变镜头\n(无损装于门外猫眼/门边)",
        fc="#FFFBEB",
        ec="#D97706",
        title_color="#92400E",
    )
    draw_pin(ax, 83.5, 44.8, "24P", align="left", color="#0F766E")

    # Wires: GOOUUU <-> 套2A (10cm short Dupont)
    draw_wire(
        ax,
        [(62.5, 44.8), (66.8, 44.8)],
        color="#0284C7",
        lw=3.5,
        label="10cm短母对母\n杜邦线",
        label_pos=(64.6, 48.8),
        label_bg="#E0F2FE",
    )

    # Wire: 套2A <-> OV2640 (200mm FPC)
    draw_wire(
        ax,
        [(78.8, 44.8), (83.5, 44.8)],
        color="#0F766E",
        lw=4.5,
        label="200mm 扁平排线\n(猫眼孔 / 门缝)",
        label_pos=(81.2, 49.0),
        label_bg="#ECFDF5",
    )

    # 6. DS3218 PRO 20KG 270° Servo (Bottom Pull-Wire Setup)
    draw_box(
        ax,
        44.5,
        17.5,
        26.0,
        13.0,
        "DS3218 PRO 20KG 舵机 (270°)",
        "铝支架粘于门把手下方 + 25T 金属圆盘\n大力马/鱼线下拉门把手 (5V 堵转 ~1.8A)\n待机 0° 绳松弛 · 开锁转 ~180° 拉下",
        fc="#F0FDF4",
        ec="#16A34A",
        title_color="#14532D",
    )
    draw_pin(ax, 44.5, 29.0, "VCC (红)", align="left", color="#DC2626")
    draw_pin(ax, 44.5, 19.8, "GND (棕)", align="left", color="#1E293B")
    draw_pin(ax, 53.5, 30.5, "", align="left", color="#D97706")
    ax.text(53.5, 29.2, "Signal (橙/白)", ha="center", va="center", fontsize=8.2, fontweight="bold", color="#B45309", zorder=6)

    # Power wires from PCT-215 to ESP32 & Servo
    draw_wire(ax, [(39.0, 49.2), (41.8, 49.2), (41.8, 50.8), (44.5, 50.8)], color="#DC2626", lw=2.5)
    draw_wire(ax, [(39.0, 46.2), (40.8, 46.2), (40.8, 29.0), (44.5, 29.0)], color="#DC2626", lw=3.6, label="粗线直连 +5V", label_pos=(33.0, 29.0))
    draw_wire(ax, [(39.0, 37.2), (42.5, 37.2), (42.5, 39.5), (44.5, 39.5)], color="#1E293B", lw=2.4)
    draw_wire(ax, [(39.0, 34.2), (39.8, 34.2), (39.8, 19.8), (44.5, 19.8)], color="#1E293B", lw=3.4)

    # Servo Signal Wire (G2 -> Signal)
    draw_wire(
        ax,
        [(53.5, 36.5), (53.5, 30.5)],
        color="#EA580C",
        lw=2.8,
        label="PWM: GPIO2 (50Hz)",
        label_pos=(60.5, 33.5),
        label_bg="#FFF7ED",
    )

    # 7. Pinout Mapping & Safety Box at bottom
    pin_box = FancyBboxPatch(
        (2.0, 1.5),
        98.0,
        13.5,
        boxstyle="round,pad=0.3,rounding_size=1.0",
        facecolor="#F8FAFC",
        edgecolor="#334155",
        linewidth=1.5,
        zorder=3,
    )
    ax.add_patch(pin_box)
    ax.text(
        3.8,
        13.0,
        "GOOUUU ESP32-S3-N16R8 V3 <-> 套 2A (BY-OV2640-V1.4) 逐脚映射 & 安全核对：",
        ha="left",
        va="center",
        fontsize=10.2,
        fontweight="bold",
        color="#0F172A",
        zorder=4,
    )
    ax.text(
        4.2,
        7.3,
        "• 摄像头 10cm 短线直连：3V3→3V3 | GND→GND | SDA→G4 | SCL→G5 | VS→G6 | HS→G7 | PCLK→G15 | D0→G16 | D1→G17 | D2→G18 | D3→G8 | D4→G9 | D5→G10 | D6→G11 | D7→G12 | RST→G13 | PWDN→G14\n"
        "• 套 2A 自带 24MHz 有源晶振 (Y1)，无需接 XCLK；底板 FLASH 补光灯脚暂悬空；舵机信号线接 G2（严禁把舵机红线接在开发板 3V3 或 V5IN 上取电）。\n"
        "• 未来扩展已预留干净 SPI 彩屏引脚：G38 / G39 / G40 / G41 / G42 / G47（加按键/门磁可用 G1 / G21）；内部 Octal PSRAM 占用的 G35 / G36 / G37 严禁使用。\n"
        "• Type-C 取电安全提醒：如使用带调压按键的 PD 诱骗板，务必先空载确认输出为 5V 后锁定按键并贴胶带封住，再接入开发板与舵机！",
        ha="left",
        va="center",
        fontsize=8.5,
        color="#1E293B",
        linespacing=1.5,
        zorder=4,
    )

    plt.tight_layout(pad=0.5)
    fig.savefig(png_path, dpi=300, bbox_inches="tight")
    fig.savefig(svg_path, bbox_inches="tight")
    plt.close(fig)

    print(f"PNG: {png_path} ({png_path.stat().st_size} bytes)")
    print(f"SVG: {svg_path} ({svg_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
