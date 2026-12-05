"""Generate MG996R door-mount L-bracket (STL/STEP), lever arm (STL), and 2D engineering drawing."""

from pathlib import Path
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Circle, FancyBboxPatch, Polygon as MplPolygon, Rectangle, Wedge as MplWedge

from build123d import (
    Align,
    Box,
    BuildPart,
    BuildSketch,
    Cylinder,
    Plane,
    Polygon,
    Pos,
    export_step,
    export_stl,
    extrude,
)

plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False


def make_gusset_rib(x_center: float) -> object:
    """Create a triangular gusset rib on Plane.YZ extruded 4 mm along X."""
    with BuildPart() as part:
        with BuildSketch(Plane.YZ.offset(x_center - 2.0)):
            Polygon((4.0, 56.0), (38.0, 56.0), (4.0, 20.0))
        extrude(amount=4.0)
    solid = part.part
    bb = solid.bounding_box()
    assert abs((bb.max.X - bb.min.X) - 4.0) < 0.01, f"Unexpected rib X size: {bb}"
    assert bb.min.Y >= 3.99 and bb.max.Y <= 38.01, f"Unexpected rib Y bounds: {bb}"
    assert bb.min.Z >= 19.99 and bb.max.Z <= 56.01, f"Unexpected rib Z bounds: {bb}"
    return solid


def build_bracket():
    """Build the 3M-VHB door-mount L-bracket for an MG996R servo."""
    # Door-bonding base plate: 70(X) x 4(Y) x 60(Z), back face at Y=0
    base_plate = Pos(0, 2.0, 30.0) * Box(70.0, 4.0, 60.0)

    # Top servo flange: 68(X) x 40(Y) x 4(Z), extending Y=0..40 (36mm overhang) at Z=56..60
    servo_flange = Pos(0, 20.0, 58.0) * Box(68.0, 40.0, 4.0)

    # Side triangular gusset ribs (X=-32 and X=+32, clear of cutout and M4 holes)
    rib_left = make_gusset_rib(-32.0)
    rib_right = make_gusset_rib(32.0)

    bracket = base_plate + servo_flange + rib_left + rib_right

    # Rectangular cutout 41.5 x 20.5 centered at (0, 22.0) on the overhang
    cutout_center_y = 22.0
    servo_cutout = Pos(0, cutout_center_y, 58.0) * Box(41.5, 20.5, 10.0)
    bracket = bracket - servo_cutout

    # 4x Ø4.2 mm mounting holes at 49.5 x 10.0 mm pitch around cutout center
    for dx in (-49.5 / 2.0, 49.5 / 2.0):
        for dy in (-10.0 / 2.0, 10.0 / 2.0):
            hole = Pos(dx, cutout_center_y + dy, 58.0) * Cylinder(radius=2.1, height=10.0)
            bracket = bracket - hole

    return bracket


def build_lever_arm():
    """Build a 50 mm center-to-tip parametric lever arm for MG996R."""
    # Hub at (0,0), rounded tip centered at (44,0) with R6 => tip reaches X=50.0 mm
    hub = Pos(0, 0, 2.0) * Cylinder(radius=6.0, height=4.0)
    tip = Pos(44.0, 0, 2.0) * Cylinder(radius=6.0, height=4.0)
    body = Pos(22.0, 0, 2.0) * Box(44.0, 12.0, 4.0)
    arm = hub + body + tip

    # Ø6.0 mm spline hub bore
    arm = arm - (Pos(0, 0, 2.0) * Cylinder(radius=3.0, height=10.0))
    # 2x Ø3.2 mm M3 extension/clamping holes at X=25 mm and X=38 mm
    for hx in (25.0, 38.0):
        arm = arm - (Pos(hx, 0, 2.0) * Cylinder(radius=1.6, height=10.0))

    return arm


def draw_dim_h(ax, x1, x2, y, text, text_dy=2.2, color="#1D4ED8"):
    ax.annotate("", xy=(x2, y), xytext=(x1, y), arrowprops=dict(arrowstyle="<->", color=color, lw=1.2))
    ax.plot([x1, x1], [y - 1.5, y + 1.5], color=color, lw=0.9)
    ax.plot([x2, x2], [y - 1.5, y + 1.5], color=color, lw=0.9)
    ax.text((x1 + x2) / 2.0, y + text_dy, text, ha="center", va="center", fontsize=8.5, fontweight="bold", color=color)


def draw_dim_v(ax, y1, y2, x, text, text_dx=3.2, color="#1D4ED8"):
    ax.annotate("", xy=(x, y2), xytext=(x, y1), arrowprops=dict(arrowstyle="<->", color=color, lw=1.2))
    ax.plot([x - 1.5, x + 1.5], [y1, y1], color=color, lw=0.9)
    ax.plot([x - 1.5, x + 1.5], [y2, y2], color=color, lw=0.9)
    ax.text(x + text_dx, (y1 + y2) / 2.0, text, ha="left", va="center", fontsize=8.5, fontweight="bold", color=color)


def draw_engineering_sheet(out_png: Path):
    fig, axes = plt.subplots(2, 2, figsize=(14.5, 10.5), dpi=300)
    fig.patch.set_facecolor("#FFFFFF")
    fig.suptitle(
        "MG996R 免打孔 L 型门锁支架 + 50mm 摆臂 — 2D 工程图与安装动作示意",
        fontsize=15,
        fontweight="bold",
        color="#0F172A",
        y=0.97,
    )

    # 1. Top-Left: Top View (Flange)
    ax = axes[0, 0]
    ax.set_title("俯视图：舵机安装顶板 (Top View)", fontsize=11.5, fontweight="bold", pad=10)
    ax.set_xlim(-50, 55)
    ax.set_ylim(-14, 54)
    ax.set_aspect("equal")
    ax.grid(True, linestyle=":", alpha=0.35)

    # Base plate footprint (Y=0..4, X=-35..35)
    ax.add_patch(Rectangle((-35, 0), 70, 4, facecolor="#CBD5E1", edgecolor="#1E293B", lw=1.5))
    # Flange (Y=0..40, X=-34..34)
    ax.add_patch(Rectangle((-34, 4), 68, 36, facecolor="#E2E8F0", edgecolor="#1E293B", lw=1.8))
    # Gussets
    ax.add_patch(Rectangle((-34, 4), 4, 34, facecolor="#94A3B8", edgecolor="#334155", lw=1.0, alpha=0.7))
    ax.add_patch(Rectangle((30, 4), 4, 34, facecolor="#94A3B8", edgecolor="#334155", lw=1.0, alpha=0.7))
    # Cutout 41.5 x 20.5 centered at (0, 22)
    ax.add_patch(Rectangle((-20.75, 22 - 10.25), 41.5, 20.5, facecolor="#FFFFFF", edgecolor="#DC2626", lw=1.6))
    ax.text(0, 22, "舵机槽\n41.5 × 20.5", ha="center", va="center", fontsize=8.5, fontweight="bold", color="#991B1B")
    # 4x M4 holes
    for dx in (-24.75, 24.75):
        for dy in (-5.0, 5.0):
            ax.add_patch(Circle((dx, 22 + dy), 2.1, facecolor="#FFFFFF", edgecolor="#0F172A", lw=1.4))
    draw_dim_h(ax, -35, 35, -7, "70.0 mm (底板宽)", text_dy=-3.2)
    draw_dim_h(ax, -24.75, 24.75, 45, "49.5 mm (孔距)", text_dy=2.6)
    draw_dim_v(ax, 17, 27, 38, "10.0", text_dx=1.5)
    draw_dim_v(ax, 0, 40, -45, "40.0", text_dx=1.2)
    ax.set_xlabel("X (mm)")
    ax.set_ylabel("Y (mm)")

    # 2. Top-Right: Front View (Door-facing)
    ax = axes[0, 1]
    ax.set_title("主视图：门板贴合底板 (Front View)", fontsize=11.5, fontweight="bold", pad=10)
    ax.set_xlim(-50, 55)
    ax.set_ylim(-10, 72)
    ax.set_aspect("equal")
    ax.grid(True, linestyle=":", alpha=0.35)

    ax.add_patch(Rectangle((-35, 0), 70, 60, facecolor="#E2E8F0", edgecolor="#1E293B", lw=1.8))
    ax.add_patch(Rectangle((-34, 56), 68, 4, facecolor="#CBD5E1", edgecolor="#1E293B", lw=1.5))
    ax.add_patch(Rectangle((-34, 20), 4, 36, facecolor="#94A3B8", edgecolor="#334155", lw=1.2))
    ax.add_patch(Rectangle((30, 20), 4, 36, facecolor="#94A3B8", edgecolor="#334155", lw=1.2))
    ax.text(0, 28, "背面全平面\n3M VHB 无痕胶贴合区\n(70 × 60 mm 零打孔)", ha="center", va="center", fontsize=9.2, fontweight="bold", color="#1E3A8A")
    draw_dim_h(ax, -35, 35, -6, "70.0 mm", text_dy=-2.8)
    draw_dim_v(ax, 0, 60, 40, "60.0 mm", text_dx=1.8)
    ax.set_xlabel("X (mm)")
    ax.set_ylabel("Z (mm)")

    # 3. Bottom-Left: Side View + Lever Arm Detail
    ax = axes[1, 0]
    ax.set_title("侧视图与 50mm 摆臂尺寸 (Side View & Lever Arm)", fontsize=11.5, fontweight="bold", pad=10)
    ax.set_xlim(-18, 72)
    ax.set_ylim(-28, 72)
    ax.set_aspect("equal")
    ax.grid(True, linestyle=":", alpha=0.35)

    # Door line
    ax.plot([0, 0], [-2, 66], color="#64748B", lw=2.5, ls="--")
    ax.text(-4.5, 30, "门板内表面", rotation=90, ha="center", va="center", fontsize=8.5, color="#475569")
    # L-bracket side profile
    ax.add_patch(Rectangle((0, 0), 4, 60, facecolor="#CBD5E1", edgecolor="#1E293B", lw=1.6))
    ax.add_patch(Rectangle((4, 56), 36, 4, facecolor="#CBD5E1", edgecolor="#1E293B", lw=1.6))
    ax.add_patch(MplPolygon([(4, 56), (38, 56), (4, 20)], closed=True, facecolor="#94A3B8", edgecolor="#334155", lw=1.4))
    ax.text(13, 46, "加强筋\n4mm厚", ha="center", va="center", fontsize=8.2, color="#0F172A", fontweight="bold")
    draw_dim_h(ax, 0, 40, 65, "40.0 mm (悬伸总深)", text_dy=2.8)
    draw_dim_v(ax, 0, 60, 44, "60.0 mm", text_dx=1.8)

    # Lever arm inset cleanly below the bracket
    arm_y = -11
    ax.add_patch(FancyBboxPatch((4, arm_y - 4.5), 44, 9, boxstyle="round,pad=0,rounding_size=4.5", facecolor="#FDE68A", edgecolor="#B45309", lw=1.5))
    ax.add_patch(Circle((8.5, arm_y), 2.3, facecolor="#FFFFFF", edgecolor="#0F172A", lw=1.2))
    ax.add_patch(Circle((33.5, arm_y), 1.3, facecolor="#FFFFFF", edgecolor="#0F172A", lw=1.1))
    ax.add_patch(Circle((43.5, arm_y), 1.3, facecolor="#FFFFFF", edgecolor="#0F172A", lw=1.1))
    ax.text(26, arm_y - 9.5, "摆臂: 中心至末端 50.0mm / 宽12mm / 厚4mm\n(Ø6mm 花键孔 + 2×Ø3.2mm 扩展孔)", ha="center", va="center", fontsize=8.0, fontweight="bold", color="#92400E")
    ax.set_xlabel("Y / L (mm)")
    ax.set_ylabel("Z (mm)")

    # 4. Bottom-Right: Motion Schematic (0 deg Standby vs 90 deg Press)
    ax = axes[1, 1]
    ax.set_title("安装配合与安全行程示意 (待机 0° vs 下压 90°)", fontsize=11.5, fontweight="bold", pad=10)
    ax.set_xlim(-20, 120)
    ax.set_ylim(-55, 65)
    ax.set_aspect("equal")
    ax.grid(True, linestyle=":", alpha=0.35)

    # Handle pivot & lever
    ax.add_patch(Circle((65, -25), 9, facecolor="#E2E8F0", edgecolor="#334155", lw=1.8))
    ax.add_patch(FancyBboxPatch((0, -30), 70, 10, boxstyle="round,pad=0,rounding_size=3", facecolor="#CBD5E1", edgecolor="#1E293B", lw=1.8))
    ax.text(30, -25, "室内下压门把手 (水平待机)", ha="center", va="center", fontsize=8.5, fontweight="bold", color="#0F172A")

    # Pressed handle ghost
    ax.plot([65, 8], [-25, -45], color="#94A3B8", lw=6, ls=":", alpha=0.8)
    ax.text(22, -48, "下压后把手开锁位置 (~35°)", ha="center", va="center", fontsize=8.2, color="#475569")

    # Servo body above handle
    ax.add_patch(Rectangle((5, 22), 41, 20, facecolor="#DCFCE7", edgecolor="#16A34A", lw=1.8))
    ax.text(25.5, 32, "MG996R 舵机", ha="center", va="center", fontsize=9, fontweight="bold", color="#14532D")
    # Servo shaft at (14, 28)
    sx, sy = 14, 28
    ax.add_patch(Circle((sx, sy), 3.0, facecolor="#0F172A", zorder=5))

    # Standby arm 0 deg (pointing right/up, completely clear of handle)
    ax.plot([sx, sx + 48], [sy, sy + 12], color="#2563EB", lw=5, solid_capstyle="round")
    ax.text(sx + 50, sy + 14, "待机位 (0°)\n完全脱离把手，不挡手动开门", ha="left", va="center", fontsize=8.5, fontweight="bold", color="#1D4ED8")

    # Work arm ~90 deg (pointing down pressing handle)
    ax.plot([sx, sx], [sy, sy - 48], color="#DC2626", lw=5, solid_capstyle="round")
    ax.text(sx + 4, sy - 36, "工作位 (~90°)\n下压摆臂开门", ha="left", va="center", fontsize=8.5, fontweight="bold", color="#DC2626")

    # Sweep arc
    ax.add_patch(MplWedge((sx, sy), 36, -90, 14, width=0.8, facecolor="#F59E0B", edgecolor="#D97706", alpha=0.35))
    ax.set_xlabel("门板宽度方向 (mm)")
    ax.set_ylabel("高度方向 (mm)")

    plt.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(out_png, dpi=300, bbox_inches="tight")
    plt.close(fig)


def main():
    out_dir = Path(__file__).resolve().parent
    bracket = build_bracket()
    arm = build_lever_arm()

    bracket_stl = out_dir / "mg996r_bracket.stl"
    bracket_step = out_dir / "mg996r_bracket.step"
    arm_stl = out_dir / "mg996r_lever_arm.stl"
    drawing_png = out_dir / "bracket_drawing_2d.png"

    export_stl(bracket, str(bracket_stl))
    export_step(bracket, str(bracket_step))
    export_stl(arm, str(arm_stl))
    draw_engineering_sheet(drawing_png)

    b_bb = bracket.bounding_box()
    a_bb = arm.bounding_box()
    print(f"Bracket bbox: {b_bb.min} -> {b_bb.max}, volume={bracket.volume:.2f} mm^3")
    print(f"LeverArm bbox: {a_bb.min} -> {a_bb.max}, volume={arm.volume:.2f} mm^3")
    for p in (bracket_stl, bracket_step, arm_stl, drawing_png):
        print(f"FILE: {p} ({p.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
