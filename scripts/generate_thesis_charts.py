import matplotlib.pyplot as plt
import numpy as np

plt.rcParams["font.sans-serif"] = "DejaVu Sans"
plt.rcParams["axes.edgecolor"] = "#333333"
plt.rcParams["axes.linewidth"] = 0.8

techniques = [
    "T1547.001\n(Registry Run Keys)",
    "T1059.001\n(Encoded PowerShell)",
    "T1562.001\n(Defender Tampering)",
    "T1053.005\n(Scheduled Task)",
    "T1003.001\n(LSASS Dump)"
]

mttd_values = [23.21, 39.14, 15.80, 61.94, 36.39]
global_mean_mttd = 38.91

agents = ["Sysmon64.exe\n(PID: 2464)", "winlogbeat.exe\n(PID: 3560)"]
ram_mb = [2.48, 11.30]
cpu_sec = [60.23, 162.92]

# Wykres 1: Średni czas detekcji (MTTD)
fig, ax = plt.subplots(figsize=(10, 5.5), dpi=300)
colors = ["#2b5c8f", "#3474b4", "#3d8cd9", "#2b5c8f", "#1f456e"]
bars = ax.bar(techniques, mttd_values, color=colors, width=0.52, edgecolor="#1a1a1a", linewidth=0.7, zorder=3)

ax.axhline(global_mean_mttd, color="#d9534f", linestyle="--", linewidth=1.6, zorder=4,
           label=f"Średni MTTD dla całego potoku (N=180): {global_mean_mttd:.2f} s")
ax.axhline(60.0, color="#777777", linestyle=":", linewidth=1.3, zorder=4,
           label="Interwał harmonogramu reguł Elastic Security (60,00 s)")

for bar in bars:
    height = bar.get_height()
    ax.annotate(f"{height:.2f} s",
                xy=(bar.get_x() + bar.get_width() / 2, height),
                xytext=(0, 5), textcoords="offset points",
                ha="center", va="bottom", fontsize=10, fontweight="bold", color="#1a1a1a")

ax.set_title("Średni czas wykrycia incydentu (MTTD) w podziale na techniki MITRE ATT&CK",
             fontsize=12.5, fontweight="bold", pad=16, color="#111111")
ax.set_ylabel("Czas detekcji MTTD [s]", fontsize=11, fontweight="bold", color="#222222")
ax.set_ylim(0, 78)
ax.grid(axis="y", linestyle="--", alpha=0.45, zorder=0)
ax.spines["top"].set_visible(False)
ax.spines["right"].set_visible(False)
ax.legend(frameon=True, facecolor="#f9f9f9", edgecolor="#cccccc", fontsize=9.5, loc="upper left")

plt.tight_layout()
plt.savefig("wykres_mttd.png", dpi=300)
plt.close()

# Wykres 2: Zużycie zasobów agentów na WIN10-CLIENT
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 4.6), dpi=300)

bars_ram = ax1.bar(agents, ram_mb, color=["#2e7d32", "#4caf50"], width=0.45, edgecolor="#1a1a1a", linewidth=0.7, zorder=3)
for bar in bars_ram:
    h = bar.get_height()
    ax1.annotate(f"{h:.2f} MB",
                 xy=(bar.get_x() + bar.get_width() / 2, h),
                 xytext=(0, 5), textcoords="offset points",
                 ha="center", va="bottom", fontsize=10, fontweight="bold")

ax1.set_title("Alokacja pamięci operacyjnej (Working Set)", fontsize=11, fontweight="bold", pad=12)
ax1.set_ylabel("Zużycie pamięci RAM [MB]", fontsize=10.5, fontweight="bold")
ax1.set_ylim(0, 14.5)
ax1.grid(axis="y", linestyle="--", alpha=0.45, zorder=0)
ax1.spines["top"].set_visible(False)
ax1.spines["right"].set_visible(False)

bars_cpu = ax2.bar(agents, cpu_sec, color=["#ef6c00", "#ffa726"], width=0.45, edgecolor="#1a1a1a", linewidth=0.7, zorder=3)
for bar in bars_cpu:
    h = bar.get_height()
    ax2.annotate(f"{h:.2f} s",
                 xy=(bar.get_x() + bar.get_width() / 2, h),
                 xytext=(0, 5), textcoords="offset points",
                 ha="center", va="bottom", fontsize=10, fontweight="bold")

ax2.set_title("Skumulowany czas procesora (CPU Time)", fontsize=11, fontweight="bold", pad=12)
ax2.set_ylabel("Czas CPU [s]", fontsize=10.5, fontweight="bold")
ax2.set_ylim(0, 200)
ax2.grid(axis="y", linestyle="--", alpha=0.45, zorder=0)
ax2.spines["top"].set_visible(False)
ax2.spines["right"].set_visible(False)

fig.suptitle("Narzut zasobów agentów telemetrycznych na stacji końcowej Windows 10",
             fontsize=12.5, fontweight="bold", y=1.02, color="#111111")

plt.tight_layout()
plt.savefig("wykres_zasoby.png", dpi=300, bbox_inches="tight")
plt.close()