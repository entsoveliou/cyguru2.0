"""
Generates Cyguru_SOC_Playbook.xlsx with 3 sheets:
  Sheet 1 — SOC Rules
  Sheet 2 — Investigation Playbooks
  Sheet 3 — MITRE Coverage
Run: python generate_playbook.py
Requires: pip install openpyxl
"""
import sys
from pathlib import Path

try:
    import openpyxl
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter
except ImportError:
    print("openpyxl not found. Install it with: pip install openpyxl")
    sys.exit(1)

# Add backend to path so we can import important_rules
backend = Path(__file__).parent / "backend"
sys.path.insert(0, str(backend))

from app.services.important_rules import IMPORTANT_RULES  # noqa: E402

OUT = Path(__file__).parent / "Cyguru_SOC_Playbook.xlsx"

# ── colour palette ───────────────────────────────────────────────────────────
DARK_BG   = "0D1421"
CARD_BG   = "131D2D"
HDR_BG    = "182438"
CRITICAL  = "EF4444"
HIGH      = "F97316"
MEDIUM    = "F59E0B"
LOW       = "3B82F6"
HEALTHY   = "22C55E"
TX_PRI    = "E5E7EB"
TX_SEC    = "94A3B8"
TX_MUT    = "64748B"
BORDER_C  = "243247"

SEV_COLORS = {"critical": CRITICAL, "high": HIGH, "medium": MEDIUM, "low": LOW}

THIN = Side(style="thin", color=BORDER_C)
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)
HDR_FONT = Font(bold=True, color=TX_PRI, name="Segoe UI", size=9)
CELL_FONT = Font(color=TX_PRI, name="Segoe UI", size=9)
MUTED_FONT = Font(color=TX_SEC, name="Segoe UI", size=9)
WRAP = Alignment(wrap_text=True, vertical="top")
CENTER = Alignment(horizontal="center", vertical="top")


def _fill(hex_color: str) -> PatternFill:
    return PatternFill(fill_type="solid", fgColor=hex_color)


def _hdr_row(ws, row: int, cols: list[str]):
    for c, label in enumerate(cols, 1):
        cell = ws.cell(row=row, column=c, value=label)
        cell.font = HDR_FONT
        cell.fill = _fill(HDR_BG)
        cell.border = BORDER
        cell.alignment = CENTER


def _write_cell(ws, row: int, col: int, value, color: str = TX_PRI, wrap: bool = False):
    cell = ws.cell(row=row, column=col, value=value)
    cell.font = Font(color=color, name="Segoe UI", size=9)
    cell.border = BORDER
    cell.alignment = WRAP if wrap else Alignment(vertical="top")
    return cell


def sheet1_soc_rules(wb):
    ws = wb.create_sheet("SOC Rules")
    ws.sheet_view.showGridLines = False
    ws.sheet_properties.tabColor = CRITICAL

    cols = ["Rule ID", "Level / Severity", "Category", "Description", "MITRE IDs", "Analysis Owner", "Priority", "Notes"]
    _hdr_row(ws, 1, cols)

    sev_order = {"critical": 0, "high": 1, "medium": 2}
    rules = sorted(IMPORTANT_RULES.items(), key=lambda x: (sev_order.get(x[1]["severity"], 9), int(x[0])))

    for r, (rule_id, meta) in enumerate(rules, 2):
        sev = meta["severity"]
        sc = SEV_COLORS.get(sev, TX_PRI)
        row_fill = _fill("0F1929" if r % 2 == 0 else CARD_BG)
        priority = "P1" if sev == "critical" else "P2" if sev == "high" else "P3"

        for c in range(1, 9):
            ws.cell(row=r, column=c).fill = row_fill

        _write_cell(ws, r, 1, rule_id, TX_PRI)
        ws.cell(row=r, column=1).font = Font(bold=True, color=HEALTHY, name="Courier New", size=9)

        sev_cell = _write_cell(ws, r, 2, f"{sev.upper()}")
        sev_cell.font = Font(bold=True, color=sc, name="Segoe UI", size=9)
        sev_cell.alignment = CENTER

        _write_cell(ws, r, 3, meta["category"], TX_SEC)
        _write_cell(ws, r, 4, meta["description"], TX_PRI, wrap=True)
        _write_cell(ws, r, 5, ", ".join(meta["mitre"]) if meta["mitre"] else "—", LOW)

        # Analysis owner by category
        category = meta["category"].lower()
        if "credential" in category or "injection" in category:
            owner = "Tier 2 / DFIR"
        elif "exploit" in category or "critical" in sev:
            owner = "Tier 2"
        elif "domain" in category or "privilege" in category:
            owner = "Tier 2"
        else:
            owner = "Tier 1 SOC"
        _write_cell(ws, r, 6, owner, TX_SEC)

        prio_cell = _write_cell(ws, r, 7, priority)
        prio_cell.font = Font(bold=True, color=sc, name="Segoe UI", size=9)
        prio_cell.alignment = CENTER

        _write_cell(ws, r, 8, "", TX_MUT)

    ws.column_dimensions["A"].width = 10
    ws.column_dimensions["B"].width = 14
    ws.column_dimensions["C"].width = 28
    ws.column_dimensions["D"].width = 60
    ws.column_dimensions["E"].width = 25
    ws.column_dimensions["F"].width = 18
    ws.column_dimensions["G"].width = 10
    ws.column_dimensions["H"].width = 25
    ws.row_dimensions[1].height = 20
    ws.freeze_panes = "A2"
    return ws


def sheet2_playbooks(wb):
    ws = wb.create_sheet("Investigation Playbooks")
    ws.sheet_view.showGridLines = False
    ws.sheet_properties.tabColor = HIGH

    max_steps = max(len(m["analysis_steps"]) for m in IMPORTANT_RULES.values())
    step_cols = [f"Step {i+1}" for i in range(max_steps)]
    cols = ["Rule ID", "Category", "Severity", "Description"] + step_cols + ["Escalation Level"]
    _hdr_row(ws, 1, cols)

    sev_order = {"critical": 0, "high": 1, "medium": 2}
    rules = sorted(IMPORTANT_RULES.items(), key=lambda x: (sev_order.get(x[1]["severity"], 9), int(x[0])))

    for r, (rule_id, meta) in enumerate(rules, 2):
        sev = meta["severity"]
        sc = SEV_COLORS.get(sev, TX_PRI)
        row_fill = _fill("0F1929" if r % 2 == 0 else CARD_BG)

        for c in range(1, len(cols) + 1):
            ws.cell(row=r, column=c).fill = row_fill

        ws.cell(row=r, column=1, value=rule_id).font = Font(bold=True, color=HEALTHY, name="Courier New", size=9)
        ws.cell(row=r, column=1).border = BORDER

        _write_cell(ws, r, 2, meta["category"], TX_SEC)
        sev_c = _write_cell(ws, r, 3, sev.upper())
        sev_c.font = Font(bold=True, color=sc, name="Segoe UI", size=9)
        sev_c.alignment = CENTER
        _write_cell(ws, r, 4, meta["description"], TX_PRI, wrap=True)

        for i, step in enumerate(meta["analysis_steps"]):
            _write_cell(ws, r, 5 + i, step, TX_SEC, wrap=True)

        # Fill remaining step cells
        for i in range(len(meta["analysis_steps"]), max_steps):
            _write_cell(ws, r, 5 + i, "", TX_MUT)

        escalation = "Tier 3 / CIRT" if sev == "critical" else "Tier 2" if sev == "high" else "Tier 1"
        esc_c = _write_cell(ws, r, 5 + max_steps, escalation)
        esc_c.font = Font(bold=True, color=sc, name="Segoe UI", size=9)
        esc_c.alignment = CENTER

    ws.column_dimensions["A"].width = 10
    ws.column_dimensions["B"].width = 28
    ws.column_dimensions["C"].width = 12
    ws.column_dimensions["D"].width = 50
    for i in range(max_steps):
        ws.column_dimensions[get_column_letter(5 + i)].width = 45
    ws.column_dimensions[get_column_letter(5 + max_steps)].width = 18
    ws.freeze_panes = "A2"
    return ws


def sheet3_mitre(wb):
    ws = wb.create_sheet("MITRE Coverage")
    ws.sheet_view.showGridLines = False
    ws.sheet_properties.tabColor = LOW

    # Build MITRE coverage map
    coverage: dict[str, dict] = {}
    for rule_id, meta in IMPORTANT_RULES.items():
        for mid in meta["mitre"]:
            if mid not in coverage:
                coverage[mid] = {"rules": [], "severities": set()}
            coverage[mid]["rules"].append(rule_id)
            coverage[mid]["severities"].add(meta["severity"])

    # Map MITRE IDs to tactic names (simplified, commonly known)
    TACTIC_MAP = {
        "T1003": "Credential Access", "T1021": "Lateral Movement",
        "T1046": "Discovery", "T1047": "Execution",
        "T1055": "Defense Evasion", "T1059": "Execution",
        "T1068": "Privilege Escalation", "T1070": "Defense Evasion",
        "T1082": "Discovery", "T1095": "Command & Control",
        "T1106": "Execution", "T1110": "Credential Access",
        "T1112": "Defense Evasion", "T1113": "Collection",
        "T1114": "Collection", "T1136": "Persistence",
        "T1140": "Defense Evasion", "T1190": "Initial Access",
        "T1203": "Execution", "T1204": "Execution",
        "T1207": "Defense Evasion", "T1210": "Lateral Movement",
        "T1212": "Credential Access", "T1218": "Defense Evasion",
        "T1484": "Privilege Escalation", "T1518": "Discovery",
        "T1531": "Impact", "T1546": "Persistence",
        "T1548": "Privilege Escalation", "T1555": "Credential Access",
        "T1560": "Collection", "T1562": "Defense Evasion",
        "T1569": "Execution", "T1574": "Persistence",
        "T1578": "Defense Evasion",
    }

    def _tactic(mid: str) -> str:
        base = mid.split(".")[0]
        return TACTIC_MAP.get(base, "Unknown")

    cols = ["MITRE ID", "Tactic", "Rules Covering It", "Rule Count", "Max Severity"]
    _hdr_row(ws, 1, cols)

    rows = sorted(coverage.items(), key=lambda x: (-len(x[1]["rules"]), x[0]))
    for r, (mid, info) in enumerate(rows, 2):
        sevs = info["severities"]
        max_sev = "critical" if "critical" in sevs else "high" if "high" in sevs else "medium"
        sc = SEV_COLORS.get(max_sev, TX_PRI)
        row_fill = _fill("0F1929" if r % 2 == 0 else CARD_BG)

        for c in range(1, 6):
            ws.cell(row=r, column=c).fill = row_fill

        mid_c = ws.cell(row=r, column=1, value=mid)
        mid_c.font = Font(bold=True, color=HEALTHY, name="Courier New", size=9)
        mid_c.border = BORDER

        _write_cell(ws, r, 2, _tactic(mid), TX_SEC)
        _write_cell(ws, r, 3, ", ".join(sorted(info["rules"])), LOW, wrap=True)
        cnt_c = _write_cell(ws, r, 4, len(info["rules"]))
        cnt_c.font = Font(bold=True, color=TX_PRI, name="Segoe UI", size=9)
        cnt_c.alignment = CENTER
        sev_c = _write_cell(ws, r, 5, max_sev.upper())
        sev_c.font = Font(bold=True, color=sc, name="Segoe UI", size=9)
        sev_c.alignment = CENTER

    ws.column_dimensions["A"].width = 14
    ws.column_dimensions["B"].width = 24
    ws.column_dimensions["C"].width = 60
    ws.column_dimensions["D"].width = 12
    ws.column_dimensions["E"].width = 14
    ws.freeze_panes = "A2"
    return ws


def main():
    wb = openpyxl.Workbook()
    wb.remove(wb.active)   # remove default empty sheet

    sheet1_soc_rules(wb)
    sheet2_playbooks(wb)
    sheet3_mitre(wb)

    # Set default active sheet to SOC Rules
    wb.active = wb["SOC Rules"]

    wb.save(OUT)
    print(f"Saved: {OUT}")
    print(f"  Sheet 1 — SOC Rules:            {len(IMPORTANT_RULES)} rules")
    print(f"  Sheet 2 — Investigation Playbooks: {len(IMPORTANT_RULES)} playbooks")
    mitre_count = len({m for meta in IMPORTANT_RULES.values() for m in meta['mitre']})
    print(f"  Sheet 3 — MITRE Coverage:        {mitre_count} unique techniques")


if __name__ == "__main__":
    main()
