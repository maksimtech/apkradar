"""
APKRadar — Excel input/output module.
Read APK lists from Excel and write audit results to Excel.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

# Leading characters that spreadsheet apps interpret as a formula
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _write_cell(ws, row: int, column: int, value):
    """
    Write a value to a cell without letting strings become formulas.

    Strings are always stored as text. Strings starting with a formula
    prefix also get quotePrefix (Excel's leading apostrophe), so they stay
    text even if the cell is edited or the sheet is exported to CSV.
    """
    cell = ws.cell(row=row, column=column, value=value)
    if isinstance(value, str):
        cell.data_type = "s"
        if value.startswith(FORMULA_PREFIXES):
            cell.quotePrefix = True
    return cell


# First word of a platform label that is not Android: "iOS/iPadOS", "Windows 11".
NON_ANDROID_PLATFORMS = frozenset({
    "apple", "ios", "ipad", "ipados", "iphone", "linux", "mac", "macos", "tvos", "windows",
})


def _is_non_android(platform: str) -> bool:
    """Whether a platform label says the app is not for Android.

    Unknown labels, and any that also names Android ("iOS + AndroidTV"), say no:
    they should not suppress a usable APK.
    """
    label = platform.casefold()
    words = re.findall(r"[a-z]+", label)
    return bool(words) and words[0] in NON_ANDROID_PLATFORMS and "android" not in label


@dataclass
class ExcelRow:
    row_number: int
    app_name: str
    package_name: str
    apk_path: str
    non_android: bool = False

    @property
    def skip_reason(self) -> str:
        if self.non_android:
            return "not an Android app"
        return "" if self.apk_path else "no APK path"


def read_apk_list(path: str) -> list[ExcelRow]:
    """
    Read APK list from Excel file.

    Supported column names (case-insensitive):
    - Package Name / Package / PackageName / Pkg
    - Bundle Identifier, for the rows whose package name is blank or missing
    - APK Path / APK / Path / apk_path
    - App Name / App / Name / app_name
    - Platform Type / Platform / OS

    Args:
        path: Path to Excel file (.xlsx)

    Returns:
        List of ExcelRow objects
    """
    import openpyxl

    wb = openpyxl.load_workbook(path)
    # The first sheet, as the README says — not the active one, which is
    # whichever sheet the file was last saved on.
    ws = wb.worksheets[0]

    # Find header row
    headers = {}
    for col_idx, cell in enumerate(ws[1], 1):
        if cell.value:
            key = str(cell.value).lower().strip().replace(" ", "_")
            headers[key] = col_idx

    # Map known column names
    def find_col(*names):
        for name in names:
            key = name.lower().replace(" ", "_")
            if key in headers:
                return headers[key]
        return None

    pkg_col = find_col("package_name", "package", "packagename", "pkg")
    bundle_col = find_col("bundle_identifier")
    path_col = find_col("apk_path", "apk", "path", "file")
    name_col = find_col("app_name", "app", "name", "title")
    platform_col = find_col("platform_type", "platform", "os")

    rows = []
    for row_idx, row in enumerate(ws.iter_rows(min_row=2, values_only=True), 2):
        pkg = str(row[pkg_col - 1]).strip() if pkg_col and row[pkg_col - 1] else ""
        if not pkg and bundle_col:
            pkg = str(row[bundle_col - 1] or "").strip()
        apk = str(row[path_col - 1]).strip() if path_col and row[path_col - 1] else ""
        name = str(row[name_col - 1]).strip() if name_col and row[name_col - 1] else ""
        platform = str(row[platform_col - 1] or "").strip() if platform_col else ""

        if pkg or apk:
            rows.append(ExcelRow(
                row_number=row_idx,
                app_name=name,
                package_name=pkg,
                apk_path=apk,
                non_android=_is_non_android(platform),
            ))

    return rows


def _counts(result) -> tuple:
    """Trackers, sensitive permissions, transfers — or three blanks.

    Blank for a row with no score, the same way the score cell is: a file that
    was not found, or a row with no file, was not measured to hold zero trackers,
    and a 0 in these columns is summed and charted alongside real counts.
    Measured on 2026-10-09: a registry row whose APK was missing came out as
    `N/A | 0 | 0 | 0`, indistinguishable in the count columns from a clean app.
    """
    if result.score is None:
        return "", "", ""
    return result.tracker_count, result.sensitive_permission_count, len(result.extra_eu_transfers)


def write_results(
    results: list,
    output_path: str,
    input_path: str | None = None,
    rows: list[int] | None = None,
) -> None:
    """
    Write audit results to Excel file.

    If input_path is provided, adds columns to the existing file.
    Otherwise creates a new file.

    Args:
        results: List of ScanResult objects
        output_path: Path to output Excel file
        input_path: Optional path to input Excel file to augment
        rows: The row each result belongs to in `input_path` — the
            `row_number` read_apk_list kept. Without it the results go on
            consecutive rows from 2, which is right only for a list with no
            blank row in it: one blank line used to shift every score after it
            onto the app above.
    """
    import openpyxl
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    if input_path and Path(input_path).exists():
        wb = openpyxl.load_workbook(input_path)
        ws = wb.worksheets[0]   # the sheet read_apk_list read the rows from
        # Find last column
        last_col = ws.max_column + 1
    else:
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "APKRadar Report"
        last_col = 1

        # Write headers
        headers = [
            "App Name", "Package Name", "Format", "Version",
            "Score", "Grade", "Trackers", "Sensitive Permissions",
            "Extra-EU Transfers", "Tracker Names", "SHA256"
        ]
        for col_idx, header in enumerate(headers, 1):
            cell = ws.cell(row=1, column=col_idx, value=header)
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill(fill_type="solid", fgColor="1F4E79")
            cell.alignment = Alignment(horizontal="center")

    # Grade colors
    grade_colors = {
        "GOOD":     "C6EFCE",  # green
        "MODERATE": "FFEB9C",  # yellow
        "POOR":     "FFCC99",  # orange
        "CRITICAL": "FFC7CE",  # red
    }

    row_numbers: range | list[int] = range(2, len(results) + 2)
    if input_path and Path(input_path).exists():
        # Add result columns to existing file
        result_headers = ["Score", "Grade", "Trackers", "Permissions", "Extra-EU", "Tracker Names"]
        for col_idx, header in enumerate(result_headers, last_col):
            cell = ws.cell(row=1, column=col_idx, value=header)
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill(fill_type="solid", fgColor="1F4E79")

        if rows is not None:
            row_numbers = rows
        for row_idx, result in zip(row_numbers, results, strict=True):
            tracker_names = ", ".join(t.name for t in result.trackers)
            values = [
                # Blank, not 0: a zero in this column gets averaged,
                # sorted and charted alongside real scores.
                "" if result.score is None else result.score,
                result.score_label,
                # The counts too — see _counts: a file that was never opened has
                # not been found to hold zero trackers.
                *_counts(result),
                tracker_names,
            ]
            for col_idx, value in enumerate(values, last_col):
                cell = _write_cell(ws, row_idx, col_idx, value)
                if col_idx == last_col + 1:  # Grade column
                    color = grade_colors.get(result.score_label, "FFFFFF")
                    cell.fill = PatternFill(fill_type="solid", fgColor=color)
    else:
        # Write all data
        for row_idx, result in enumerate(results, 2):
            tracker_names = ", ".join(t.name for t in result.trackers)
            values = [
                result.app_name or result.package_name,
                result.package_name,
                # No format for a file that was never opened: "APK" there was
                # the dataclass default, not a reading of the file.
                result.apk_format.upper() if result.score is not None else "",
                result.version_name,
                # Blank, not 0: a zero in this column gets averaged,
                # sorted and charted alongside real scores.
                "" if result.score is None else result.score,
                result.score_label,
                *_counts(result),
                tracker_names,
                result.sha256 or "",   # intera: vedi _print_result in cli.py
            ]
            for col_idx, value in enumerate(values, 1):
                cell = _write_cell(ws, row_idx, col_idx, value)
                if col_idx == 6:  # Grade column
                    color = grade_colors.get(result.score_label, "FFFFFF")
                    cell.fill = PatternFill(fill_type="solid", fgColor=color)

    # Keep the original columns (including Grade) intact for existing reports.
    if any(result.skip_reason for result in results):
        reason_col = ws.max_column + 1
        header = ws.cell(row=1, column=reason_col, value="Skip Reason")
        header.font = Font(bold=True, color="FFFFFF")
        header.fill = PatternFill(fill_type="solid", fgColor="1F4E79")
        for row_idx, result in zip(row_numbers, results, strict=True):
            if result.skip_reason:
                _write_cell(ws, row_idx, reason_col, result.skip_reason)

    # Auto-width columns. The cap of 50 keeps the columns with long tracker
    # lists in check; a SHA-256 digest asks for 64 and below that cap it would
    # come out cut on sight. The value in the cell stays whole either way, but a
    # deliverable in which the digest can only be half read is like printing half
    # of it.
    for col in ws.columns:
        max_length = 0
        col_letter = get_column_letter(col[0].column)
        for cell in col:
            if cell.value:
                max_length = max(max_length, len(str(cell.value)))
        cap = 70 if max_length >= 64 else 50
        ws.column_dimensions[col_letter].width = min(max_length + 4, cap)

    wb.save(output_path)
