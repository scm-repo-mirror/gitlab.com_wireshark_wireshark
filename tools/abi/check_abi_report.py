#!/usr/bin/env python3
"""
Parse abidiff output files and generate a summary report.

This script reads abidiff output from individual library reports and
generates a consolidated summary indicating ABI compatibility status.

Exit codes:
    0 - No ABI changes or only additions (compatible)
    1 - Breaking ABI changes detected (removed/changed symbols)

Usage:
    python3 abi-check-report.py <report_directory>

SPDX-License-Identifier: GPL-2.0-or-later
"""

import sys
import re
from pathlib import Path


def parse_abidiff_output(filepath):
    """
    Parse abidiff output file and categorize changes.

    Returns a dict with:
        - removed: list of removed functions/variables
        - changed: list of changed functions/variables
        - added: list of added functions/variables
        - error: error message if abidiff failed
    """
    changes = {
        'removed': [],
        'changed': [],
        'added': [],
        'error': None
    }

    if not filepath.exists():
        changes['error'] = f"Report file not found: {filepath}"
        return changes

    content = filepath.read_text()

    # Check for abidiff errors
    if 'error:' in content.lower():
        changes['error'] = content.strip()
        return changes

    # Parse removed functions
    removed_pattern = re.compile(
        r"(\d+) Removed function[s]?.*?:(.*?)(?=\d+ (?:Removed|Changed|Added)|$)",
        re.DOTALL
    )
    for match in removed_pattern.finditer(content):
        items = match.group(2).strip()
        if items:
            changes['removed'].extend(
                line.strip() for line in items.split('\n')
                if line.strip() and not line.strip().startswith('[')
            )

    # Parse removed variables
    removed_var_pattern = re.compile(
        r"(\d+) Removed variable[s]?.*?:(.*?)(?=\d+ (?:Removed|Changed|Added)|$)",
        re.DOTALL
    )
    for match in removed_var_pattern.finditer(content):
        items = match.group(2).strip()
        if items:
            changes['removed'].extend(
                line.strip() for line in items.split('\n')
                if line.strip() and not line.strip().startswith('[')
            )

    # Parse changed functions
    changed_pattern = re.compile(
        r"(\d+) Changed function[s]?.*?:(.*?)(?=\d+ (?:Removed|Changed|Added)|$)",
        re.DOTALL
    )
    for match in changed_pattern.finditer(content):
        items = match.group(2).strip()
        if items:
            changes['changed'].extend(
                line.strip() for line in items.split('\n')
                if line.strip() and not line.strip().startswith('[')
            )

    # Parse changed variables
    changed_var_pattern = re.compile(
        r"(\d+) Changed variable[s]?.*?:(.*?)(?=\d+ (?:Removed|Changed|Added)|$)",
        re.DOTALL
    )
    for match in changed_var_pattern.finditer(content):
        items = match.group(2).strip()
        if items:
            changes['changed'].extend(
                line.strip() for line in items.split('\n')
                if line.strip() and not line.strip().startswith('[')
            )

    # Parse added functions
    added_pattern = re.compile(
        r"(\d+) Added function[s]?.*?:(.*?)(?=\d+ (?:Removed|Changed|Added)|$)",
        re.DOTALL
    )
    for match in added_pattern.finditer(content):
        items = match.group(2).strip()
        if items:
            changes['added'].extend(
                line.strip() for line in items.split('\n')
                if line.strip() and not line.strip().startswith('[')
            )

    # Parse added variables
    added_var_pattern = re.compile(
        r"(\d+) Added variable[s]?.*?:(.*?)(?=\d+ (?:Removed|Changed|Added)|$)",
        re.DOTALL
    )
    for match in added_var_pattern.finditer(content):
        items = match.group(2).strip()
        if items:
            changes['added'].extend(
                line.strip() for line in items.split('\n')
                if line.strip() and not line.strip().startswith('[')
            )

    return changes


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <report_directory>", file=sys.stderr)
        return 2

    report_dir = Path(sys.argv[1])
    if not report_dir.is_dir():
        print(f"Error: {report_dir} is not a directory", file=sys.stderr)
        return 2

    libraries = ['wsutil', 'wiretap', 'wireshark']
    has_breaking = False
    has_changes = False

    print("=" * 60)
    print("ABI Compatibility Report")
    print("=" * 60)
    print()

    for lib in libraries:
        report_file = report_dir / f"{lib}.txt"
        changes = parse_abidiff_output(report_file)

        lib_display = f"lib{lib}"

        if changes['error']:
            print(f"ERROR: {lib_display}")
            print(f"  {changes['error']}")
            print()
            continue

        removed_count = len(changes['removed'])
        changed_count = len(changes['changed'])
        added_count = len(changes['added'])

        if removed_count > 0 or changed_count > 0:
            print(f"BREAKING: {lib_display}")
            has_breaking = True
            has_changes = True

            if removed_count > 0:
                print(f"  Removed symbols: {removed_count}")
                for item in changes['removed'][:5]:  # Show first 5
                    print(f"    - {item}")
                if removed_count > 5:
                    print(f"    ... and {removed_count - 5} more")

            if changed_count > 0:
                print(f"  Changed symbols: {changed_count}")
                for item in changes['changed'][:5]:  # Show first 5
                    print(f"    - {item}")
                if changed_count > 5:
                    print(f"    ... and {changed_count - 5} more")

        elif added_count > 0:
            print(f"INFO: {lib_display} - {added_count} new symbols (compatible)")
            has_changes = True

        else:
            print(f"OK: {lib_display} - no ABI changes")

        print()

    print("=" * 60)
    if has_breaking:
        print("RESULT: ABI breaking changes detected!")
        print("        Merge requires maintainer approval.")
        return 1
    elif has_changes:
        print("RESULT: ABI compatible (additions only)")
        return 0
    else:
        print("RESULT: No ABI changes")
        return 0


if __name__ == '__main__':
    sys.exit(main())
