# ABI Baseline Files

ABI Baseline Files allow us to monitor changes to the ABI of our three libraries that
are usually used for external linking (wiretap, wsutil and wireshark). This is done in
order to guarantee that during Major.Minor release cycles breaks in the ABI compatibility
do not occur.

SPDX-License-Identifier: GPL-2.0-or-later

## Overview

Wireshark uses [libabigail](https://sourceware.org/libabigail/) to check ABI
compatibility between releases. This helps ensure that plugins and applications
built against older library versions continue to work with newer releases.

libabigail is so far only available for ELF binaries that are accompanied by the DWARF
file format for debug information. Therefore we can only do this reliably on Linux for
now. This will leave holes for Windows/macOS, but the vast majority of issues will still
be caught.

## Libraries Tracked

- **libwsutil** - Utility functions library
- **libwiretap** - Capture file I/O library
- **libwireshark** (epan) - Packet dissection engine

## ABI Compatibility Policy

| Release Type | ABI Must Be Compatible | Notes |
|--------------|------------------------|-------|
| Major (4.x -> 5.x) | No | Can break freely |
| Minor (4.6 -> 4.7) | Yes | Must maintain backward compatibility |
| Patch (4.7.0 -> 4.7.1) | Yes | Must maintain; can restore if previous patch broke |
| Security fix | Override | May break ABI with maintainer approval |

For every new major.minor version (4.6.x, 4.7.x, ...) a set of dump files must be added
to the dev-libs repository. The script create_abi_dump.sh uses docker to create those
dumbs on any system allowing for cross-architecture docker runs (macOS, Linux).

## Directory Structure

```
tools/abi/
├── README.md            # This file
├── check_abi_report.py  # Helper utility for performing a check
├── create_abi_dump.sh   # Helper utility for creating the baseline dumps
```

## Creating Baselines

At each x.y.0 release, generate new baselines:

```bash
# Go to a fresh checkout of Wireshark Src code
cd wireshark

# Run the dump utility for each version/architecture
tools/abi/create_abi_dump.sh vX.Y.0 arm64
tools/abi/create_abi_dump.sh vX.Y.0 amd64

# Commit the baseline
git add ../abi/vX.Y.0_arm64/ ../abi/vX.Y.0_amd64/
git commit -m "Add ABI baseline for X.Y"
```

## Local ABI Checking

Developers can check ABI compatibility locally:

```bash
mkdir build && cd build
cmake -GNinja -DENABLE_ABI_CHECK=ON ..
ninja wsutil wiretap epan
ninja abi-check
```

## CI/CD Integration

The GitLab CI pipeline automatically runs ABI checks on merge requests:

1. Builds the libraries from the merge request
2. Compares against the baseline for the current major.minor version
3. Reports any ABI changes (additions, removals, modifications)
4. Fails the check if breaking changes are detected

The job is configured with `allow_failure: true`, enabling maintainers to
merge security fixes that intentionally break ABI.

## Requirements

- **libabigail** package installed (provides `abidiff`, `abidw`)
  - Ubuntu/Debian: `apt install abigail-tools`
  - Fedora: `dnf install libabigail`
  - macOS: `brew install libabigail`

- Libraries must be built with debug information:
  - `CMAKE_BUILD_TYPE=Debug` or `RelWithDebInfo` (default)

## Understanding ABI Reports

The `abidiff` tool reports several types of changes:

- **Removed functions/variables** - Breaking change, will cause link errors
- **Changed functions** - Breaking change if signature differs
- **Added functions/variables** - Compatible, new functionality

Example output:
```
Functions changes summary: 0 Removed, 2 Changed, 5 Added functions
Variables changes summary: 0 Removed, 0 Changed, 1 Added variable
```

## Suppressing False Positives

If `abidiff` reports changes that are known to be safe, you can create
suppression files. Contact the development team for guidance.

## References

- [Libabigail Documentation](https://sourceware.org/libabigail/manual/)
- [abidiff Manual](https://sourceware.org/libabigail/manual/abidiff.html)
- [abidw Manual](https://sourceware.org/libabigail/manual/abidw.html)
