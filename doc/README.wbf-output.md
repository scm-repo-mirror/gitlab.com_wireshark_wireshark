Wireshark Binary Format (WBF) Output
=====================================

Table of Contents
-----------------
1. [Overview](#overview)
2. [Usage](#usage)
3. [Command-Line Options](#command-line-options)
4. [File Format Specification](#file-format-specification)
   - [Magic Cookie](#magic-cookie)
   - [Variable-Length Integer Encoding (VarInt)](#variable-length-integer-encoding-varint)
   - [File Header](#file-header)
   - [Packet Records](#packet-records)
   - [Field/Protocol Records](#fieldprotocol-records)
   - [Field Types and Values](#field-types-and-values)
   - [End-of-File Marker](#end-of-file-marker)
5. [Design Rationale](#design-rationale)
6. [Implementation Notes](#implementation-notes)
7. [Reading WBF Files](#reading-wbf-files)

## Overview

The Wireshark Binary Format (WBF) is a compact binary export format for packet dissection data. It provides an efficient alternative to text-based formats like PDML or JSON, optimized for:

- **Machine processing**: Binary format with explicit type information
- **Compact storage**: Variable-length encoding and field dictionary optimization
- **Fast parsing**: Self-describing structure with explicit length fields
- **Complete dissection**: Preserves full protocol tree hierarchy and metadata

## Usage

**IMPORTANT**: WBF produces **binary output**. Always redirect to a file or pipe. Never output directly to the terminal.

### Basic Usage

```bash
# Export capture to WBF format
tshark -r input.pcap -T wbf > output.wbf

# With display filter
tshark -r input.pcap -Y "tcp.port==80" -T wbf > output.wbf

# With protocol filter
tshark -r input.pcap -T wbf -j "tcp ip" > output.wbf

# Exclude raw packet buffers (smaller files)
tshark -r input.pcap -T wbf --wbf-no-buffers > output.wbf

# Exclude column data
tshark -r input.pcap -T wbf --wbf-no-columns > output.wbf

# Include color information
tshark -r input.pcap -T wbf --color > output.wbf
```

## Command-Line Options

### `--wbf-no-buffers`

Excludes raw packet buffers from the output. This significantly reduces file size by omitting:
- Raw packet bytes
- Reassembled/decrypted data buffers

When this option is used:
- The "Buffers included" flag (bit 1) in the file header is set to 0
- Buffer count and buffer data are omitted from packet records
- Buffer reference fields (Buffer Index, Buffer Position, Buffer Length) are omitted from field records (saves space per field)

**Use when**: You only need protocol field metadata and values, not the raw packet bytes.

### `--wbf-no-columns`

Excludes column data from the output. This reduces file size by omitting:
- Column headers from file header
- Column values from each packet record

When this option is used:
- The "Columns included" flag (bit 2) in the file header is set to 0
- Column definitions and all column data are completely omitted

**Use when**: You only need the protocol dissection tree, not the packet list summary information.

**Note**: Column information fields (`_ws.col`) are automatically excluded from the protocol tree to prevent duplicate data transmission. These fields appear only at the top level of the protocol tree and are filtered during export.

### `--color`

Includes packet color filter information in the output. When enabled:
- Packets with color filters will have bit 4 set in their flags
- Foreground and background RGB colors are written after the flags

**Note**: Even if color filters are defined, color information is only written when this option is specified.

## File Format Specification

### Magic Cookie

**Purpose**: Robust file type identification

**Size**: 36 bytes

**Structure**:
- Bytes 0-3: ASCII signature `"WBF\n"` (0x57 0x42 0x46 0x0A)
- Bytes 4-35: SHA256 hash of `"WBF\n"`
  - Hash: `BC0F1594EA025A83AD79772B1F0CDF386515FD1AFC7625578A99ACCF40C912A4`

**Complete Magic Cookie (hex)**:
```
57 42 46 0A BC 0F 15 94 EA 02 5A 83 AD 79 77 2B
1F 0C DF 38 65 15 FD 1A FC 76 25 57 8A 99 AC CF
40 C9 12 A4
```

**Design Rationale**: The 36-byte magic cookie provides sufficient entropy for reliable file type detection by:
- File identification tools (libmagic, `file` command)
- Hex editors and binary analysis tools
- Network protocol analyzers
- Automated file classification systems

The combination of human-readable signature with cryptographic hash ensures extremely low probability of false positives.

### Variable-Length Integer Encoding (VarInt)

**Purpose**: Efficient encoding of variable-length values (counts, lengths, indices)

**Definition**: Throughout this document, "VarInt" refers to standard unsigned LEB128 (Little Endian Base 128) encoding.

**Encoding Structure**:
- Each byte:
  - Bit 7: Continuation flag (1 = more bytes follow, 0 = last byte)
  - Bits 0-6: Data (7 bits per byte)
- Byte order: Little-endian (least significant byte first)
- Maximum value: 0xFFFFFFFF (4,294,967,295)

**Encoding Examples**:

| Value | Hex | Bytes | Encoding |
|-------|-----|-------|----------|
| 0 | 0x00000000 | 1 | `[0x00]` |
| 100 | 0x00000064 | 1 | `[0x64]` |
| 127 | 0x0000007F | 1 | `[0x7F]` |
| 128 | 0x00000080 | 2 | `[0x80, 0x01]` |
| 255 | 0x000000FF | 2 | `[0xFF, 0x01]` |
| 16,383 | 0x00003FFF | 2 | `[0xFF, 0x7F]` |
| 16,384 | 0x00004000 | 3 | `[0x80, 0x80, 0x01]` |
| 0xFFFFFFFF | 0xFFFFFFFF | 5 | `[0xFF, 0xFF, 0xFF, 0xFF, 0x0F]` |

**Size Efficiency**:
- Values 0-127: 1 byte (covers most counts and small lengths)
- Values 128-16,383: 2 bytes (covers typical packet sizes and field counts)
- Values 16,384-2,097,151: 3 bytes
- Values 2,097,152-268,435,455: 4 bytes
- Values 268,435,456-4,294,967,295: 5 bytes

**Design Benefits**:
- Industry standard encoding (Protocol Buffers, WebAssembly, DWARF)
- Optimal space efficiency for network packet metadata
- Simple and well-understood implementation
- No byte-order dependencies (always little-endian encoding)


**String/Bytes Encoding**:
- Strings: VarInt(byte_length) + UTF-8 data
- Empty string: `[0x00]` (1 byte)
- "tcp.port" (8 bytes): `[0x08]` + UTF-8 data (9 bytes total)

### File Header

**Structure**:
```
Magic Cookie       36 bytes     File signature
Flags              1 byte       Bitfield (see below)
Version            1 byte       Format version (currently 1)
Filename Length    VarInt       Length of capture filename in bytes
Filename           variable     UTF-8 encoded capture filename
[Column Headers]   conditional  Only if bit 2 of Flags is set
```

**Flags Byte (bitfield)**:
- Bit 0: Byte order (0 = big-endian, 1 = little-endian)
- Bit 1: Buffers included (0 = no buffers, 1 = buffers included)
- Bit 2: Columns included (0 = no columns, 1 = columns included)
- Bits 3-7: Reserved (must be 0)

**Column Headers** (only if bit 2 of Flags is set):
```
Column Count       VarInt       Number of columns
For each column:
  Column Title Len VarInt       Length of title in bytes
  Column Title     variable     UTF-8 string (e.g., "No.", "Time", "Source")
```

**Important Notes**:
- Column titles are written once in the header, not repeated per packet
- Byte order flag applies to all multi-byte numeric values in the file (except IPv4/IPv6 addresses)
- When buffers are excluded (bit 1 = 0), buffer reference fields in field records are omitted
- When columns are excluded (bit 2 = 0), column headers and all column data are omitted

### Packet Records

Each packet in the capture is written as a packet record. Packets are written sequentially until the end-of-file marker.

**Structure**:
```
Frame Number         4 bytes      Sequential packet number (uint32_t, must be > 0)
Frame Length         VarInt       Original packet length
Captured Length      VarInt       Actually captured length
Interface ID         VarInt       Link-layer interface index
Timestamp Seconds    8 bytes      Unix timestamp (int64_t)
Timestamp Nanosecs   4 bytes      Nanosecond portion (int32_t)
Flags                1 byte       Packet status flags (see below)
[Color Info]         conditional  Only if bit 4 of Flags is set
[Column Data]        conditional  Only if bit 2 of File Header Flags is set
[Buffers]            conditional  Only if bit 1 of File Header Flags is set
Protocol Count       VarInt       Number of top-level protocols
[Protocol Records]   variable     Protocol/field tree (see below)
```

**Packet Flags (bitfield)**:
- Bit 0: Visible (passed display filter)
- Bit 1: Ignored
- Bit 2: Marked by user
- Bit 3: Reference time frame
- Bit 4: Has color information (if set, color data follows)
- Bits 5-7: Reserved (must be 0)

**Color Information** (only if bit 4 of Packet Flags is set):
```
Foreground Color     4 bytes      RGB as 0x00RRGGBB (uint32_t)
Background Color     4 bytes      RGB as 0x00RRGGBB (uint32_t)
```

**Column Data** (only if bit 2 of File Header Flags is set):
```
For each column (count from File Header):
  Column Value Len   VarInt       Length encoding with SAME_AS_PREVIOUS optimization:
                                  - Length = 0: Column has same value as previous packet
                                  - Length > 0: Actual string length + 1, followed by string data
  Column Value       variable     UTF-8 string (only if Length > 0)
```

**Column Value Encoding Details**:
The column encoding uses a length-based SAME_AS_PREVIOUS optimization:
- **Length = 0**: Indicates the column has the same value as in the previous packet. No string data follows.
- **Length = n (n > 0)**: The actual string length is `(n - 1)`. This is followed by the UTF-8 string data.

This optimization significantly reduces file size for captures where many consecutive packets share the same column values (e.g., same source IP, destination IP, or protocol).

**Examples**:
- Empty string: Length = 1 (0 + 1), followed by 0 bytes
- String "TCP" (3 bytes): Length = 4 (3 + 1), followed by "TCP"
- SAME_AS_PREVIOUS: Length = 0, no data follows

**Buffers** (only if bit 1 of File Header Flags is set):
```
Buffer Count         VarInt       Number of buffers
For each buffer:
  Buffer Length      VarInt       Length in bytes
  Buffer Data        variable     Raw bytes
```

**Important Notes**:
- Frame Number must be > 0 (value 0 is reserved for end-of-file marker)
- The majority of buffers length is expected to be encoded with 1 or 2 bytes
- The majority of captures is expected to have a small number of interfaces
- Column caching is maintained across all packets in the file for optimal compression
- Buffers include raw packet data and any reassembled/decrypted data
- First buffer is typically named "Frame" and contains the original packet bytes

### Field/Protocol Records

Each packet contains a protocol tree with top-level protocols followed by nested fields. The tree structure is defined by Protocol Count (for each packet) and Child Count (for each field/protocol).

**Field Dictionary Optimization**:

Fields are identified by a sequential 0-based index. When a field appears for the first time in the **entire capture**, its full definition is written. Subsequent occurrences in **any packet** reference the field by index only.

**SAME_AS_PREVIOUS Optimization** (Version 1+):

When a field value or representation is identical to the previous occurrence of the same field (identified by field index):
- **Value Caching**: Field Type 0x12 (SAME_AS_PREVIOUS) indicates the value is identical to the last occurrence
- **Representation Caching**: Bit 2 in Field Flags indicates representation is identical to the last occurrence
- Both optimizations are independent and can be used together or separately
- Dramatically reduces file size for repeated values (e.g., IP addresses, port numbers, protocol names)

**Field Record Structure** (Sequential Order):
```
1. Field Index          VarInt       Field identification (see below)
2. [Full Definition]    conditional  Only if Field Index is 0xFFFFFFFF
3. [Buffer Reference]   conditional  Only if buffers are included (File Header bit 1)
4. Field Type           1 byte       WBF type identifier (0x12 = SAME_AS_PREVIOUS)
5. [Value Data]         variable     Type-dependent (omitted if Type = 0x12)
6. Field Flags          1 byte       Bitfield (includes child count, see below)
7. [Representation]     WBF String   Only if bit 2 of Flags = 0 (NOT same as previous)
8. [Child Count VarInt] VarInt       Only if Flags bits 3-7 = 31 (child_count >= 31)
9. [Child Records]      variable     Recursive field records (if child count > 0)
```

**Important**: The order is critical for sequential reading:
- Flags must be read first to determine if Representation should be read (bit 2)
- Representation must be read before Child Count VarInt (for sequential parsing)
- Child Count VarInt only follows if escape value (31) is in flags bits 3-7

**Field Index Interpretation**:
- **0xFFFFFFFF**: New field definition follows
- **0x00000000 - 0xFFFFFFFE**: Reference to previously defined field


**Full Definition** (only if Field Index is 0xFFFFFFFF):
```
Actual Index         VarInt       The index to assign (0, 1, 2, ...)
WS Field Type        4 bytes      Wireshark internal field type (uint32_t)
Abbrev Length        VarInt       Length of abbreviation
Abbreviation         variable     UTF-8 string (e.g., "tcp.port", "ip.src")
Display Name Len     VarInt       Length of display name
Display Name         variable     UTF-8 string (e.g., "Source Port")
```

**Buffer Reference** (only if File Header bit 1 is set):
```
Buffer Index         VarInt       Index into packet buffers (1-based, 0 = no reference)
Buffer Position      VarInt       Byte offset within buffer (only if Buffer Index != 0)
Buffer Length        VarInt       Length in bytes (only if Buffer Index != 0)
```

**Buffer Reference Notes**:
- Buffer Index = 0: No buffer reference (e.g., generated fields)
- Buffer Index uses 1-based indexing: 1 = first buffer, 2 = second buffer, etc.
- When Buffer Index = 0, Buffer Position and Buffer Length are **not transmitted** (saves 2-10 bytes per field without buffer reference)
- Buffer Position and Buffer Length are only transmitted and valid when Buffer Index != 0
- Allows direct access to raw field data without tree traversal

**Field Type and Value**:
```
Field Type           1 byte       WBF type identifier (see Field Types section)
[Value Data]         variable     Type-dependent (omitted if Type = 0x12 SAME_AS_PREVIOUS)
```

**Field Type 0x12 (SAME_AS_PREVIOUS)**:
- Indicates the field value is identical to the previous occurrence of this field (by field index)
- No value data is transmitted - reader must retrieve cached value
- Saves significant space for repeated values (e.g., same IP address across packets)
- Independent from representation caching (can have same value but different representation)

**Field Flags (bitfield)** - 1 byte encoding flags and child count:
```
Bit 0: Hidden         0 = visible, 1 = hidden
Bit 1: Generated      0 = real field, 1 = generated by dissector
Bit 2: Same Repr      0 = new representation follows, 1 = same as previous (cached)
Bits 3-7: Child Count 0-30 = direct value, 31 = escape (VarInt follows)
```

**Bit 2 (Same Representation Flag)**:
- When set (1): Representation is identical to previous occurrence, no string is transmitted
- When clear (0): New representation string follows (even if empty)
- Reader must cache last representation per field index
- Saves significant space for repeated representations

**Child Count Optimization**:
- If child_count is 0-30: Encoded directly in flags bits 3-7, no additional VarInt needed (saves 1 byte per field)
- If child_count >= 31: Flags bits 3-7 = 31 (escape value), followed by full VarInt child count
- This optimization saves 1 byte per field for 99% of fields (most fields have < 31 children)

**Representation** (only if Flags bit 2 = 0):
```
Representation       WBF String   UTF-8 display string (VarInt length + data, may be empty)
```

**Child Count VarInt** (only if Flags bits 3-7 = 31):
```
Child Count          VarInt       Actual child count (>= 31)
```

**Field Dictionary Benefits**:
- Field definitions written once per capture, not per packet
- Value caching (SAME_AS_PREVIOUS) eliminates repeated value transmission
- Representation caching eliminates repeated representation strings
- Dramatic space savings for repeated fields across packets
- Sequential 0-based indices enable array-based lookup (O(1) access)
- Common fields like "ip.src", "tcp.port" saved millions of times in large captures

**Example with Optimizations**:
```
Packet 1:
  tcp.port (first occurrence):
    Index=0xFFFFFFFF, Actual=0, Type=..., Abbrev="tcp.port", Display="Source Port", ...
    Type=0x40 (UINT32_1B), Value=0x50 (80), Flags=0x00, Repr="80"
    
  tcp.port (second occurrence - same field, same value, same repr):
    Index=0, Type=0x12 (SAME_AS_PREVIOUS), Flags=0x04 (bit 2 set)
    → Saves ~25 bytes (no value data, no representation string)
  
Packet 2:
  tcp.port (same field, same value 80, same repr "80"):
    Index=0, Type=0x12 (SAME_AS_PREVIOUS), Flags=0x04 (bit 2 set)
    → Total: 3 bytes (1 byte index + 1 byte type + 1 byte flags)
    
  tcp.port (same field, different value 443):
    Index=0, Type=0x41 (UINT32_2B), Value=0xBB01 (443), Flags=0x00, Repr="443"
    → Cache updated with new value and representation
    
  ip.src (first occurrence):
    Index=0xFFFFFFFF, Actual=1, Type=..., Abbrev="ip.src", Display="Source Address", ...
    Type=0x0D (IPv4), Value=0xC0A80101 (192.168.1.1), Flags=0x00, Repr="192.168.1.1"
```

**VarInt Optimization for Field Index**:
- Most captures use only a small number of different fields (typically < 200)
- Field index 0-127 uses only 1 byte (covers first 128 unique fields)
- Since field references occur millions of times, this saves significant space

### Field Types and Values

WBF defines its own type system optimized for binary encoding. Wireshark's internal field types (FT_*) are mapped to WBF types during export.

**Type Identifiers**:
- 0x00: NONE - No value
- 0x01: PROTOCOL - Protocol header bytes
- 0x02: UINT32 - Unsigned 32-bit integer (full 4 bytes)
- 0x03: INT32 - Signed 32-bit integer (full 4 bytes)
- 0x04: UINT64 - Unsigned 64-bit integer (full 8 bytes)
- 0x05: INT64 - Signed 64-bit integer (full 8 bytes)
- 0x06: STRING - UTF-8 text string (variable-length)
- 0x07: BYTES - Raw byte array (variable-length)
- 0x08: BOOLEAN - Boolean value
- 0x09: FLOAT - 32-bit floating point (IEEE 754)
- 0x0A: DOUBLE - 64-bit floating point (IEEE 754)
- 0x0B: ABSOLUTE_TIME - Absolute timestamp
- 0x0C: RELATIVE_TIME - Relative time offset
- 0x0D: IPv4 - IPv4 address
- 0x0E: IPv6 - IPv6 address
- 0x0F: MAC48 - 48-bit MAC address
- 0x10: GUID - GUID/UUID
- 0x11: OID - Object Identifier (ASN.1 OID, etc.)
- **0x12: SAME_AS_PREVIOUS - Value is identical to previous occurrence (no value data follows)**
- 0x20-0x2F: STRING_1 to STRING_16 - Fixed-length strings (1-16 bytes, no length field)
- 0x30-0x3F: BYTES_1 to BYTES_16 - Fixed-length byte arrays (1-16 bytes, no length field)
- 0x40: UINT32_1B - UINT32 optimized to 1 byte (values 0-255)
- 0x41: UINT32_2B - UINT32 optimized to 2 bytes (values 0-65535)
- 0x42: INT32_1B - INT32 optimized to 1 byte (values -128 to 127)
- 0x43: INT32_2B - INT32 optimized to 2 bytes (values -32768 to 32767)
- 0x44: UINT64_1B - UINT64 optimized to 1 byte (values 0-255)
- 0x45: UINT64_2B - UINT64 optimized to 2 bytes (values 0-65535)
- 0x46: UINT64_4B - UINT64 optimized to 4 bytes (values 0-4294967295)
- 0x47: INT64_1B - INT64 optimized to 1 byte (values -128 to 127)
- 0x48: INT64_2B - INT64 optimized to 2 bytes (values -32768 to 32767)
- 0x49: INT64_4B - INT64 optimized to 4 bytes (values -2147483648 to 2147483647)
- 0xFF: OTHER - Unsupported/unknown type

**Wireshark to WBF Type Mapping**:

| Wireshark Field Type | WBF Type | Encoding |
|----------------------|----------|----------|
| FT_BOOLEAN | BOOLEAN (0x08) | Fixed 1 byte |
| FT_UINT8/16/24/32, FT_CHAR, FT_IPXNET, FT_FRAMENUM | UINT32_1B/2B (0x40-0x41) or UINT32 (0x02) | 1-2 bytes (optimized) or 4 bytes |
| FT_INT8/16/24/32 | INT32_1B/2B (0x42-0x43) or INT32 (0x03) | 1-2 bytes (optimized) or 4 bytes |
| FT_UINT40/48/56/64, FT_EUI64 | UINT64_1B/2B/4B (0x44-0x46) or UINT64 (0x04) | 1-4 bytes (optimized) or 8 bytes |
| FT_INT40/48/56/64 | INT64_1B/2B/4B (0x47-0x49) or INT64 (0x05) | 1-4 bytes (optimized) or 8 bytes |
| FT_FLOAT | FLOAT (0x09) | Fixed 4 bytes |
| FT_DOUBLE | DOUBLE (0x0A) | Fixed 8 bytes |
| FT_ABSOLUTE_TIME | ABSOLUTE_TIME (0x0B) | Fixed 12 bytes |
| FT_RELATIVE_TIME | RELATIVE_TIME (0x0C) | Fixed 12 bytes |
| FT_IPv4 | IPv4 (0x0D) | Fixed 4 bytes |
| FT_IPv6 | IPv6 (0x0E) | Fixed 16 bytes |
| FT_ETHER | MAC48 (0x0F) | Fixed 6 bytes |
| FT_GUID | GUID (0x10) | Fixed 16 bytes |
| FT_STRING, FT_STRINGZ, FT_UINT_STRING, FT_STRINGZPAD, FT_STRINGZTRUNC, FT_AX25 | STRING (0x06) or STRING_1-16 (0x20-0x2F) | VarInt length + UTF-8 (if >16 bytes), or fixed 1-16 bytes (no length field) |
| FT_BYTES, FT_UINT_BYTES | BYTES (0x07) or BYTES_1-16 (0x30-0x3F) | VarInt length + raw bytes (if >16 bytes), or fixed 1-16 bytes (no length field) |
| FT_OID, FT_REL_OID, FT_SYSTEM_ID, FT_VINES, FT_FCWWN | OID (0x11) | VarInt length + raw bytes |
| FT_PROTOCOL | PROTOCOL (0x01) | VarInt length + raw bytes |
| FT_NONE, others | NONE (0x00) or OTHER (0xFF) | VarInt 0 (no data) |

**Value Encoding by Type**:

**Special Types**:

| Type | Size | Value Format | Notes |
|------|------|--------------|-------|
| SAME_AS_PREVIOUS (0x12) | 0 | No data | Value identical to previous occurrence; reader retrieves from cache |

**Fixed-Size Types** (no length prefix, data follows immediately after Field Type byte):

| Type | Size | Value Format | Byte Order |
|------|------|--------------|------------|
| NONE (0x00) | 0 | No data | - |
| BOOLEAN (0x08) | 1 | 0=false, 1=true | - |
| UINT32 (0x02) | 4 | uint32_t | System |
| INT32 (0x03) | 4 | int32_t | System |
| UINT64 (0x04) | 8 | uint64_t | System |
| INT64 (0x05) | 8 | int64_t | System |
| FLOAT (0x09) | 4 | IEEE 754 single | System |
| DOUBLE (0x0A) | 8 | IEEE 754 double | System |
| ABSOLUTE_TIME (0x0B) | 12 | int64_t seconds + int32_t nanos | System |
| RELATIVE_TIME (0x0C) | 12 | int64_t seconds + int32_t nanos | System |
| IPv4 (0x0D) | 4 | IPv4 address | System |
| IPv6 (0x0E) | 16 | IPv6 address | Network (big-endian byte array) |
| MAC48 (0x0F) | 6 | MAC address | Transmission order (byte array) |
| GUID (0x10) | 16 | GUID structure | System |

**GUID Structure** (16 bytes):
```
data1: 4 bytes (uint32_t, system byte order)
data2: 2 bytes (uint16_t, system byte order)
data3: 2 bytes (uint16_t, system byte order)
data4: 8 bytes (byte array, no byte order conversion)
```

**Variable-Size Types** (VarInt length prefix, then data):

| Type | Length Encoding | Value Format |
|------|-----------------|--------------|
| STRING (0x06) | VarInt | UTF-8 encoded text (for strings > 16 bytes or empty) |
| BYTES (0x07) | VarInt | Raw byte array (for arrays > 16 bytes or empty) |
| PROTOCOL (0x01) | VarInt | Protocol header bytes |
| OID (0x11) | VarInt | Encoded OID bytes |
| OTHER (0xFF) | VarInt | Usually 0 (no data) |

**Fixed-Length Optimized Types** (no length field):

| Type Range | Type | Size | Value Format |
|------------|------|------|--------------|
| 0x20 | STRING_1 | 1 byte | UTF-8 string, exactly 1 byte |
| 0x21 | STRING_2 | 2 bytes | UTF-8 string, exactly 2 bytes |
| 0x22 | STRING_3 | 3 bytes | UTF-8 string, exactly 3 bytes |
| ... | ... | ... | ... |
| 0x2F | STRING_16 | 16 bytes | UTF-8 string, exactly 16 bytes |
| 0x30 | BYTES_1 | 1 byte | Byte array, exactly 1 byte |
| 0x31 | BYTES_2 | 2 bytes | Byte array, exactly 2 bytes |
| 0x32 | BYTES_3 | 3 bytes | Byte array, exactly 3 bytes |
| ... | ... | ... | ... |
| 0x3F | BYTES_16 | 16 bytes | Byte array, exactly 16 bytes |
| 0x40 | UINT32_1B | 1 byte | Unsigned 32-bit int (value 0-255) |
| 0x41 | UINT32_2B | 2 bytes | Unsigned 32-bit int (value 0-65535) |
| 0x42 | INT32_1B | 1 byte | Signed 32-bit int (value -128 to 127) |
| 0x43 | INT32_2B | 2 bytes | Signed 32-bit int (value -32768 to 32767) |
| 0x44 | UINT64_1B | 1 byte | Unsigned 64-bit int (value 0-255) |
| 0x45 | UINT64_2B | 2 bytes | Unsigned 64-bit int (value 0-65535) |
| 0x46 | UINT64_4B | 4 bytes | Unsigned 64-bit int (value 0-4294967295) |
| 0x47 | INT64_1B | 1 byte | Signed 64-bit int (value -128 to 127) |
| 0x48 | INT64_2B | 2 bytes | Signed 64-bit int (value -32768 to 32767) |
| 0x49 | INT64_4B | 4 bytes | Signed 64-bit int (value -2147483648 to 2147483647) |

**Important Notes**:
- **System byte order**: Determined by bit 0 of Flags in File Header (0=big-endian, 1=little-endian)
- **IP addresses follow system byte order**: IPv4 addresses (4-byte uint32_t) respect the system byte order flag. IPv6 addresses (16-byte array) have no byte-order concerns
- **Fixed-size optimization**: Omitting length prefix for fixed-size types saves 1-5 bytes per field
- **Fixed-length strings/bytes optimization**: Strings and byte arrays of 1-16 bytes use dedicated type codes (0x20-0x2F for strings, 0x30-0x3F for bytes), eliminating the VarInt length field and saving typically 1 byte per value
- **Integer size optimization**: Integer values are encoded using the smallest representation that fits the value, saving 1-7 bytes per field for small values. For example, a UINT64 with value 5 uses 1 byte (UINT64_1B) instead of 8 bytes
- **Value source**: All values are extracted from Wireshark's fvalue system (dissector-interpreted), not raw packet bytes
- **Raw packet data**: Available in Buffer section when buffers are included

### End-of-File Marker

After all packet records, a final marker indicates end of file:

```
End Marker           4 bytes      uint32_t value 0
```

**Design Rationale**:
- Frame numbers in captures are always > 0 (first packet is frame 1)
- A frame number of 0 is impossible and will never appear
- Provides unambiguous end-of-file detection
- Readers can distinguish legitimate EOF from corrupted data
- No reliance on EOF exceptions or byte counting
- Only 4 bytes overhead per file

**Reading Algorithm**:
```
while (true) {
    frame_number = read_uint32()
    if (frame_number == 0) {
        // End of packets reached
        break
    }
    // Read rest of packet record
    ...
}
```

## Design Rationale

### 1. Binary Efficiency
All numeric values stored in native binary format for efficient parsing and reduced file size.

### 2. Variable-Length Encoding
VarInt (LEB128) encoding optimizes for common cases:
- Most values < 128 → 1 byte (covers most counts and small indices)
- Values 128-16,383 → 2 bytes (covers typical packet sizes, field counts)
- Byte-order independent (always little-endian encoding)
- Industry standard, well-understood, simple implementation
- Frame lengths, interface IDs, field indices all benefit significantly

### 3. Field Dictionary Optimization
Field definitions written once per capture, not per packet or per field occurrence:
- Saves 20-50 bytes per field reference
- Multiplied by millions of fields in typical captures
- Sequential 0-based indexing enables O(1) array lookup

### 4. Conditional Sections
Optional sections reduce file size when data is not needed:
- `--wbf-no-buffers`: Omits buffers and buffer references (saves significant space)
- `--wbf-no-columns`: Omits column headers and data
- Color information only written when present

### 5. Fixed-Size Type Optimization
Fixed-size types omit length prefix:
- Saves 1-5 bytes per field
- Common types: integers, floats, addresses, timestamps
- Significant savings in typical captures with thousands of fields

### 6. Byte Order Flexibility
Native byte order for multi-byte values, with explicit flag for reading:
- Writers use native byte order for fixed-size numeric values (maximum efficiency)
- Readers check flag and byte-swap fixed-size values if needed
- VarInt encoding is byte-order independent (always little-endian)
- IPv4/IPv6 follow system byte order (IPv4 as uint32_t, IPv6 as byte array)

### 7. Self-Describing Format
Each field includes type information and metadata:
- No external schema required
- Format is self-documenting
- Extensible through version field

### 8. Hierarchical Structure Preservation
Recursive tree structure preserves exact dissection hierarchy:
- Protocol Count defines top-level protocols
- Child Count defines nested fields
- Enables iterative or recursive parsing

### 9. Complete Metadata
Preserves all Wireshark dissection information:
- Field positions and sizes in packet
- Buffer references for raw data access
- Field flags (hidden, generated)
- Packet status (visible, ignored, marked)
- Color filters
- Timestamps with nanosecond precision
- Interface identification

### 10. SAME_AS_PREVIOUS Optimizations
Two separate caching mechanisms reduce redundant data:

**Field Value Caching** (Type 0x12: WBF_TYPE_SAME_AS_PREVIOUS):
- Caches the last value and representation for each unique field
- When a field's value and representation haven't changed, writes a single type byte (0x12)
- Particularly effective for:
  - Repeated protocol fields (e.g., Ethernet, IP headers in sequential packets)
  - Static values (e.g., protocol versions, flags)
  - Common addresses appearing across many packets
- Saves 5-100+ bytes per repeated field (depending on field type and value)

**Column Value Caching** (Length = 0 encoding):
- Caches the last value for each visible column across all packets
- When a column value matches the previous packet, writes Length = 0 (1 byte VarInt)
- Particularly effective for:
  - Source/destination addresses in conversations
  - Protocol types in filtered captures
  - Static port numbers
  - Time-relative columns
- Typical savings: 10-50 bytes per packet with repeated columns
- Example: A TCP conversation with 1000 packets saves ~40KB just from source/dest IP columns

Both mechanisms maintain their caches throughout the entire file, maximizing compression ratios for repetitive data patterns common in network captures.

## Implementation Notes

### Current Implementation Status

✅ **Fully Implemented**:
- File header with magic cookie, version, flags
- Variable-length integer encoding (VarInt) for all counts, lengths, indices
- Column definitions in header (written once)
- Packet metadata (frame number, lengths, timestamp, interface ID, flags)
- Color information (conditional on --color flag)
- Column data with SAME_AS_PREVIOUS optimization (conditional on --wbf-no-columns)
- Buffer export (conditional on --wbf-no-buffers)
- Recursive protocol tree traversal
- Field dictionary optimization (0-based sequential indices)
- Field value caching with WBF_TYPE_SAME_AS_PREVIOUS (0x12)
- Field metadata (abbreviation, display name, representation)
- Buffer references (conditional on --wbf-no-buffers)
- Field flags (hidden, generated)
- Complete type system with fixed/variable-size encoding
- Protocol filtering support (-j and -J options)
- End-of-file marker (frame number = 0)
- Automatic exclusion of `_ws.col` fields from protocol tree (prevents duplication with column data)

### Performance Characteristics

**Writing Performance**:
- Native byte order for fixed-size values (no conversion overhead)
- VarInt encoding: Simple byte-level bit operations (no byte-order concerns)
- Field dictionary: Hash table lookup on write, array append
- Column field filtering: Optimized to only check top-level protocols (not all fields)
- 1 MB write buffer for efficient I/O batching
- **3.3-4.2x faster export** than PDML (tested with real captures)

**File Size**:
- **Uncompressed**: 4.4-7.1x smaller than PDML
- **Compressed (gzip)**: 2.2-4.0x smaller than PDML
- Field dictionary: Saves 20-50 bytes per field reference
- VarInt: Saves 1-3 bytes per value vs fixed-size (common values < 128 use only 1 byte)
- Fixed-size optimization: Saves length prefix (1-5 bytes) for fixed-size field values
- Optional buffers (`--wbf-no-buffers`): Additional 15-20% size reduction
- Optional columns (`--wbf-no-columns`): Minimal additional savings (~1-2%)

**Reading Performance**:
- Array-based field dictionary: O(1) lookup
- VarInt decoding: Simple byte-level bit operations (no byte-order handling needed)
- Fixed-size types: Direct read with byte-swap if needed, no length parsing
- Self-describing: No external schema lookup

## Reading WBF Files

### Parsing Algorithm

```
1. Read and verify magic cookie (36 bytes)
2. Read flags byte and determine:
   - Byte order (bit 0)
   - Buffers included (bit 1)
   - Columns included (bit 2)
3. Read version byte
4. Read filename (VarInt length + UTF-8 data)
5. If columns included:
   - Read column count (VarInt)
   - For each column: Read title (VarInt length + UTF-8)
6. Initialize field dictionary (empty array/list)
7. Loop until end marker:
   a. Read frame number (uint32_t)
   b. If frame number == 0: End of file, break
   c. Read packet metadata (lengths, timestamp, interface, flags)
   d. If color flag set: Read color data
   e. If columns included: Read column values
   f. If buffers included: Read buffer count and buffers
   g. Read protocol count (VarInt)
   h. For each protocol: Read protocol tree recursively (see below)
8. Verify end marker read successfully

Protocol/Field Parsing (recursive):
1. Read field index (VarInt)
2. If index == 0xFFFFFFFF (new field):
   - Read actual index (VarInt)
   - Read WS field type (uint32_t)
   - Read abbreviation (VarInt length + UTF-8)
   - Read display name (VarInt length + UTF-8)
   - Store in field dictionary at actual index
3. Else: Field already defined, retrieve from dictionary
4. Read representation (VarInt length + UTF-8)
5. If buffers included: Read buffer reference (12 bytes)
6. Read field flags (1 byte)
7. Read field type (1 byte)
8. Read value data (type-dependent):
   - Fixed-size: Read directly (no length prefix)
   - Variable-size: Read VarInt length, then data
9. Read child count (VarInt)
10. For each child: Recursively parse field (goto step 1)
```

### Byte Order Handling

```python
# Pseudo-code for byte order handling
is_little_endian = (header_flags & 0x01) != 0
system_is_little_endian = (sys.byteorder == 'little')
needs_byte_swap = (is_little_endian != system_is_little_endian)

def read_uint32(file, needs_swap):
    data = file.read(4)
    value = struct.unpack('<I' if is_little_endian else '>I', data)[0]
    return value

def read_varint(file):
    # VarInt is always little-endian (byte-order independent)
    value = 0
    shift = 0
    while True:
        byte = file.read(1)[0]
        value |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            break
        shift += 7
    return value
```

### Field Dictionary Management

```python
# Efficient field dictionary using array/list
field_dictionary = []

def process_field_index(file, field_dictionary):
    field_index = read_varint(file)
    
    if field_index == 0xFFFFFFFF:
        # New field definition
        actual_index = read_varint(file)
        ws_field_type = read_uint32(file)
        abbrev = read_string(file)
        display_name = read_string(file)
        
        # Store at specific index (grow list if needed)
        while len(field_dictionary) <= actual_index:
            field_dictionary.append(None)
        field_dictionary[actual_index] = {
            'type': ws_field_type,
            'abbrev': abbrev,
            'display_name': display_name
        }
        
        return field_dictionary[actual_index]
    else:
        # Reference to existing field
        return field_dictionary[field_index]
```

### Reference Implementations

Reference readers are available in:
- **C#**: `tools/WbfReader.cs`
- **Python**: `tools/wbf_reader.py`

Both implementations demonstrate:
- Complete parsing algorithm
- Byte order handling
- Field dictionary management
- Recursive tree traversal
- Type-specific value decoding

---

For questions or contributions regarding the WBF format, please refer to the Wireshark development documentation and mailing lists.
