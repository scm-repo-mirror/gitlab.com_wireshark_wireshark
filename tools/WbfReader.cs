/*
 * WbfReader.cs - Wireshark Binary Format (WBF) Reader for .NET
 *
 * Copyright (c) 2025
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

// Configure console for UTF-8 output
Console.OutputEncoding = Encoding.UTF8;
Console.InputEncoding = Encoding.UTF8;

// Main program
if (args.Length == 0)
{
    Console.WriteLine("Wireshark Binary Format (WBF) Reader for .NET");
    Console.WriteLine("Usage: dotnet run <wbf_file>");
    Console.WriteLine("   or: WbfReader <wbf_file>");
    return;
}

string filename = args[0];
if (!File.Exists(filename))
{
    Console.Error.WriteLine($"Error: File not found: {filename}");
    return;
}

try
{
    using Stream fileStream = File.OpenRead(filename);
    WbfBinaryReader reader = new(fileStream);

    Console.WriteLine("=== Reading WBF Header ===");
    WbfHeader header = reader.ReadHeader();
    Console.WriteLine($"Version: {header.Version}");
    Console.WriteLine($"Flags:");
    Console.WriteLine($"  Little-Endian: {header.IsLittleEndian}");
    Console.WriteLine($"  Include Buffers: {header.IncludeBuffers}");
    Console.WriteLine($"  Include Columns: {header.IncludeColumns}");
    Console.WriteLine($"Filename: {header.Filename}");
    if (header.IncludeColumns && header.ColumnTitles.Count > 0)
    {
        Console.WriteLine($"Columns ({header.ColumnTitles.Count}):");
        foreach (string col in header.ColumnTitles)
        {
            Console.WriteLine($"  - {col}");
        }
    }

    reader.SetColumnTitles(header.ColumnTitles);

    Console.WriteLine("\n=== Reading Packets ===");
    int packetCount = 0;

    while (true)
    {
        try
        {
            PacketInfo packet = reader.ReadPacketInfo();

            // Check for end-of-packets marker (frame_number == 0)
            if (packet.FrameNumber == 0)
            {
                Console.WriteLine("\nReached end-of-packets marker.");
                break;
            }

            packetCount++;
            Console.WriteLine($"\n--- Packet #{packet.FrameNumber} ---");
            Console.WriteLine($"Frame Length: {packet.FrameLength} bytes");
            Console.WriteLine($"Captured Length: {packet.CapturedLength} bytes");
            Console.WriteLine($"Interface: {packet.InterfaceId}");
            Console.WriteLine($"Timestamp: {packet.TimestampSeconds}.{packet.TimestampNanoseconds:D9}");
            Console.WriteLine($"Flags: visible={packet.IsVisible}, ignored={packet.IsIgnored}, marked={packet.IsMarked}, ref_time={packet.IsRefTime}");

            if (packet.HasColor)
            {
                Console.WriteLine($"Colors: FG=0x{packet.ForegroundColor:X8}, BG=0x{packet.BackgroundColor:X8}");
            }

            if (header.IncludeColumns && packet.Columns.Count > 0)
            {
                Console.WriteLine("Columns:");
                for (int i = 0; i < Math.Min(header.ColumnTitles.Count, packet.Columns.Count); i++)
                {
                    Console.WriteLine($"  {header.ColumnTitles[i]}: {packet.Columns[i]}");
                }
            }

            if (header.IncludeBuffers && packet.Buffers.Count > 0)
            {
                Console.WriteLine($"Buffers: {packet.Buffers.Count} buffer(s)");
                for (int i = 0; i < packet.Buffers.Count; i++)
                {
                    Console.WriteLine($"  Buffer {i}: {packet.Buffers[i].Length} bytes");
                }
            }

            // Read protocol count
            uint protocolCount = reader.ReadVarInt();
            Console.WriteLine($"Protocol Tree ({protocolCount} top-level protocols):");

            // Read ALL top-level protocols
            for (uint i = 0; i < protocolCount; i++)
            {
                Field field = reader.ReadField();
                PrintField(field, 1);
            }
        }
        catch (EndOfStreamException)
        {
            Console.WriteLine("\nReached end of file.");
            break;
        }
    }

    Console.WriteLine($"\n=== Summary ===");
    Console.WriteLine($"Read {packetCount} packet(s) from {filename}");
    Console.WriteLine($"File position: {fileStream.Position:N0} / {fileStream.Length:N0} bytes");

    if (fileStream.Position < fileStream.Length)
    {
        Console.WriteLine($"Warning: {fileStream.Length - fileStream.Position:N0} bytes remaining in file");
    }
}
catch (Exception ex)
{
    Console.Error.WriteLine($"Error reading WBF file: {ex.Message}");
    Console.Error.WriteLine(ex.StackTrace);
}

// Helper functions
static string FormatFieldValue(object? value, WbfFieldType fieldType)
{
    if (value == null)
        return "Value: (null)";

    return value switch
    {
        bool b => $"Value: {(b ? "True" : "False")}",
        uint u when fieldType == WbfFieldType.IPv4 => $"Value: {FormatIPv4(u)} (0x{u:X8})",
        uint u => $"Value: {u} (0x{u:X8})",
        int i => $"Value: {i} (0x{i:X8})",
        ulong ul => $"Value: {ul} (0x{ul:X16})",
        long l => $"Value: {l} (0x{l:X16})",
        float f => $"Value: {f} (0x{BitConverter.SingleToUInt32Bits(f):X8})",
        double d => $"Value: {d} (0x{BitConverter.DoubleToUInt64Bits(d):X16})",
        (long seconds, int nanos) => $"Value: {seconds}s {nanos}ns",
        string s => $"Value: \"{s}\"",
        byte[] bytes when fieldType == WbfFieldType.IPv6 => $"Value: {FormatIPv6(bytes)}",
        byte[] bytes when fieldType == WbfFieldType.MAC48 => $"Value: {FormatMAC(bytes)}",
        byte[] bytes when fieldType == WbfFieldType.GUID => $"Value: {FormatGUID(bytes)}",
        byte[] bytes when bytes.Length <= 32 => $"Value: {Convert.ToHexString(bytes)}",
        byte[] bytes => $"Value: {Convert.ToHexString(bytes.AsSpan(0, 32))}... ({bytes.Length} bytes)",
        _ => $"Value: {value}"
    };
}

static string FormatIPv4(uint ip)
{
    // IPv4 is stored in network byte order (big-endian)
    byte[] bytes = BitConverter.GetBytes(ip);
    if (BitConverter.IsLittleEndian)
        Array.Reverse(bytes);
    return $"{bytes[0]}.{bytes[1]}.{bytes[2]}.{bytes[3]}";
}

static string FormatIPv6(byte[] bytes)
{
    if (bytes.Length != 16)
        return Convert.ToHexString(bytes);

    // Format as standard IPv6 notation
    return string.Join(":", Enumerable.Range(0, 8)
        .Select(i => BitConverter.ToUInt16(bytes, i * 2).ToString("x")));
}

static string FormatMAC(byte[] bytes)
{
    if (bytes.Length != 6)
        return Convert.ToHexString(bytes);

    return string.Join(":", bytes.Select(b => b.ToString("x2")));
}

static string FormatGUID(byte[] bytes)
{
    if (bytes.Length != 16)
        return Convert.ToHexString(bytes);

    return new Guid(bytes).ToString();
}

static void PrintField(Field field, int indent = 0)
{
    string prefix = new(' ', indent * 2);
    List<string> flags = [];
    if (field.IsHidden)
    {
        flags.Add("hidden");
    }
    if (field.IsGenerated)
    {
        flags.Add("generated");
    }
    string flagStr = flags.Count > 0 ? $" [{string.Join(", ", flags)}]" : "";

    Console.WriteLine($"{prefix}{field.Abbreviation} ({field.DisplayName}){flagStr}");
    Console.WriteLine($"{prefix}  Type: {field.FieldType}");
    if (!string.IsNullOrEmpty(field.Representation))
    {
        Console.WriteLine($"{prefix}  Representation: {field.Representation}");
    }
    if (field.Value is not null)
    {
        Console.WriteLine($"{prefix}  {FormatFieldValue(field.Value, field.FieldType)}");
    }
    if (field.BufferRef is not null)
    {
        BufferReference bufferRef = field.BufferRef.Value;
        Console.WriteLine($"{prefix}  Buffer: idx={bufferRef.BufferIndex} pos={bufferRef.BufferPosition} len={bufferRef.BufferLength}");
    }

    foreach (Field child in field.Children)
    {
        PrintField(child, indent + 1);
    }
}

// WBF Field Type Constants - mapped from Wireshark field types (FT_*)
static class WbfTypeConstants
{
    public const byte WBF_TYPE_NONE = 0x00;
    public const byte WBF_TYPE_PROTOCOL = 0x01;
    public const byte WBF_TYPE_UINT32 = 0x02;
    public const byte WBF_TYPE_INT32 = 0x03;
    public const byte WBF_TYPE_UINT64 = 0x04;
    public const byte WBF_TYPE_INT64 = 0x05;
    public const byte WBF_TYPE_STRING = 0x06;
    public const byte WBF_TYPE_BYTES = 0x07;
    public const byte WBF_TYPE_BOOLEAN = 0x08;
    public const byte WBF_TYPE_FLOAT = 0x09;
    public const byte WBF_TYPE_DOUBLE = 0x0A;
    public const byte WBF_TYPE_ABSOLUTE_TIME = 0x0B;
    public const byte WBF_TYPE_RELATIVE_TIME = 0x0C;
    public const byte WBF_TYPE_IPv4 = 0x0D;
    public const byte WBF_TYPE_IPv6 = 0x0E;
    public const byte WBF_TYPE_MAC48 = 0x0F;
    public const byte WBF_TYPE_GUID = 0x10;
    public const byte WBF_TYPE_OID = 0x11;
    public const byte WBF_TYPE_SAME_AS_PREVIOUS = 0x12;  // Value is the same as previous occurrence
    public const byte WBF_TYPE_OTHER = 0xFF;

    // Fixed-length string types (1-16 bytes) - 0x20 to 0x2F
    public const byte WBF_TYPE_STRING_1 = 0x20;
    public const byte WBF_TYPE_STRING_2 = 0x21;
    public const byte WBF_TYPE_STRING_3 = 0x22;
    public const byte WBF_TYPE_STRING_4 = 0x23;
    public const byte WBF_TYPE_STRING_5 = 0x24;
    public const byte WBF_TYPE_STRING_6 = 0x25;
    public const byte WBF_TYPE_STRING_7 = 0x26;
    public const byte WBF_TYPE_STRING_8 = 0x27;
    public const byte WBF_TYPE_STRING_9 = 0x28;
    public const byte WBF_TYPE_STRING_10 = 0x29;
    public const byte WBF_TYPE_STRING_11 = 0x2A;
    public const byte WBF_TYPE_STRING_12 = 0x2B;
    public const byte WBF_TYPE_STRING_13 = 0x2C;
    public const byte WBF_TYPE_STRING_14 = 0x2D;
    public const byte WBF_TYPE_STRING_15 = 0x2E;
    public const byte WBF_TYPE_STRING_16 = 0x2F;

    // Fixed-length byte array types (1-16 bytes) - 0x30 to 0x3F
    public const byte WBF_TYPE_BYTES_1 = 0x30;
    public const byte WBF_TYPE_BYTES_2 = 0x31;
    public const byte WBF_TYPE_BYTES_3 = 0x32;
    public const byte WBF_TYPE_BYTES_4 = 0x33;
    public const byte WBF_TYPE_BYTES_5 = 0x34;
    public const byte WBF_TYPE_BYTES_6 = 0x35;
    public const byte WBF_TYPE_BYTES_7 = 0x36;
    public const byte WBF_TYPE_BYTES_8 = 0x37;
    public const byte WBF_TYPE_BYTES_9 = 0x38;
    public const byte WBF_TYPE_BYTES_10 = 0x39;
    public const byte WBF_TYPE_BYTES_11 = 0x3A;
    public const byte WBF_TYPE_BYTES_12 = 0x3B;
    public const byte WBF_TYPE_BYTES_13 = 0x3C;
    public const byte WBF_TYPE_BYTES_14 = 0x3D;
    public const byte WBF_TYPE_BYTES_15 = 0x3E;
    public const byte WBF_TYPE_BYTES_16 = 0x3F;

    // Optimized integer types - 0x40 to 0x49
    public const byte WBF_TYPE_UINT32_1B = 0x40;  // UINT32 in 1 byte
    public const byte WBF_TYPE_UINT32_2B = 0x41;  // UINT32 in 2 bytes
    public const byte WBF_TYPE_INT32_1B = 0x42;   // INT32 in 1 signed byte
    public const byte WBF_TYPE_INT32_2B = 0x43;   // INT32 in 2 signed bytes
    public const byte WBF_TYPE_UINT64_1B = 0x44;  // UINT64 in 1 byte
    public const byte WBF_TYPE_UINT64_2B = 0x45;  // UINT64 in 2 bytes
    public const byte WBF_TYPE_UINT64_4B = 0x46;  // UINT64 in 4 bytes
    public const byte WBF_TYPE_INT64_1B = 0x47;   // INT64 in 1 signed byte
    public const byte WBF_TYPE_INT64_2B = 0x48;   // INT64 in 2 signed bytes
    public const byte WBF_TYPE_INT64_4B = 0x49;   // INT64 in 4 signed bytes
}

// Enums
enum WbfFieldType : byte
{
    NONE = WbfTypeConstants.WBF_TYPE_NONE,
    PROTOCOL = WbfTypeConstants.WBF_TYPE_PROTOCOL,
    UINT32 = WbfTypeConstants.WBF_TYPE_UINT32,
    INT32 = WbfTypeConstants.WBF_TYPE_INT32,
    UINT64 = WbfTypeConstants.WBF_TYPE_UINT64,
    INT64 = WbfTypeConstants.WBF_TYPE_INT64,
    STRING = WbfTypeConstants.WBF_TYPE_STRING,
    BYTES = WbfTypeConstants.WBF_TYPE_BYTES,
    BOOLEAN = WbfTypeConstants.WBF_TYPE_BOOLEAN,
    FLOAT = WbfTypeConstants.WBF_TYPE_FLOAT,
    DOUBLE = WbfTypeConstants.WBF_TYPE_DOUBLE,
    ABSOLUTE_TIME = WbfTypeConstants.WBF_TYPE_ABSOLUTE_TIME,
    RELATIVE_TIME = WbfTypeConstants.WBF_TYPE_RELATIVE_TIME,
    IPv4 = WbfTypeConstants.WBF_TYPE_IPv4,
    IPv6 = WbfTypeConstants.WBF_TYPE_IPv6,
    MAC48 = WbfTypeConstants.WBF_TYPE_MAC48,
    GUID = WbfTypeConstants.WBF_TYPE_GUID,
    OID = WbfTypeConstants.WBF_TYPE_OID,
    SAME_AS_PREVIOUS = WbfTypeConstants.WBF_TYPE_SAME_AS_PREVIOUS,
    OTHER = WbfTypeConstants.WBF_TYPE_OTHER,

    // Fixed-length strings
    STRING_1 = WbfTypeConstants.WBF_TYPE_STRING_1,
    STRING_2 = WbfTypeConstants.WBF_TYPE_STRING_2,
    STRING_3 = WbfTypeConstants.WBF_TYPE_STRING_3,
    STRING_4 = WbfTypeConstants.WBF_TYPE_STRING_4,
    STRING_5 = WbfTypeConstants.WBF_TYPE_STRING_5,
    STRING_6 = WbfTypeConstants.WBF_TYPE_STRING_6,
    STRING_7 = WbfTypeConstants.WBF_TYPE_STRING_7,
    STRING_8 = WbfTypeConstants.WBF_TYPE_STRING_8,
    STRING_9 = WbfTypeConstants.WBF_TYPE_STRING_9,
    STRING_10 = WbfTypeConstants.WBF_TYPE_STRING_10,
    STRING_11 = WbfTypeConstants.WBF_TYPE_STRING_11,
    STRING_12 = WbfTypeConstants.WBF_TYPE_STRING_12,
    STRING_13 = WbfTypeConstants.WBF_TYPE_STRING_13,
    STRING_14 = WbfTypeConstants.WBF_TYPE_STRING_14,
    STRING_15 = WbfTypeConstants.WBF_TYPE_STRING_15,
    STRING_16 = WbfTypeConstants.WBF_TYPE_STRING_16,

    // Fixed-length byte arrays
    BYTES_1 = WbfTypeConstants.WBF_TYPE_BYTES_1,
    BYTES_2 = WbfTypeConstants.WBF_TYPE_BYTES_2,
    BYTES_3 = WbfTypeConstants.WBF_TYPE_BYTES_3,
    BYTES_4 = WbfTypeConstants.WBF_TYPE_BYTES_4,
    BYTES_5 = WbfTypeConstants.WBF_TYPE_BYTES_5,
    BYTES_6 = WbfTypeConstants.WBF_TYPE_BYTES_6,
    BYTES_7 = WbfTypeConstants.WBF_TYPE_BYTES_7,
    BYTES_8 = WbfTypeConstants.WBF_TYPE_BYTES_8,
    BYTES_9 = WbfTypeConstants.WBF_TYPE_BYTES_9,
    BYTES_10 = WbfTypeConstants.WBF_TYPE_BYTES_10,
    BYTES_11 = WbfTypeConstants.WBF_TYPE_BYTES_11,
    BYTES_12 = WbfTypeConstants.WBF_TYPE_BYTES_12,
    BYTES_13 = WbfTypeConstants.WBF_TYPE_BYTES_13,
    BYTES_14 = WbfTypeConstants.WBF_TYPE_BYTES_14,
    BYTES_15 = WbfTypeConstants.WBF_TYPE_BYTES_15,
    BYTES_16 = WbfTypeConstants.WBF_TYPE_BYTES_16,

    // Optimized integer types
    UINT32_1B = WbfTypeConstants.WBF_TYPE_UINT32_1B,
    UINT32_2B = WbfTypeConstants.WBF_TYPE_UINT32_2B,
    INT32_1B = WbfTypeConstants.WBF_TYPE_INT32_1B,
    INT32_2B = WbfTypeConstants.WBF_TYPE_INT32_2B,
    UINT64_1B = WbfTypeConstants.WBF_TYPE_UINT64_1B,
    UINT64_2B = WbfTypeConstants.WBF_TYPE_UINT64_2B,
    UINT64_4B = WbfTypeConstants.WBF_TYPE_UINT64_4B,
    INT64_1B = WbfTypeConstants.WBF_TYPE_INT64_1B,
    INT64_2B = WbfTypeConstants.WBF_TYPE_INT64_2B,
    INT64_4B = WbfTypeConstants.WBF_TYPE_INT64_4B
}


// Record structs (immutable value types)
readonly record struct BufferReference(uint BufferIndex, uint BufferPosition, uint BufferLength);

// Record classes (reference types with collections)
record struct WbfHeader(
    byte Version,
    bool IsLittleEndian,
    bool IncludeBuffers,
    bool IncludeColumns,
    string Filename,
    List<string> ColumnTitles
);

record struct PacketInfo(
    uint FrameNumber,
    uint FrameLength,
    uint CapturedLength,
    uint InterfaceId,
    long TimestampSeconds,
    int TimestampNanoseconds,
    bool IsVisible,
    bool IsIgnored,
    bool IsMarked,
    bool IsRefTime,
    bool HasColor,
    uint? ForegroundColor,
    uint? BackgroundColor,
    List<string> Columns,
    List<byte[]> Buffers
);

record Field(
    string Abbreviation,
    string DisplayName,
    bool IsHidden,
    bool IsGenerated,
    WbfFieldType FieldType,
    object? Value,
    string? Representation,
    BufferReference? BufferRef,
    List<Field> Children
);

// Field Dictionary Entry - stores field metadata and cache for SAME_AS_PREVIOUS optimization
record class FieldDictionaryEntry(
    string Abbreviation,
    string DisplayName,
    object? CachedValue,
    string? CachedRepresentation
);

// WBF Binary Reader class
class WbfBinaryReader(Stream stream)
{
    // WBF Magic Cookie (36 bytes):
    // - First 4 bytes: "WBF\n" (0x57 0x42 0x46 0x0A)
    // - Next 32 bytes: SHA256 hash of "WBF\n"
    // 
    // This 36-byte magic cookie provides sufficient entropy for robust file type
    // detection heuristics and magic number databases (e.g., libmagic/file command).
    // 
    // The magic cookie as uint32 sequences for easy recognition:
    // Little-endian: 0x0A464257, 0x94150FBC, 0x835A02EA, 0x2B7779AD, 0x38DF0C1F, 0x1AFD1565, 0x572576FC, 0xCFAC998A, 0xA412C940
    // Big-endian:    0x5742460A, 0xBC0F1594, 0xEA025A83, 0xAD79772B, 0x1F0CDF38, 0x6515FD1A, 0xFC762557, 0x8A99ACCF, 0x40C912A4
    private static readonly byte[] WBF_MAGIC = [
        0x57, 0x42, 0x46, 0x0A, 0xBC, 0x0F, 0x15, 0x94, 0xEA, 0x02, 0x5A, 0x83, 0xAD, 0x79, 0x77, 0x2B,
        0x1F, 0x0C, 0xDF, 0x38, 0x65, 0x15, 0xFD, 0x1A, 0xFC, 0x76, 0x25, 0x57, 0x8A, 0x99, 0xAC, 0xCF,
        0x40, 0xC9, 0x12, 0xA4
    ];

    private const byte WBF_VERSION = 1;
    private const byte WBF_FLAG_ENDIAN = 0x01;
    private const byte WBF_FLAG_BUFFERS = 0x02;
    private const byte WBF_FLAG_COLUMNS = 0x04;
    private const byte WBF_FIELD_FLAG_HIDDEN = 0x01;
    private const byte WBF_FIELD_FLAG_GENERATED = 0x02;
    private const byte WBF_FIELD_FLAG_SAME_REPRESENTATION = 0x04;  // Bit 2: Same representation as previous
    private const byte WBF_FIELD_FLAG_CHILD_COUNT_MASK = 0xF8;  // Bits 3-7
    private const int WBF_FIELD_FLAG_CHILD_COUNT_SHIFT = 3;
    private const int WBF_FIELD_FLAG_CHILD_COUNT_ESCAPE = 31;
    private const uint WBF_NO_BUFFER = 0;
    private const uint WBF_INVALID_POSITION = 0;
    private const uint WBF_NEW_FIELD_MARKER = 0xFFFFFFFF;

    // Maximum safe array length (2GB limit for .NET arrays)
    private const int MAX_ARRAY_LENGTH = 0x7FFFFFC7; // Array.MaxLength in .NET
    private const int MAX_STRING_LENGTH = int.MaxValue / 2; // Safe UTF-8 string length

    private static readonly Dictionary<byte, string> fieldTypeNames = new()
    {
        { WbfTypeConstants.WBF_TYPE_NONE, "NONE" },
        { WbfTypeConstants.WBF_TYPE_PROTOCOL, "PROTOCOL" },
        { WbfTypeConstants.WBF_TYPE_UINT32, "UINT32" },
        { WbfTypeConstants.WBF_TYPE_INT32, "INT32" },
        { WbfTypeConstants.WBF_TYPE_UINT64, "UINT64" },
        { WbfTypeConstants.WBF_TYPE_INT64, "INT64" },
        { WbfTypeConstants.WBF_TYPE_STRING, "STRING" },
        { WbfTypeConstants.WBF_TYPE_BYTES, "BYTES" },
        { WbfTypeConstants.WBF_TYPE_BOOLEAN, "BOOLEAN" },
        { WbfTypeConstants.WBF_TYPE_FLOAT, "FLOAT" },
        { WbfTypeConstants.WBF_TYPE_DOUBLE, "DOUBLE" },
        { WbfTypeConstants.WBF_TYPE_ABSOLUTE_TIME, "ABSOLUTE_TIME" },
        { WbfTypeConstants.WBF_TYPE_RELATIVE_TIME, "RELATIVE_TIME" },
        { WbfTypeConstants.WBF_TYPE_IPv4, "IPv4" },
        { WbfTypeConstants.WBF_TYPE_IPv6, "IPv6" },
        { WbfTypeConstants.WBF_TYPE_MAC48, "MAC48" },
        { WbfTypeConstants.WBF_TYPE_GUID, "GUID" },
        { WbfTypeConstants.WBF_TYPE_OID, "OID" },
        { WbfTypeConstants.WBF_TYPE_OTHER, "OTHER" },
        // Fixed-length strings
        { WbfTypeConstants.WBF_TYPE_STRING_1, "STRING_1" },
        { WbfTypeConstants.WBF_TYPE_STRING_2, "STRING_2" },
        { WbfTypeConstants.WBF_TYPE_STRING_3, "STRING_3" },
        { WbfTypeConstants.WBF_TYPE_STRING_4, "STRING_4" },
        { WbfTypeConstants.WBF_TYPE_STRING_5, "STRING_5" },
        { WbfTypeConstants.WBF_TYPE_STRING_6, "STRING_6" },
        { WbfTypeConstants.WBF_TYPE_STRING_7, "STRING_7" },
        { WbfTypeConstants.WBF_TYPE_STRING_8, "STRING_8" },
        { WbfTypeConstants.WBF_TYPE_STRING_9, "STRING_9" },
        { WbfTypeConstants.WBF_TYPE_STRING_10, "STRING_10" },
        { WbfTypeConstants.WBF_TYPE_STRING_11, "STRING_11" },
        { WbfTypeConstants.WBF_TYPE_STRING_12, "STRING_12" },
        { WbfTypeConstants.WBF_TYPE_STRING_13, "STRING_13" },
        { WbfTypeConstants.WBF_TYPE_STRING_14, "STRING_14" },
        { WbfTypeConstants.WBF_TYPE_STRING_15, "STRING_15" },
        { WbfTypeConstants.WBF_TYPE_STRING_16, "STRING_16" },
        // Fixed-length byte arrays
        { WbfTypeConstants.WBF_TYPE_BYTES_1, "BYTES_1" },
        { WbfTypeConstants.WBF_TYPE_BYTES_2, "BYTES_2" },
        { WbfTypeConstants.WBF_TYPE_BYTES_3, "BYTES_3" },
        { WbfTypeConstants.WBF_TYPE_BYTES_4, "BYTES_4" },
        { WbfTypeConstants.WBF_TYPE_BYTES_5, "BYTES_5" },
        { WbfTypeConstants.WBF_TYPE_BYTES_6, "BYTES_6" },
        { WbfTypeConstants.WBF_TYPE_BYTES_7, "BYTES_7" },
        { WbfTypeConstants.WBF_TYPE_BYTES_8, "BYTES_8" },
        { WbfTypeConstants.WBF_TYPE_BYTES_9, "BYTES_9" },
        { WbfTypeConstants.WBF_TYPE_BYTES_10, "BYTES_10" },
        { WbfTypeConstants.WBF_TYPE_BYTES_11, "BYTES_11" },
        { WbfTypeConstants.WBF_TYPE_BYTES_12, "BYTES_12" },
        { WbfTypeConstants.WBF_TYPE_BYTES_13, "BYTES_13" },
        { WbfTypeConstants.WBF_TYPE_BYTES_14, "BYTES_14" },
        { WbfTypeConstants.WBF_TYPE_BYTES_15, "BYTES_15" },
        { WbfTypeConstants.WBF_TYPE_BYTES_16, "BYTES_16" },
        // Optimized integer types
        { WbfTypeConstants.WBF_TYPE_UINT32_1B, "UINT32_1B" },
        { WbfTypeConstants.WBF_TYPE_UINT32_2B, "UINT32_2B" },
        { WbfTypeConstants.WBF_TYPE_INT32_1B, "INT32_1B" },
        { WbfTypeConstants.WBF_TYPE_INT32_2B, "INT32_2B" },
        { WbfTypeConstants.WBF_TYPE_UINT64_1B, "UINT64_1B" },
        { WbfTypeConstants.WBF_TYPE_UINT64_2B, "UINT64_2B" },
        { WbfTypeConstants.WBF_TYPE_UINT64_4B, "UINT64_4B" },
        { WbfTypeConstants.WBF_TYPE_INT64_1B, "INT64_1B" },
        { WbfTypeConstants.WBF_TYPE_INT64_2B, "INT64_2B" },
        { WbfTypeConstants.WBF_TYPE_INT64_4B, "INT64_4B" }
    };

    private static readonly Dictionary<byte, int> fixedSizeTypes = new()
    {
        { WbfTypeConstants.WBF_TYPE_NONE, 0 },             // No data
        { WbfTypeConstants.WBF_TYPE_BOOLEAN, 1 },          // 1 byte
        { WbfTypeConstants.WBF_TYPE_UINT32, 4 },           // 4 bytes
        { WbfTypeConstants.WBF_TYPE_INT32, 4 },            // 4 bytes
        { WbfTypeConstants.WBF_TYPE_UINT64, 8 },           // 8 bytes
        { WbfTypeConstants.WBF_TYPE_INT64, 8 },            // 8 bytes
        { WbfTypeConstants.WBF_TYPE_FLOAT, 4 },            // 4 bytes
        { WbfTypeConstants.WBF_TYPE_DOUBLE, 8 },           // 8 bytes
        { WbfTypeConstants.WBF_TYPE_ABSOLUTE_TIME, 12 },   // 12 bytes (8 + 4)
        { WbfTypeConstants.WBF_TYPE_RELATIVE_TIME, 12 },   // 12 bytes (8 + 4)
        { WbfTypeConstants.WBF_TYPE_IPv4, 4 },             // 4 bytes
        { WbfTypeConstants.WBF_TYPE_IPv6, 16 },            // 16 bytes
        { WbfTypeConstants.WBF_TYPE_MAC48, 6 },            // 6 bytes (MAC address)
        { WbfTypeConstants.WBF_TYPE_GUID, 16 },            // 16 bytes
        // Fixed-length strings (1-16)
        { WbfTypeConstants.WBF_TYPE_STRING_1, 1 },
        { WbfTypeConstants.WBF_TYPE_STRING_2, 2 },
        { WbfTypeConstants.WBF_TYPE_STRING_3, 3 },
        { WbfTypeConstants.WBF_TYPE_STRING_4, 4 },
        { WbfTypeConstants.WBF_TYPE_STRING_5, 5 },
        { WbfTypeConstants.WBF_TYPE_STRING_6, 6 },
        { WbfTypeConstants.WBF_TYPE_STRING_7, 7 },
        { WbfTypeConstants.WBF_TYPE_STRING_8, 8 },
        { WbfTypeConstants.WBF_TYPE_STRING_9, 9 },
        { WbfTypeConstants.WBF_TYPE_STRING_10, 10 },
        { WbfTypeConstants.WBF_TYPE_STRING_11, 11 },
        { WbfTypeConstants.WBF_TYPE_STRING_12, 12 },
        { WbfTypeConstants.WBF_TYPE_STRING_13, 13 },
        { WbfTypeConstants.WBF_TYPE_STRING_14, 14 },
        { WbfTypeConstants.WBF_TYPE_STRING_15, 15 },
        { WbfTypeConstants.WBF_TYPE_STRING_16, 16 },
        // Fixed-length byte arrays (1-16)
        { WbfTypeConstants.WBF_TYPE_BYTES_1, 1 },
        { WbfTypeConstants.WBF_TYPE_BYTES_2, 2 },
        { WbfTypeConstants.WBF_TYPE_BYTES_3, 3 },
        { WbfTypeConstants.WBF_TYPE_BYTES_4, 4 },
        { WbfTypeConstants.WBF_TYPE_BYTES_5, 5 },
        { WbfTypeConstants.WBF_TYPE_BYTES_6, 6 },
        { WbfTypeConstants.WBF_TYPE_BYTES_7, 7 },
        { WbfTypeConstants.WBF_TYPE_BYTES_8, 8 },
        { WbfTypeConstants.WBF_TYPE_BYTES_9, 9 },
        { WbfTypeConstants.WBF_TYPE_BYTES_10, 10 },
        { WbfTypeConstants.WBF_TYPE_BYTES_11, 11 },
        { WbfTypeConstants.WBF_TYPE_BYTES_12, 12 },
        { WbfTypeConstants.WBF_TYPE_BYTES_13, 13 },
        { WbfTypeConstants.WBF_TYPE_BYTES_14, 14 },
        { WbfTypeConstants.WBF_TYPE_BYTES_15, 15 },
        { WbfTypeConstants.WBF_TYPE_BYTES_16, 16 },
        // Optimized integer types
        { WbfTypeConstants.WBF_TYPE_UINT32_1B, 1 },        // 1 byte
        { WbfTypeConstants.WBF_TYPE_UINT32_2B, 2 },        // 2 bytes
        { WbfTypeConstants.WBF_TYPE_INT32_1B, 1 },         // 1 byte
        { WbfTypeConstants.WBF_TYPE_INT32_2B, 2 },         // 2 bytes
        { WbfTypeConstants.WBF_TYPE_UINT64_1B, 1 },        // 1 byte
        { WbfTypeConstants.WBF_TYPE_UINT64_2B, 2 },        // 2 bytes
        { WbfTypeConstants.WBF_TYPE_UINT64_4B, 4 },        // 4 bytes
        { WbfTypeConstants.WBF_TYPE_INT64_1B, 1 },         // 1 byte
        { WbfTypeConstants.WBF_TYPE_INT64_2B, 2 },         // 2 bytes
        { WbfTypeConstants.WBF_TYPE_INT64_4B, 4 }          // 4 bytes
    };

    private readonly Stream stream = stream;
    private bool isLittleEndian = true;
    private bool includeBuffers = false;
    private bool includeColumns = false;
    // Field dictionary: abbreviation, displayName, cachedValue, cachedRepresentation
    private readonly List<FieldDictionaryEntry> fieldDictionary = [];
    // Column cache for SAME_AS_PREVIOUS optimization
    private readonly List<string?> columnCache = [];

    public WbfHeader ReadHeader()
    {
        // Read magic cookie (36 bytes: "WBF\n" + SHA256)
        Span<byte> magic = stackalloc byte[36];
        stream.ReadExactly(magic);
        if (!magic.SequenceEqual(WBF_MAGIC))
        {
            throw new InvalidDataException($"Invalid magic bytes: expected WBF magic cookie, got {BitConverter.ToString(magic.ToArray())}");
        }

        // Read flags byte (before version to determine endianness)
        byte flags = ReadByte();
        isLittleEndian = (flags & WBF_FLAG_ENDIAN) != 0;
        includeBuffers = (flags & WBF_FLAG_BUFFERS) != 0;
        includeColumns = (flags & WBF_FLAG_COLUMNS) != 0;

        // Read version byte
        byte version = ReadByte();
        if (version != WBF_VERSION)
        {
            throw new InvalidDataException($"Unsupported WBF version {version}, expected version {WBF_VERSION}");
        }

        string filename = ReadWbfString();

        List<string> columnTitles = [];
        if (includeColumns)
        {
            uint columnCount = ReadVarInt();
            for (uint i = 0; i < columnCount; i++)
            {
                string columnTitle = ReadWbfString();
                columnTitles.Add(columnTitle);
            }
        }

        return new WbfHeader(version, isLittleEndian, includeBuffers, includeColumns, filename, columnTitles);
    }

    public PacketInfo ReadPacketInfo()
    {
        uint frameNumber = ReadUInt32();
        if (frameNumber == 0)
        {
            throw new EndOfStreamException("End of packets");
        }

        uint frameLength = ReadVarInt();
        uint capturedLength = ReadVarInt();
        uint interfaceId = ReadVarInt();
        long timestampSeconds = ReadInt64();
        int timestampNanoseconds = ReadInt32();

        byte flagsByte = ReadByte();
        bool isVisible = (flagsByte & 0x01) != 0;
        bool isIgnored = (flagsByte & 0x02) != 0;
        bool isMarked = (flagsByte & 0x04) != 0;
        bool isRefTime = (flagsByte & 0x08) != 0;
        bool hasColor = (flagsByte & 0x10) != 0;

        uint? foregroundColor = null;
        uint? backgroundColor = null;
        if (hasColor)
        {
            foregroundColor = ReadUInt32();
            backgroundColor = ReadUInt32();
        }

        List<string> columns = [];
        if (includeColumns)
        {
            for (int i = 0; i < columnTitles.Count; i++)
            {
                string column = ReadWbfColumn(i);
                columns.Add(column);
            }
        }

        List<byte[]> buffers = [];
        if (includeBuffers)
        {
            uint bufferCount = ReadVarInt();
            for (uint i = 0; i < bufferCount; i++)
            {
                byte[] buffer = ReadWbfBytes();
                buffers.Add(buffer);
            }
        }

        return new PacketInfo(
            frameNumber, frameLength, capturedLength, interfaceId,
            timestampSeconds, timestampNanoseconds,
            isVisible, isIgnored, isMarked, isRefTime, hasColor,
            foregroundColor, backgroundColor, columns, buffers
        );
    }

    private List<string> columnTitles = [];

    public void SetColumnTitles(List<string> titles) => columnTitles = titles;

    public Field ReadField()
    {
        uint fieldIndex = ReadVarInt();

        string abbreviation;
        string displayName;
        if (fieldIndex == WBF_NEW_FIELD_MARKER)
        {
            uint actualIndex = ReadVarInt();
            uint _ = ReadUInt32(); // wiresharkFieldType Ignored for now
            abbreviation = ReadWbfString();
            displayName = ReadWbfString();

            fieldDictionary.Add(new FieldDictionaryEntry(abbreviation, displayName, null, null));
        }
        else
        {
            if (fieldIndex >= fieldDictionary.Count)
            {
                throw new InvalidDataException($"Unknown field index: {fieldIndex} (dictionary size: {fieldDictionary.Count})");
            }
            FieldDictionaryEntry? entry = fieldDictionary[(int)fieldIndex];
            abbreviation = entry.Abbreviation;
            displayName = entry.DisplayName;
        }

        BufferReference? bufferRef = null;
        if (includeBuffers)
        {
            uint bufferIndex = ReadVarInt();

            // Only read position and length if buffer_index is valid (non-zero)
            if (bufferIndex != WBF_NO_BUFFER)
            {
                uint bufferPosition = ReadVarInt();
                uint bufferLength = ReadVarInt();
                bufferRef = new BufferReference(bufferIndex, bufferPosition, bufferLength);
            }
        }

        byte fieldTypeId = ReadByte();
        WbfFieldType fieldType = Enum.IsDefined(typeof(WbfFieldType), fieldTypeId)
            ? (WbfFieldType)fieldTypeId
            : WbfFieldType.OTHER;

        object? value;
        if (fieldTypeId == WbfTypeConstants.WBF_TYPE_SAME_AS_PREVIOUS)
        {
            // Value is the same as previous - retrieve from cache
            FieldDictionaryEntry? entry = fieldDictionary[(int)fieldIndex];
            value = entry.CachedValue;
        }
        else
        {
            // Read the actual value
            value = ReadFieldValue(fieldTypeId);
            // Update cache with new value
            var entry = fieldDictionary[(int)fieldIndex];
            fieldDictionary[(int)fieldIndex] = entry with { CachedValue = value };
        }

        // Read field flags (NOW AFTER field value)
        byte flagsByte = ReadByte();
        bool isHidden = (flagsByte & WBF_FIELD_FLAG_HIDDEN) != 0;
        bool isGenerated = (flagsByte & WBF_FIELD_FLAG_GENERATED) != 0;
        bool sameRepresentation = (flagsByte & WBF_FIELD_FLAG_SAME_REPRESENTATION) != 0;

        // Extract child count from flags (bits 3-7)
        int childCountFromFlags = (flagsByte & WBF_FIELD_FLAG_CHILD_COUNT_MASK) >> WBF_FIELD_FLAG_CHILD_COUNT_SHIFT;

        // Read representation AFTER flags but BEFORE child_count VarInt - only if NOT same as previous
        string? representationToUse = null;
        if (sameRepresentation)
        {
            // Representation is same as previous - retrieve from cache
            var entry = fieldDictionary[(int)fieldIndex];
            representationToUse = entry.CachedRepresentation;
        }
        else
        {
            // Read new representation
            string? representation = ReadWbfString();
            representationToUse = representation;
            // Update cache with new representation (if not empty)
            if (!string.IsNullOrEmpty(representation))
            {
                var entry = fieldDictionary[(int)fieldIndex];
                fieldDictionary[(int)fieldIndex] = entry with { CachedRepresentation = representation };
            }
        }

        // Determine actual child count - VarInt comes AFTER representation
        uint childCount;
        if (childCountFromFlags < WBF_FIELD_FLAG_CHILD_COUNT_ESCAPE)
        {
            // Child count is encoded directly in flags (0-30)
            childCount = (uint)childCountFromFlags;
        }
        else
        {
            // Child count >= 31: Read full VarInt AFTER representation
            childCount = ReadVarInt();
        }

        List<Field> children = [];
        for (uint i = 0; i < childCount; i++)
        {
            Field child = ReadField();
            children.Add(child);
        }

        return new Field(abbreviation, displayName, isHidden, isGenerated,
            fieldType, value, representationToUse, bufferRef, children);
    }

    private object? ReadFieldValue(byte fieldTypeId)
    {
        switch (fieldTypeId)
        {
            case WbfTypeConstants.WBF_TYPE_NONE:
                return null;

            case WbfTypeConstants.WBF_TYPE_BOOLEAN:
                return ReadByte() != 0;

            case WbfTypeConstants.WBF_TYPE_UINT32:
            case WbfTypeConstants.WBF_TYPE_IPv4:
                return ReadUInt32();

            case WbfTypeConstants.WBF_TYPE_INT32:
                return ReadInt32();

            case WbfTypeConstants.WBF_TYPE_UINT64:
                return ReadUInt64();

            case WbfTypeConstants.WBF_TYPE_INT64:
                return ReadInt64();

            // Optimized UINT32 types
            case WbfTypeConstants.WBF_TYPE_UINT32_1B:
                return (uint)ReadByte();

            case WbfTypeConstants.WBF_TYPE_UINT32_2B:
                return (uint)ReadUInt16();

            // Optimized INT32 types
            case WbfTypeConstants.WBF_TYPE_INT32_1B:
                return (int)(sbyte)ReadByte();

            case WbfTypeConstants.WBF_TYPE_INT32_2B:
                return (int)ReadInt16();

            // Optimized UINT64 types
            case WbfTypeConstants.WBF_TYPE_UINT64_1B:
                return (ulong)ReadByte();

            case WbfTypeConstants.WBF_TYPE_UINT64_2B:
                return (ulong)ReadUInt16();

            case WbfTypeConstants.WBF_TYPE_UINT64_4B:
                return (ulong)ReadUInt32();

            // Optimized INT64 types
            case WbfTypeConstants.WBF_TYPE_INT64_1B:
                return (long)(sbyte)ReadByte();

            case WbfTypeConstants.WBF_TYPE_INT64_2B:
                return (long)ReadInt16();

            case WbfTypeConstants.WBF_TYPE_INT64_4B:
                return (long)ReadInt32();

            case WbfTypeConstants.WBF_TYPE_FLOAT:
                return ReadFloat();

            case WbfTypeConstants.WBF_TYPE_DOUBLE:
                return ReadDouble();

            case WbfTypeConstants.WBF_TYPE_ABSOLUTE_TIME:
            case WbfTypeConstants.WBF_TYPE_RELATIVE_TIME:
                {
                    long seconds = ReadInt64();
                    int nanoseconds = ReadInt32();
                    return (seconds, nanoseconds);
                }

            case WbfTypeConstants.WBF_TYPE_IPv6:
                return ReadBytes(16);

            case WbfTypeConstants.WBF_TYPE_MAC48:
                return ReadBytes(6);

            case WbfTypeConstants.WBF_TYPE_GUID:
                return ReadBytes(16);

            // Fixed-length strings (1-16 bytes) - no length field
            case >= WbfTypeConstants.WBF_TYPE_STRING_1 and <= WbfTypeConstants.WBF_TYPE_STRING_16:
                {
                    int size = fixedSizeTypes[fieldTypeId];
                    byte[] data = ReadBytes(size);
                    return Encoding.UTF8.GetString(data);
                }

            // Fixed-length byte arrays (1-16 bytes) - no length field
            case >= WbfTypeConstants.WBF_TYPE_BYTES_1 and <= WbfTypeConstants.WBF_TYPE_BYTES_16:
                {
                    int size = fixedSizeTypes[fieldTypeId];
                    return ReadBytes(size);
                }

            case WbfTypeConstants.WBF_TYPE_STRING:
                return ReadWbfString();

            case WbfTypeConstants.WBF_TYPE_PROTOCOL:
            case WbfTypeConstants.WBF_TYPE_BYTES:
            case WbfTypeConstants.WBF_TYPE_OID:
            case WbfTypeConstants.WBF_TYPE_OTHER:
            default:
                return ReadWbfBytes();
        }
    }

    // Low-level read methods
    private byte ReadByte()
    {
        int b = stream.ReadByte();
        if (b == -1)
        {
            throw new EndOfStreamException();
        }
        return (byte)b;
    }

    private byte[] ReadBytes(int count)
    {
        if (count < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(count), "Count cannot be negative");
        }
        if (count > MAX_ARRAY_LENGTH)
        {
            throw new ArgumentOutOfRangeException(nameof(count), $"Count {count} exceeds maximum array length {MAX_ARRAY_LENGTH}");
        }

        byte[] buffer = new byte[count];
        stream.ReadExactly(buffer, 0, count);
        return buffer;
    }

    private ushort ReadUInt16()
    {
        Span<byte> buffer = stackalloc byte[2];
        stream.ReadExactly(buffer);
        return isLittleEndian
            ? BinaryPrimitives.ReadUInt16LittleEndian(buffer)
            : BinaryPrimitives.ReadUInt16BigEndian(buffer);
    }

    private uint ReadUInt32()
    {
        Span<byte> buffer = stackalloc byte[4];
        stream.ReadExactly(buffer);
        return isLittleEndian
            ? BinaryPrimitives.ReadUInt32LittleEndian(buffer)
            : BinaryPrimitives.ReadUInt32BigEndian(buffer);
    }

    private long ReadInt64()
    {
        Span<byte> buffer = stackalloc byte[8];
        stream.ReadExactly(buffer);
        return isLittleEndian
            ? BinaryPrimitives.ReadInt64LittleEndian(buffer)
            : BinaryPrimitives.ReadInt64BigEndian(buffer);
    }

    private short ReadInt16()
    {
        Span<byte> buffer = stackalloc byte[2];
        stream.ReadExactly(buffer);
        return isLittleEndian
            ? BinaryPrimitives.ReadInt16LittleEndian(buffer)
            : BinaryPrimitives.ReadInt16BigEndian(buffer);
    }

    private int ReadInt32()
    {
        Span<byte> buffer = stackalloc byte[4];
        stream.ReadExactly(buffer);
        return isLittleEndian
            ? BinaryPrimitives.ReadInt32LittleEndian(buffer)
            : BinaryPrimitives.ReadInt32BigEndian(buffer);
    }

    private ulong ReadUInt64()
    {
        Span<byte> buffer = stackalloc byte[8];
        stream.ReadExactly(buffer);
        return isLittleEndian
            ? BinaryPrimitives.ReadUInt64LittleEndian(buffer)
            : BinaryPrimitives.ReadUInt64BigEndian(buffer);
    }

    private float ReadFloat()
    {
        Span<byte> buffer = stackalloc byte[4];
        stream.ReadExactly(buffer);
        return isLittleEndian
            ? BinaryPrimitives.ReadSingleLittleEndian(buffer)
            : BinaryPrimitives.ReadSingleBigEndian(buffer);
    }

    private double ReadDouble()
    {
        Span<byte> buffer = stackalloc byte[8];
        stream.ReadExactly(buffer);
        return isLittleEndian
            ? BinaryPrimitives.ReadDoubleLittleEndian(buffer)
            : BinaryPrimitives.ReadDoubleBigEndian(buffer);
    }

    public uint ReadVarInt()
    {
        // Standard unsigned LEB128 encoding
        // - Bit 7: continuation flag (1 = more bytes, 0 = last)
        // - Bits 0-6: data (7 bits per byte)
        // - Little-endian byte order
        uint result = 0;
        int shift = 0;

        while (true)
        {
            byte currentByte = ReadByte();

            // Extract lower 7 bits and add to result
            result |= (uint)(currentByte & 0x7F) << shift;

            // Check continuation bit (bit 7)
            if ((currentByte & 0x80) == 0)
            {
                break;
            }

            shift += 7;
        }

        return result;
    }

    private string ReadWbfString()
    {
        uint length = ReadVarInt();
        if (length == 0)
        {
            return string.Empty;
        }
        if (length > MAX_STRING_LENGTH)
        {
            throw new InvalidDataException($"String length {length} exceeds maximum safe string length {MAX_STRING_LENGTH}");
        }

        byte[] bytes = ReadBytes((int)length);
        return Encoding.UTF8.GetString(bytes);
    }

    private string ReadWbfColumn(int columnIndex)
    {
        // Read column value with SAME_AS_PREVIOUS optimization
        // Length encoding:
        // - Length = 0: Column has same value as previous packet (SAME_AS_PREVIOUS)
        // - Length > 0: Actual string length is (length - 1), followed by string data

        uint length = ReadVarInt();

        if (length == 0)
        {
            // SAME_AS_PREVIOUS - return cached value
            if (columnIndex < columnCache.Count)
            {
                return columnCache[columnIndex] ?? string.Empty;
            }
            return string.Empty;
        }
        else
        {
            // Read new value (length is actual_length + 1)
            uint actualLength = length - 1;
            string value;

            if (actualLength == 0)
            {
                value = string.Empty;
            }
            else
            {
                if (actualLength > MAX_STRING_LENGTH)
                {
                    throw new InvalidDataException($"Column string length {actualLength} exceeds maximum safe string length {MAX_STRING_LENGTH}");
                }
                byte[] bytes = ReadBytes((int)actualLength);
                value = Encoding.UTF8.GetString(bytes);
            }

            // Update cache
            while (columnCache.Count <= columnIndex)
            {
                columnCache.Add(null);
            }
            columnCache[columnIndex] = value;

            return value;
        }
    }

    private byte[] ReadWbfBytes()
    {
        uint length = ReadVarInt();
        if (length == 0)
        {
            return [];
        }
        if (length > MAX_ARRAY_LENGTH)
        {
            throw new InvalidDataException($"Byte array length {length} exceeds maximum array length {MAX_ARRAY_LENGTH}");
        }

        return ReadBytes((int)length);
    }
}

