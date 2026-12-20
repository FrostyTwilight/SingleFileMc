using System.Buffers.Binary;
using System.Collections.Frozen;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using SharpCompress.Archives;
using SharpCompress.Archives.SevenZip;

namespace SingleFileMc;

/// <summary>
/// Reads a ZIP archive appended to the executable and exposes its entries as read-only paths.
/// </summary>
internal static unsafe class Container
{
    public const int ExitNotStore = 100;
    public const int ExitInvalid = 101;
    private const uint SigEocd = 0x06054b50;
    private const uint SigCentral = 0x02014b50;
    private const int EocdSize = 22;
    private const int CentralSize = 46;
    private const int LocalHeaderSize = 30;
    private const long Lzma2HistoryLimit = 256L * 1024 * 1024;

    private static byte* _base;
    private static long _mapLen;
    private static long _zipStart;
    private static IArchive? _sevenZip;
    private static FrozenDictionary<string, IArchiveEntry> _sevenZipEntries = FrozenDictionary<string, IArchiveEntry>.Empty;
    private static readonly object SevenZipLock = new();
    private static string _jdkPrefix = "";
    private static FrozenDictionary<string, Entry> _entries = FrozenDictionary<string, Entry>.Empty;
    private static FrozenDictionary<string, string?> _caseInsensitiveKeys = FrozenDictionary<string, string?>.Empty;
    private static FrozenDictionary<string, byte> _dirs = FrozenDictionary<string, byte>.Empty;
    private static FrozenDictionary<string, FrozenDictionary<string, ChildInfo>> _children =
        FrozenDictionary<string, FrozenDictionary<string, ChildInfo>>.Empty;

    public static bool Active { get; private set; }

    public static string JdkPrefix => _jdkPrefix;

    public static long ZipStart => _zipStart;

    private readonly struct Entry
    {
        public readonly long DataOffset;
        public readonly long Length;
        public readonly long CompressedLength;
        public readonly bool IsDir;
        public readonly ushort Method;

        public Entry(long dataOffset, long length, long compressedLength, bool isDir, ushort method)
        {
            DataOffset = dataOffset;
            Length = length;
            CompressedLength = compressedLength;
            IsDir = isDir;
            Method = method;
        }
    }

    private readonly struct ChildInfo
    {
        public readonly bool IsDir;
        public readonly long Length;

        public ChildInfo(bool isDir, long length)
        {
            IsDir = isDir;
            Length = length;
        }
    }

    public static void Init()
    {
        try
        {
            InitCore();
        }
        catch (Exception ex)
        {
            Logger.Fatal($"Container Resolution failed:\n{ex}");
            Environment.Exit(ExitInvalid);
        }
    }

    private static void InitCore()
    {
        string exePath = GetModuleFileNameW();
        using SafeFileHandle h = CreateFileW(exePath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
            IntPtr.Zero, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
        if (h.IsInvalid)
        {
            Logger.Info("[container] CreateFileW({0}) failed win32={1}; trying disk fallback", exePath, Marshal.GetLastWin32Error());
            return;
        }
        if (!GetFileSizeEx(h.DangerousGetHandle(), out long fileLen) || fileLen < EocdSize)
        {
            Logger.Info("[container] No appended ZIP (file too small); using disk fallback");
            return;
        }

        long eocdPos = FindEocd(h, fileLen);
        IntPtr map = CreateFileMappingW(h.DangerousGetHandle(), IntPtr.Zero, PAGE_READONLY, 0, 0, null);
        if (map == IntPtr.Zero)
        {
            throw new InvalidOperationException($"CreateFileMappingW failed win32={Marshal.GetLastWin32Error()}");
        }
        byte* baseAddr = (byte*)MapViewOfFile(map, FILE_MAP_READ, 0, 0, UIntPtr.Zero);
        if (baseAddr == null)
        {
            throw new InvalidOperationException($"MapViewOfFile failed win32={Marshal.GetLastWin32Error()}");
        }
        _base = baseAddr;
        _mapLen = fileLen;
        if (fileLen >= 16 && new ReadOnlySpan<byte>(_base + fileLen - 16, 8).SequenceEqual("SFMC7Z01"u8))
        {
            long length = BinaryPrimitives.ReadInt64LittleEndian(new ReadOnlySpan<byte>(_base + fileLen - 8, 8));
            if (length < 32 || length > fileLen - 16) { throw new InvalidDataException("Invalid 7z footer length"); }
            InitSevenZip(fileLen - 16 - length, length);
        }
        else if (eocdPos >= 0) { InitMapped(fileLen, eocdPos); }
        else { Logger.Info("[container] No appended archive; using disk fallback"); }
    }

    private static void InitSevenZip(long start, long length)
    {
        _zipStart = start;
        SharpCompress.Common.DictionarySizeLimits.Lzma2 = Lzma2HistoryLimit;
        Logger.Info("[container] LZMA2 history limit: {0} MiB", Lzma2HistoryLimit / (1024 * 1024));
        var source = new UnmanagedMemoryStream(_base + start, length);
        IArchive archive = SevenZipArchive.OpenArchive(source);
        if (archive.IsEncrypted) { throw new InvalidDataException("Encrypted 7z archives are not supported"); }
        var entries = new Dictionary<string, Entry>(StringComparer.Ordinal);
        var archiveEntries = new Dictionary<string, IArchiveEntry>(StringComparer.Ordinal);
        var dirs = new HashSet<string>(StringComparer.Ordinal);
        var children = new Dictionary<string, SortedDictionary<string, ChildInfo>>(StringComparer.Ordinal);
        foreach (IArchiveEntry item in archive.Entries)
        {
            string key = (item.Key ?? throw new InvalidDataException("Unnamed 7z entry")).Replace('\\', '/').TrimEnd('/');
            if (item.IsEncrypted || item.IsSplitAfter || item.LinkTarget is not null || !item.IsComplete || item.Size < 0)
            {
                throw new InvalidDataException($"Unsupported 7z entry: {key}");
            }
            if (key.Length == 0 || !entries.TryAdd(key, new Entry(0, item.Size, 0, item.IsDirectory, 0)))
            {
                throw new InvalidDataException($"Invalid or duplicate 7z entry: {key}");
            }
            archiveEntries.Add(key, item);
            if (item.IsDirectory) { dirs.Add(key); }
            string? parent = GetParent(key);
            string child = parent is null ? key : key[(parent.Length + 1)..];
            if (!children.TryGetValue(parent ?? "", out SortedDictionary<string, ChildInfo>? group))
            {
                group = new SortedDictionary<string, ChildInfo>(StringComparer.Ordinal);
                children[parent ?? ""] = group;
            }
            group[child] = new ChildInfo(item.IsDirectory, item.Size);
        }
        _sevenZip = archive;
        _sevenZipEntries = archiveEntries.ToFrozenDictionary(StringComparer.Ordinal);
        InitIndex(entries, dirs, children);
        Logger.Info("[container] 7z archive loaded: compressed={0} bytes", length);
    }

    private static void InitMapped(long fileLen, long eocdPos)
    {
        ushort count = ReadU16(eocdPos + 8);
        uint cdSize = ReadU32(eocdPos + 12);
        uint cdOffset = ReadU32(eocdPos + 16);
        ushort commentLen = ReadU16(eocdPos + 20);
        if (ReadU16(eocdPos + 4) != 0 || ReadU16(eocdPos + 6) != 0 || count != ReadU16(eocdPos + 10)
            || count == ushort.MaxValue || cdSize == uint.MaxValue || cdOffset == uint.MaxValue)
        {
            throw new InvalidDataException("Multi-disk and ZIP64 archives are not supported");
        }
        long zipBase = fileLen - ((long)cdOffset + cdSize + EocdSize + commentLen);
        if (zipBase < 0 || zipBase + cdOffset + cdSize > eocdPos)
        {
            throw new InvalidDataException($"zip out: zipBase={zipBase} cdOffset={cdOffset} cdSize={cdSize} eocdPos={eocdPos}");
        }
        _zipStart = zipBase;
        Logger.Debug("[container] EOCD={0}, entries={1}, centralOffset={2}, centralSize={3}, zipBase={4}, fileLength={5}", eocdPos, count, cdOffset, cdSize, zipBase, fileLen);

        var entries = new Dictionary<string, Entry>(count * 2, StringComparer.Ordinal);
        var dirs = new HashSet<string>(StringComparer.Ordinal);
        var children = new Dictionary<string, SortedDictionary<string, ChildInfo>>(StringComparer.Ordinal);
        long pos = zipBase + cdOffset;
        for (int i = 0; i < count; i++)
        {
            if (pos + CentralSize > eocdPos)
            {
                throw new InvalidDataException($"Central directory entry {i} is out of bounds at {pos}");
            }
            uint sig = ReadU32(pos);
            if (sig != SigCentral)
            {
                throw new InvalidDataException($"Invalid central directory signature 0x{sig:X8} at {pos}");
            }
            ushort flags = ReadU16(pos + 8);
            ushort method = ReadU16(pos + 10);
            uint csize = ReadU32(pos + 20);
            uint usize = ReadU32(pos + 24);
            int fnameLen = ReadU16(pos + 28);
            int extraLen = ReadU16(pos + 30);
            int entryCommentLen = ReadU16(pos + 32);
            uint localOff = ReadU32(pos + 42);
            long next = pos + CentralSize + fnameLen + extraLen + entryCommentLen;
            if (next > eocdPos || fnameLen == 0) { throw new InvalidDataException($"Invalid central entry {i}"); }
            string name = ReadName(pos + CentralSize, fnameLen);
            if ((flags & 1) != 0 || (method != 0 && method != 8))
            {
                throw new InvalidDataException($"Unsupported encrypted or compression method {method} entry: {name}");
            }
            if (csize == uint.MaxValue || usize == uint.MaxValue || localOff == uint.MaxValue)
            {
                throw new InvalidDataException($"ZIP64 entry is not supported: {name}");
            }
            if (method == 0 && csize != usize)
            {
                throw new InvalidDataException($"Stored entry has mismatched sizes: {name}");
            }
            long local = zipBase + localOff;
            if (local < zipBase || local + LocalHeaderSize > zipBase + cdOffset
                || ReadU32(local) != 0x04034b50 || ReadU16(local + 8) != method
                || ReadU16(local + 6) != flags)
            {
                throw new InvalidDataException($"Invalid local header: {name}");
            }
            int localNameLength = ReadU16(local + 26);
            int localExtraLength = ReadU16(local + 28);
            long dataOffset = local + LocalHeaderSize + localNameLength + localExtraLength;
            if (dataOffset > zipBase + cdOffset || csize > zipBase + cdOffset - dataOffset
                || localNameLength != fnameLen || !new ReadOnlySpan<byte>(_base + local + LocalHeaderSize, localNameLength)
                    .SequenceEqual(new ReadOnlySpan<byte>(_base + pos + CentralSize, fnameLen)))
            {
                throw new InvalidDataException($"Invalid local entry data: {name}");
            }
            bool isDir = name.EndsWith('/');
            string key = name.TrimEnd('/');
            if (key.Length == 0 || !entries.TryAdd(key, new Entry(dataOffset, usize, csize, isDir, method)))
            {
                throw new InvalidDataException($"Invalid or duplicate entry: {name}");
            }
            if (isDir) { dirs.Add(key); }

            string? parent = GetParent(key);
            string childName = parent is null ? key : key[(parent.Length + 1)..];
            if (!children.TryGetValue(parent ?? "", out SortedDictionary<string, ChildInfo>? grp))
            {
                grp = new SortedDictionary<string, ChildInfo>(StringComparer.Ordinal);
                children[parent ?? ""] = grp;
            }
            grp[childName] = new ChildInfo(isDir, usize);

            pos += CentralSize + fnameLen + extraLen + entryCommentLen;
        }
        if (pos != eocdPos)
        {
            throw new InvalidDataException($"remains {eocdPos - pos} B");
        }
        InitIndex(entries, dirs, children);
    }

    private static void InitIndex(Dictionary<string, Entry> entries, HashSet<string> dirs,
        Dictionary<string, SortedDictionary<string, ChildInfo>> children)
    {
        var allDirs = new HashSet<string>(dirs, StringComparer.Ordinal);
        foreach (string k in entries.Keys)
        {
            int idx = k.IndexOf('/');
            while (idx > 0)
            {
                allDirs.Add(k[..idx]);
                idx = k.IndexOf('/', idx + 1);
            }
        }
        foreach (string dir in allDirs)
        {
            if (entries.TryGetValue(dir, out Entry existing) && !existing.IsDir)
            {
                throw new InvalidDataException($"Entry is both a file and directory: {dir}");
            }
            if (!entries.ContainsKey(dir)) { entries.Add(dir, new Entry(0, 0, 0, true, 0)); }
            string? parent = GetParent(dir);
            string child = parent is null ? dir : dir[(parent.Length + 1)..];
            if (!children.TryGetValue(parent ?? "", out SortedDictionary<string, ChildInfo>? group))
            {
                group = new SortedDictionary<string, ChildInfo>(StringComparer.Ordinal);
                children[parent ?? ""] = group;
            }
            group[child] = new ChildInfo(true, 0);
        }
        _dirs = allDirs.ToFrozenDictionary(k => k, _ => (byte)1, StringComparer.Ordinal);
        _entries = entries.ToFrozenDictionary(StringComparer.Ordinal);
        var caseInsensitiveKeys = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (string entryKey in entries.Keys)
        {
            if (!caseInsensitiveKeys.TryAdd(entryKey, entryKey)) { caseInsensitiveKeys[entryKey] = null; }
        }
        _caseInsensitiveKeys = caseInsensitiveKeys.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

        var childMap = new Dictionary<string, Dictionary<string, ChildInfo>>(StringComparer.Ordinal);
        foreach (KeyValuePair<string, SortedDictionary<string, ChildInfo>> kv in children)
        {
            childMap[kv.Key] = kv.Value.ToDictionary(x => x.Key, x => x.Value, StringComparer.Ordinal);
        }
        foreach (string d in _dirs.Keys)
        {
            if (!childMap.ContainsKey(d)) { childMap[d] = new Dictionary<string, ChildInfo>(StringComparer.Ordinal); }
        }
        var frozenChildren = new Dictionary<string, FrozenDictionary<string, ChildInfo>>(StringComparer.Ordinal);
        foreach (KeyValuePair<string, Dictionary<string, ChildInfo>> kv in childMap)
        {
            frozenChildren[kv.Key] = kv.Value.ToFrozenDictionary(StringComparer.Ordinal);
        }
        _children = frozenChildren.ToFrozenDictionary(StringComparer.Ordinal);

        _jdkPrefix = "";
        if (!_entries.ContainsKey("bin/server/jvm.dll"))
        {
            foreach (string k in _entries.Keys)
            {
                int slash = k.IndexOf('/');
                if (slash > 0 && k.AsSpan(slash + 1).Equals("bin/server/jvm.dll", StringComparison.OrdinalIgnoreCase))
                {
                    _jdkPrefix = k[..slash];
                    break;
                }
            }
        }

        Active = true;
        Logger.Info("[container] Ready: {0} entries, {1} directories, JDK prefix='{2}', mapped bytes={3}", _entries.Count, _dirs.Count, _jdkPrefix, _mapLen);
    }

    // ------------------------------------------------------------------ 映射规则

    /// <summary>Maps a Z: path to an archive key, trying the exact path before the JDK prefix.</summary>
    public static bool TryMapKey(string rest, out string key, out bool isDir)
    {
        key = "";
        isDir = false;
        if (!Active || string.IsNullOrEmpty(rest)) { return false; }
        string k = rest.Replace('\\', '/');

        if (_entries.ContainsKey(k)) { return Get(k, out key, out isDir); }

        string? prefixed = _jdkPrefix.Length > 0 && !k.StartsWith(_jdkPrefix + "/", StringComparison.OrdinalIgnoreCase)
            ? _jdkPrefix + "/" + k : null;
        if (prefixed is not null && _entries.ContainsKey(prefixed)) { return Get(prefixed, out key, out isDir); }
        if (TryGetCaseInsensitive(k, out key, out isDir)) { return true; }
        return prefixed is not null && TryGetCaseInsensitive(prefixed, out key, out isDir);
    }

    private static bool TryGetCaseInsensitive(string requested, out string key, out bool isDir)
    {
        key = "";
        isDir = false;
        if (!_caseInsensitiveKeys.TryGetValue(requested, out string? canonical)) { return false; }
        if (canonical is null)
        {
            Logger.Error("[container] Ambiguous case-insensitive path: {0}", requested);
            return false;
        }
        return Get(canonical, out key, out isDir);
    }

    private static bool Get(string key, out string outKey, out bool isDir)
    {
        Entry e = _entries[key];
        outKey = key;
        isDir = e.IsDir;
        return true;
    }

    public static bool HasEntry(string key)
    {
        return Active && _entries.ContainsKey(key);
    }


    public static ContainerFile? OpenRead(string key)
    {
        if (!Active || !_entries.TryGetValue(key, out Entry e) || e.IsDir) { return null; }
        return new ContainerFile(key, e.Length);
    }

    public static long GetLength(string key)
    {
        if (!Active || !_entries.TryGetValue(key, out Entry e)) { throw new KeyNotFoundException($"Container entry not found: {key}"); }
        return e.Length;
    }

    public static bool HasFile(string key) => Active && _entries.ContainsKey(key) && !_dirs.ContainsKey(key);

    public static bool HasDir(string key) => Active && _dirs.ContainsKey(key);

    public static string MaterializeRuntime(string virtualJvmPath, string runtimeHome)
    {
        if (!Active)
        {
            throw new InvalidOperationException("Cannot materialize runtime files without an active container");
        }

        string normalizedPath = virtualJvmPath.Replace('/', '\\');
        if (normalizedPath.StartsWith(@"\??\", StringComparison.OrdinalIgnoreCase)
            || normalizedPath.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase))
        {
            normalizedPath = normalizedPath[4..];
        }
        if (normalizedPath.Length < 3 || (normalizedPath[0] != 'Z' && normalizedPath[0] != 'z')
            || normalizedPath[1] != ':' || normalizedPath[2] != '\\')
        {
            throw new ArgumentException($"Runtime JVM path must be under the virtual Z: drive: {virtualJvmPath}", nameof(virtualJvmPath));
        }

        string rest = normalizedPath[3..].Replace('\\', '/');
        if (!TryMapKey(rest, out string jvmKey, out bool isDirectory) || isDirectory
            || !jvmKey.EndsWith("bin/server/jvm.dll", StringComparison.OrdinalIgnoreCase))
        {
            throw new FileNotFoundException($"Configured JVM library was not found in container for virtual path '{virtualJvmPath}' (archive key: '{jvmKey}')");
        }

        string prefix = jvmKey[..^"bin/server/jvm.dll".Length];
        string root = Path.GetFullPath(runtimeHome);
        string rootWithSeparator = Path.EndsInDirectorySeparator(root) ? root : root + Path.DirectorySeparatorChar;
        string[] runtimeDirectories = ["bin", "conf", "include", "jmods", "legal", "lib", "man"];

        Directory.CreateDirectory(root);
        int extracted = 0;
        foreach (KeyValuePair<string, Entry> item in _entries)
        {
            if (item.Value.IsDir || !item.Key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string relativePath = item.Key[prefix.Length..];
            int slash = relativePath.IndexOf('/');
            string topLevel = slash < 0 ? relativePath : relativePath[..slash];
            bool nativeLibrary = relativePath.EndsWith(".dll", StringComparison.OrdinalIgnoreCase);
            if (!nativeLibrary && slash >= 0 && !runtimeDirectories.Contains(topLevel, StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            string targetPath = Path.GetFullPath(Path.Combine(root, relativePath.Replace('/', Path.DirectorySeparatorChar)));
            if (!targetPath.StartsWith(rootWithSeparator, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException($"Runtime file path escapes destination directory: {item.Key}");
            }

            if (File.Exists(targetPath) && new FileInfo(targetPath).Length == item.Value.Length)
            {
                continue;
            }

            Directory.CreateDirectory(Path.GetDirectoryName(targetPath)!);
            File.WriteAllBytes(targetPath, ReadAllBytes(item.Key));
            extracted++;
        }

        string jvmPath = Path.Combine(root, "bin", "server", "jvm.dll");
        string modulesPath = Path.Combine(root, "lib", "modules");
        if (!File.Exists(jvmPath) || !File.Exists(modulesPath))
        {
            throw new IOException($"Incomplete runtime extracted from archive prefix '{prefix}': jvm.dll={File.Exists(jvmPath)}, lib/modules={File.Exists(modulesPath)}");
        }

        Logger.Info("Materialized {0} runtime file(s) from container prefix '{1}' to {2}", extracted, prefix, root);
        return root;
    }

    public static void ReadAt(string key, Span<byte> dest, long offset)
    {
        if (!Active) { throw new InvalidOperationException("Container is not active"); }
        Entry e = _entries[key];
        if (offset < 0 || offset > e.Length || dest.Length > e.Length - offset)
        {
            throw new ArgumentOutOfRangeException(nameof(offset), $"Container read out of range: key={key} offset={offset} length={dest.Length} size={e.Length}");
        }
        if (_sevenZip is not null)
        {
            lock (SevenZipLock)
            {
                using Stream decoded = _sevenZipEntries[key].OpenEntryStream();
                ReadDecoded(key, decoded, dest, offset, e.Length);
            }
            return;
        }
        if (e.Method == 0)
        {
            fixed (byte* pd = dest)
            {
                Buffer.MemoryCopy(_base + e.DataOffset + offset, pd, dest.Length, dest.Length);
            }
            return;
        }

        using var source = new UnmanagedMemoryStream(_base + e.DataOffset, e.CompressedLength);
        using var inflater = new DeflateStream(source, CompressionMode.Decompress);
        ReadDecoded(key, inflater, dest, offset, e.Length);
    }

    private static void ReadDecoded(string key, Stream decoded, Span<byte> dest, long offset, long length)
    {
        bool full = offset == 0 && dest.Length == length;
        Span<byte> skip = stackalloc byte[8192];
        while (offset > 0)
        {
            int read = decoded.Read(skip[..(int)Math.Min(offset, skip.Length)]);
            if (read == 0) { throw new InvalidDataException($"Truncated compressed entry: {key}"); }
            offset -= read;
        }
        decoded.ReadExactly(dest);
        if (full && decoded.ReadByte() != -1)
        {
            throw new InvalidDataException($"Compressed entry exceeds declared size: {key}");
        }
    }

    public static byte[] ReadAllBytes(string key)
    {
        long len = GetLength(key);
        var buf = new byte[len];
        ReadAt(key, buf, 0);
        return buf;
    }

    public static List<(string Name, bool IsDir, long Length)> EnumerateChildren(string key)
    {
        var list = new List<(string, bool, long)>();
        if (!Active) { return list; }
        if (_children.TryGetValue(key, out var grp))
        {
            foreach (KeyValuePair<string, ChildInfo> kv in grp)
            {
                list.Add((kv.Key, kv.Value.IsDir, kv.Value.Length));
            }
        }
        return list;
    }

    public static bool IsDirKey(string key) => Active && _dirs.ContainsKey(key);

    public static int EntryCount => Active ? _entries.Count : 0;


    public sealed class ContainerFile
    {
        private readonly string _key;
        private readonly long _length;
        private long _pos;

        internal ContainerFile(string key, long length)
        {
            _key = key;
            _length = length;
        }

        public long Length => _length;
        public long Position { get => _pos; set => _pos = value; }

        public int Read(Span<byte> dest)
        {
            long want = Math.Min(dest.Length, _length - _pos);
            if (want <= 0) { return 0; }
            ReadAt(_key, dest[..(int)want], _pos);
            _pos += want;
            return (int)want;
        }
    }

    public static void Warmup(string restProbe, string keyProbe)
    {
        if (!Active) { return; }
        _ = TryMapKey(restProbe, out _, out _);
        _ = TryMapKey(@"bin\server\jvm.dll", out _, out _);
        if (_entries.TryGetValue(keyProbe, out Entry e) && !e.IsDir && e.Length > 0)
        {
            int chunk = (int)Math.Min(e.Length, 64 * 1024);
            var buf = new byte[chunk];
            ReadAt(keyProbe, buf, 0);
        }
        _ = EnumerateChildren("");
        foreach (string d in _dirs.Keys.Take(4)) { _ = EnumerateChildren(d); }
        Logger.Debug("Container read and map paths warmed");
    }


    private static byte* P(long off) => _base + off;

    private static uint ReadU32(long off)
    {
        return BinaryPrimitives.ReadUInt32LittleEndian(new ReadOnlySpan<byte>(P(off), 4));
    }

    private static ushort ReadU16(long off)
    {
        return BinaryPrimitives.ReadUInt16LittleEndian(new ReadOnlySpan<byte>(P(off), 2));
    }

    private static string ReadName(long off, int len)
    {
        return Encoding.UTF8.GetString(new ReadOnlySpan<byte>(P(off), len));
    }

    private static string? GetParent(string key)
    {
        int idx = key.LastIndexOf('/');
        return idx < 0 ? null : key[..idx];
    }


    private const uint GENERIC_READ = 0x80000000;
    private const uint FILE_SHARE_READ = 0x1;
    private const uint FILE_SHARE_WRITE = 0x2;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_ATTRIBUTE_NORMAL = 0x80;
    private const uint PAGE_READONLY = 0x02;
    private const uint FILE_MAP_READ = 0x0004;
    private const int EocdBackScan = 64 * 1024;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int GetModuleFileNameW(IntPtr hModule, StringBuilder lpFilename, int nSize);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileSizeEx(IntPtr hFile, out long lpFileSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateFileMappingW(IntPtr hFile, IntPtr lpAttributes, uint flProtect,
        uint dwMaximumSizeHigh, uint dwMaximumSizeLow, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern byte* MapViewOfFile(IntPtr hFileMappingObject, uint dwDesiredAccess,
        uint dwFileOffsetHigh, uint dwFileOffsetLow, UIntPtr dwNumberOfBytesToMap);

    private static string GetModuleFileNameW()
    {
        var sb = new StringBuilder(1024);
        int n = GetModuleFileNameW(IntPtr.Zero, sb, sb.Capacity);
        if (n == 0)
        {
            throw new InvalidOperationException($"GetModuleFileNameW failed win32={Marshal.GetLastWin32Error()}");
        }
        return sb.ToString();
    }

    private static long FindEocd(SafeFileHandle h, long fileLen)
    {
        long tailStart = Math.Max(0, fileLen - (EocdBackScan + EocdSize));
        long tailLen = fileLen - tailStart;
        if (!SetFilePointerEx(h.DangerousGetHandle(), tailStart, IntPtr.Zero, FILE_BEGIN))
        {
            return -1;
        }
        byte[] tail = new byte[tailLen];
        bool ok = false;
        fixed (byte* p = tail)
        {
            uint total = 0;
            while (total < tailLen)
            {
                if (!ReadFile(h.DangerousGetHandle(), p + total, (uint)Math.Min(tailLen - total, 1 << 20), out uint r, IntPtr.Zero))
                {
                    break;
                }
                total += r;
                if (r == 0) { break; }
            }
            ok = total == tailLen;
        }
        if (!ok) { return -1; }
        for (long i = tailLen - EocdSize; i >= 0; i--)
        {
            if (BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan((int)i, 4)) != SigEocd) { continue; }
            ushort commentLen = BinaryPrimitives.ReadUInt16LittleEndian(tail.AsSpan((int)i + 20, 2));
            if (commentLen == fileLen - (tailStart + i) - EocdSize)
            {
                return tailStart + i;
            }
        }
        return -1;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern unsafe bool ReadFile(IntPtr hFile, byte* lpBuffer, uint nNumberOfBytesToRead, out uint lpNumberOfBytesRead, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetFilePointerEx(IntPtr hFile, long liDistanceToMove, IntPtr lpNewFilePointer, uint dwMoveMethod);

    private const uint FILE_BEGIN = 0;
}
