using System;
using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace SingleFileMc;

public static class Logger
{
    private const int LogLineMax = 1024;
    private static readonly object FileLock = new object();
    private static readonly ConcurrentDictionary<uint, string> ThreadNames = new();
    
    private static string _minLevel = "TRACE";
    private static bool _toFile;
    private static bool _vtEnabled;
    
    private static FileStream? _fileStream;
    private static StreamWriter? _fileWriter;
    private static string _logDir = "logs";

    private static readonly string[] Levels = ["TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL"];
    private static readonly ConsoleColor[] Colors = 
    [
        ConsoleColor.Green, 
        ConsoleColor.Cyan, 
        ConsoleColor.White, 
        ConsoleColor.Yellow, 
        ConsoleColor.Red, 
        ConsoleColor.DarkRed
    ];

    [DllImport("kernel32.dll")] private static extern IntPtr GetStdHandle(int nStdHandle);
    [DllImport("kernel32.dll")] private static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);
    [DllImport("kernel32.dll")] private static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);
    private const int STD_OUTPUT_HANDLE = -11;
    private const int STD_ERROR_HANDLE = -12;
    private const uint ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004;

    internal static bool NeedsConsoleTranslation { get; private set; }

    /// <summary>
    /// 启用 Windows 控制台的 VT100 虚拟终端转义码支持�??
    /// </summary>
    public static void EnableVirtualTerminal()
    {
        IntPtr hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        IntPtr hErr = GetStdHandle(STD_ERROR_HANDLE);
        _vtEnabled = EnableForHandle(hOut);
        if (hErr != hOut) { _ = EnableForHandle(hErr); }
    }

    private static bool EnableForHandle(IntPtr handle)
    {
        if (handle == IntPtr.Zero || handle == new IntPtr(-1) || !GetConsoleMode(handle, out uint mode)) { return false; }
        if ((mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0 || SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING)) { return true; }
        NeedsConsoleTranslation = true;
        return false;
    }

    public static void SetLevel(string level) => _minLevel = level;
    public static void SetLogDir(string dir) => _logDir = dir;

    /// <summary>
    /// 为当前线程命名，用于日志前缀�?
    /// </summary>
    public static void SetName(string name) => ThreadNames[(uint)Environment.CurrentManagedThreadId] = name;

    private static bool ShouldLog(string level)
    {
        int current = Array.IndexOf(Levels, level);
        int min = Array.IndexOf(Levels, _minLevel);
        return current >= min;
    }

    private static string BuildLine(string level, string body)
    {
        uint tid = (uint)Environment.CurrentManagedThreadId;
        string threadName = ThreadNames.TryGetValue(tid, out var n) ? n : $"TID-{tid}";
        //return $"[{DateTime.Now:yyyy-MM-dd}] [{DateTime.Now:HH:mm:ss}] [{threadName}/{level}]: {body}";
        return $"[{DateTime.Now:HH:mm:ss}] [{threadName}/{level}]: {body}";
    }

    private static void ConsoleOut(string level, string body)
    {
        string line = BuildLine(level, body);
        
        if (_vtEnabled)
        {
            int idx = Array.IndexOf(Levels, level);
            string color = idx switch
            {
                0 => "\x1b[92m", // TRACE
                1 => "\x1b[96m", // DEBUG
                2 => "\x1b[97m", // INFO
                3 => "\x1b[93m", // WARN
                4 => "\x1b[91m", // ERROR
                5 => "\x1b[31m", // FATAL
                _ => "\x1b[0m"
            };
            Console.WriteLine($"{color}{line}\x1b[0m");
        }
        else
        {
            var prev = Console.ForegroundColor;
            int idx = Array.IndexOf(Levels, level);
            if (idx >= 0) Console.ForegroundColor = Colors[idx];
            Console.WriteLine(line);
            Console.ForegroundColor = prev;
        }
    }

    private static void FileOut(string level, string body)
    {
        if (!_toFile) return;
        lock (FileLock)
        {
            _fileWriter?.WriteLine(BuildLine(level, body));
            _fileWriter?.Flush();
        }
    }

    private static void Log(string level, string format, params object?[] args)
    {
        if (!ShouldLog(level)) return;
        string body = args.Length > 0 ? string.Format(format, args) : format;
        if (body.Length > LogLineMax) body = body[..LogLineMax];

        ConsoleOut(level, body);
        FileOut(level, body);
    }

    public static void Trace(string format, params object?[] args) => Log("TRACE", format, args);
    public static void Debug(string format, params object?[] args) => Log("DEBUG", format, args);
    public static void Info(string format, params object?[] args) => Log("INFO", format, args);
    public static void Warn(string format, params object?[] args) => Log("WARN", format, args);
    public static void Error(string format, params object?[] args) => Log("ERROR", format, args);
    public static void Fatal(string format, params object?[] args) => Log("FATAL", format, args);
    public static void EnableFile(bool enable)
    {
        lock (FileLock)
        {
            if (_toFile == enable) return;
            if (enable)
            {
                Directory.CreateDirectory(_logDir);
                string latestPath = Path.Combine(_logDir, "latest.log");

                if (File.Exists(latestPath))
                {
                    string timestamp = DateTime.Now.ToString("yyyy-MM-dd_HH-mm-ss");
                    string archiveName = $"{timestamp}.log";
                    string archivePath = Path.Combine(_logDir, archiveName);
                    try { File.Move(latestPath, archivePath); } catch { /* ignore */ }
                }

                _fileStream = new FileStream(latestPath, FileMode.CreateNew, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
                _fileWriter = new StreamWriter(_fileStream, Encoding.UTF8) { AutoFlush = true };
            }
            else
            {
                _fileWriter?.Dispose();
                _fileWriter = null;
                _fileStream?.Dispose();
                _fileStream = null;
            }
            _toFile = enable;
        }
    }

    public static void Shutdown()
    {
        EnableFile(false);
    }
}