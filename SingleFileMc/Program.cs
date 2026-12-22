using System.IO.Compression;
using System.Reflection.PortableExecutable;
using System.Runtime;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace SingleFileMc;

/// <summary>
/// Starts the JVM and Minecraft over the virtual file system. JIT-sensitive paths are warmed
/// before hooks are installed; process exit bypasses CLR teardown while hooks may be active.
/// </summary>
internal static class Program
{
    // Change this absolute DOS path to relocate the virtual filesystem (for example, C:\test).
    private const string VirtualRootSetting = @"mc";
    internal static readonly string LIBRARIES_PATH = "Z:\\;Z:\\mc.jar";
    internal static readonly string RUNTIME_PATH = NormalizeVirtualRoot(VirtualRootSetting);
    internal static readonly string GAME_DIRECTORY = AppContext.BaseDirectory;
    internal static string RuntimeHomeDirectory { get; private set; } = "";
    internal static string RuntimeDllDirectory { get; private set; } = "";

    /// <summary>jvm.dll 是否从容器加载 (假 SEC_IMAGE, 虚拟根路径)。false = 磁盘真实 JDK。
    /// McLaunch 据此决定是否显式 -Djava.home。</summary>
    public static bool JvmFromContainer;

    /// <summary>PHASE11-AOT: NativeAOT 进程标志。AOT 下无 JIT —— 所有 JIT 预热
    /// (PrepareMethod 反射预热 / GetMethod) 无意义且触发 AOT 反射告警, 统一跳过。</summary>
    public static bool IsAot => !RuntimeFeature.IsDynamicCodeSupported;

    private static string NormalizeVirtualRoot(string value)
    {
        string full = Path.GetFullPath(value);
        return Path.EndsInDirectorySeparator(full) ? full : full + Path.DirectorySeparatorChar;
    }

    internal static string? VirtualRelativePath(string? path)
    {
        if (string.IsNullOrEmpty(path)) { return null; }
        if (path.StartsWith(@"\??\", StringComparison.OrdinalIgnoreCase) || path.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase)) { path = path[4..]; }
        string root = RUNTIME_PATH;
        if (path.StartsWith(root, StringComparison.OrdinalIgnoreCase)) { return path[root.Length..].TrimEnd('\\'); }
        string withoutTrailingSeparator = Path.TrimEndingDirectorySeparator(root);
        return path.Equals(withoutTrailingSeparator, StringComparison.OrdinalIgnoreCase) ? "" : null;
    }

    private static int Main(string[] args)
    {
        Logger.EnableVirtualTerminal();
        Logger.SetName("main");
        Logger.SetLevel("TRACE");
        //Logger.SetLogDir(Path.Combine(AppContext.BaseDirectory, "logs", "singlefilemc"));
        //Logger.EnableFile(true);
        AppContext.SetSwitch("System.Runtime.TieredCompilation", false);

        // Keep host diagnostics separate from Minecraft's own logs/latest.log.
        Logger.Info("=== Minecraft Startup ===");
        //Logger.Info("Runtime: AOT={0}, BaseDirectory={1}", IsAot, AppContext.BaseDirectory);
        Logger.Info("{0} Minecraft argument(s)", args.Length);
        Logger.Info("Initializing container data source");
        Container.Init();
        Logger.Info("Container initialization complete: active={0}", Container.Active);

        // Capture exceptions raised during hook execution for diagnostics.
        AppDomain.CurrentDomain.FirstChanceException += (s, e) =>
        {
            Logger.Error("{0}: {1}{2}{3}", e.Exception.GetType().Name, e.Exception.Message, Environment.NewLine, e.Exception);
        };

        Logger.Debug("Warming teardown paths before hooks");
        WarmupTeardownPaths();

        // Resolve virtual JVM paths to the configured data source.
        string zJava = Path.Combine(RUNTIME_PATH, "bin", "java.dll");
        string realJava = FakeFileSystem.ToRealPath(zJava)
            ?? throw new InvalidOperationException($"cannot resolve real path for {zJava}");
        string zJvm = Path.Combine(RUNTIME_PATH, "bin", "server", "jvm.dll");
        string realJvm = FakeFileSystem.ToRealPath(zJvm)
            ?? throw new InvalidOperationException($"cannot resolve real path for {zJvm}");

        Logger.Info("Resolved JVM paths: java={0}; jvm={1}", realJava, realJvm);
        CheckJvmDependencies(realJvm);
        Logger.Debug("Warming launch pipeline before installing hooks");
        PreJitWarmup(realJava, realJvm);
        bool virtualJna = PrepareVirtualJna();
        Logger.Info("Installing filesystem hooks");
        FakeFileSystem.Init();
        Logger.Info("Filesystem hooks installed");

        Logger.Info("Starting JVM through JNI with virtual root {0}", RUNTIME_PATH);

        //string jvmLoadPath = realJvm;
        //if (Container.Active)
        //{
        //    string? diskJvm = FakeFileSystem.ToRealDiskPath(zJvm);
        //    if (diskJvm is not null)
        //    {
        //        jvmLoadPath = diskJvm;
        //        RuntimeHomeDirectory = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(diskJvm)!, "..", ".."));
        //        RuntimeDllDirectory = Path.Combine(RuntimeHomeDirectory, "bin");
        //        JvmFromContainer = false;
        //        Logger.Info("Container active; loading jvm.dll from disk: {0}", diskJvm);
        //    }
        //    else
        //    {
        //        string exePath = Environment.ProcessPath
        //            ?? throw new InvalidOperationException("Cannot determine executable path for runtime DLL cache");
        //        var exeInfo = new FileInfo(exePath);
        //        string cacheVersion = $"{exeInfo.Length:X}-{exeInfo.LastWriteTimeUtc.Ticks:X}";
        //        string runtimeHome = Path.Combine(Path.GetTempPath(), "SingleFileMc", Path.GetFileNameWithoutExtension(exePath), cacheVersion, "runtime");
        //        RuntimeHomeDirectory = Container.MaterializeRuntime(zJvm, runtimeHome);
        //        RuntimeDllDirectory = Path.Combine(RuntimeHomeDirectory, "bin");
        //        jvmLoadPath = Path.Combine(RuntimeDllDirectory, "server", "jvm.dll");
        //        JvmFromContainer = false;
        //        Logger.Info("Loading container JVM from extracted native runtime: {0}", jvmLoadPath);
        //    }
        //}
        //else
        //{
        //    RuntimeHomeDirectory = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(realJvm)!, "..", ".."));
        //    RuntimeDllDirectory = Path.Combine(RuntimeHomeDirectory, "bin");
        //}
        string jvmLoadPath = realJvm;
        JvmFromContainer = Container.Active && VirtualRelativePath(realJvm) is not null;
        RuntimeHomeDirectory = JvmFromContainer
            ? RUNTIME_PATH
            : Path.GetFullPath(Path.Combine(Path.GetDirectoryName(realJvm)!, "..", ".."));
        RuntimeDllDirectory = JvmFromContainer
            ? Path.Combine(RUNTIME_PATH, "bin")
            : Path.Combine(RuntimeHomeDirectory, "bin");
        Logger.Info("Runtime home: {0}; native DLL directory: {1}", RuntimeHomeDirectory, RuntimeDllDirectory);
        //if (Container.Active)
        //{
        //    string? diskJvm = FakeFileSystem.ToRealDiskPath(zJvm);
        //    if (diskJvm is not null)
        //    {
        //        jvmLoadPath = diskJvm;
        //        JvmFromContainer = false;
        //        Logger.Info("Container active; loading jvm.dll from disk: {0}", diskJvm);
        //    }
        //    else
        //    {
        //        JvmFromContainer = true;
        //        Logger.Warn("No disk JDK found; loading jvm.dll from container: {0}", realJvm);
        //    }
        //}


        McLaunch.SetNativeDllDirectory(RuntimeDllDirectory);
        _ = JniPlumbing.RtlGetLastNtStatus();
        Logger.Info("Loading JVM: path={0}, flags=0x{1:X}", jvmLoadPath, JniPlumbing.LOAD_WITH_ALTERED_SEARCH_PATH);
        IntPtr hJvm = JniPlumbing.LoadLibraryExW(jvmLoadPath, IntPtr.Zero, JniPlumbing.LOAD_WITH_ALTERED_SEARCH_PATH);
        int lastLoadError = hJvm == IntPtr.Zero ? Marshal.GetLastWin32Error() : 0;
        int lastThreadStatus = JniPlumbing.RtlGetLastNtStatus();
        FakeFileSystem.LogImageQueries();
        if (hJvm == IntPtr.Zero)
        {
            Logger.Error("LoadLibraryExW({0}) failed; Win32={1}; thread last NTSTATUS=0x{2:X8} (diagnostic, may not be loader status)", jvmLoadPath, lastLoadError, lastThreadStatus);
            if (JvmFromContainer)
            {
                string? diskJvm = FakeFileSystem.ToRealDiskPath(zJvm);
                Logger.Warn("Container load failed; trying disk JDK: {0}", diskJvm ?? "(none)");
                if (diskJvm is not null)
                {
                    string diskHome = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(diskJvm)!, "..", ".."));
                    string diskBin = Path.Combine(diskHome, "bin");
                    McLaunch.SetNativeDllDirectory(diskBin);
                    hJvm = JniPlumbing.LoadLibraryExW(diskJvm, IntPtr.Zero, JniPlumbing.LOAD_WITH_ALTERED_SEARCH_PATH);
                    if (hJvm != IntPtr.Zero)
                    {
                        JvmFromContainer = false;
                        RuntimeHomeDirectory = diskHome;
                        RuntimeDllDirectory = diskBin;
                    }
                    else
                    {
                        lastLoadError = Marshal.GetLastWin32Error();
                        Logger.Error("LoadLibraryExW({0}) failed; Win32={1}", diskJvm, lastLoadError);
                    }
                }
            }
            if (hJvm == IntPtr.Zero)
            {
                Logger.Fatal("All jvm.dll load attempts failed; Win32={0}", lastLoadError);
                FakeFileSystem.Shutdown(); // restore ntdll stubs before exit
                FakeFileSystem.CleanupCache(); // PHASE15: 物化缓存已写入, 失败退出也清理
                TerminateProcess(GetCurrentProcess(), 1);
                return 1; // unreachable
            }
        }
        Logger.Info("jvm.dll loaded at 0x{0:X}; source={1}", hJvm.ToInt64(), JvmFromContainer ? "container" : "disk");

        Logger.Info("Launching Minecraft");
        int mcCode = McLaunch.Run(hJvm, args, virtualJna);
        Logger.Info("Launch completed with code {0}", mcCode);

        // Avoid CLR teardown while hooks may still be active; clean cache on all return paths.
        FakeFileSystem.CleanupCache();
        Logger.Info("Terminating process with code {0} without hook teardown", mcCode);
        TerminateProcess(GetCurrentProcess(), (uint)mcCode);
        return mcCode; // unreachable
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern void TerminateProcess(IntPtr hProcess, uint uExitCode);

    private static bool PrepareVirtualJna()
    {
        const string resource = "com/sun/jna/win32-x86-64/jnidispatch.dll";
        string virtualDll = Path.Combine(RUNTIME_PATH, "cache", "natives", "jnidispatch.dll");
        if (RuntimeInformation.ProcessArchitecture != Architecture.X64)
        {
            Logger.Warn("[jna] In-memory dispatch staging is unavailable for architecture {0}; JNA retains its normal loading behavior", RuntimeInformation.ProcessArchitecture);
            return false;
        }

        string virtualJar = Path.Combine(RUNTIME_PATH, "mc.jar");
        string? jarPath = FakeFileSystem.ToRealPath(virtualJar);
        if (jarPath is null)
        {
            Logger.Warn("[jna] {0} was not found; JNA retains its normal loading behavior, including possible temporary files", virtualJar);
            return false;
        }

        try
        {
            string? jarRelativePath = VirtualRelativePath(jarPath);
            using Stream jarStream = Container.Active && jarRelativePath is not null
                ? new MemoryStream(Container.ReadAllBytes(Container.TryMapKey(jarRelativePath, out string key, out bool isDir) && !isDir
                    ? key : throw new FileNotFoundException("Game JAR is absent from the container", jarPath)), writable: false)
                : File.OpenRead(jarPath);
            using var jar = new ZipArchive(jarStream, ZipArchiveMode.Read);
            ZipArchiveEntry? entry = jar.GetEntry(resource);
            if (entry is null)
            {
                Logger.Warn("[jna] Resource {0} not found in {1}; JNA retains its normal loading behavior, including possible temporary files", resource, jarPath);
                return false;
            }
            using Stream source = entry.Open();
            using var data = new MemoryStream();
            source.CopyTo(data);
            byte[] image = data.ToArray();
            using var pe = new PEReader(new MemoryStream(image, writable: false));
            if (pe.PEHeaders.CoffHeader.Machine != Machine.Amd64 || pe.PEHeaders.PEHeader is null)
            {
                throw new BadImageFormatException("JNA dispatch resource is not a valid x64 PE image");
            }
            FakeFileSystem.WriteVirtualNativesFile(virtualDll, image);
            Logger.Info("[jna] Staged {0} ({1} bytes) from {2}!/{3} in memory; no native temporary file", virtualDll, image.Length, jarPath, resource);
            return true;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or BadImageFormatException or UnauthorizedAccessException or SharpCompress.Common.SharpCompressException)
        {
            Logger.Error("[jna] Failed to stage {0} from {1}: {2}", resource, jarPath, ex);
            throw;
        }
    }

    private static void CheckJvmDependencies(string jvmPath)
    {
        try
        {
            byte[] image;
            string? relativePath = VirtualRelativePath(jvmPath);
            if (Container.Active && relativePath is not null)
            {
                if (!Container.TryMapKey(relativePath, out string key, out bool isDir) || isDir)
                {
                    Logger.Error("JVM dependency check: container image not found: {0}", jvmPath);
                    return;
                }
                image = Container.ReadAllBytes(key);
            }
            else
            {
                image = File.ReadAllBytes(jvmPath);
            }

            using var stream = new MemoryStream(image, writable: false);
            using var reader = new PEReader(stream);
            PEHeader header = reader.PEHeaders.PEHeader ?? throw new BadImageFormatException("JVM PE optional header missing");
            DirectoryEntry imports = header.ImportTableDirectory;
            if (imports.RelativeVirtualAddress == 0)
            {
                Logger.Info("JVM dependency check: no static imports");
                return;
            }
            var descriptors = reader.GetSectionData(imports.RelativeVirtualAddress).GetReader();
            string serverDirectory = Path.GetDirectoryName(jvmPath) ?? throw new InvalidOperationException($"JVM path has no parent: {jvmPath}");
            string binDirectory = Path.GetDirectoryName(serverDirectory) ?? throw new InvalidOperationException($"JVM path has no bin directory: {jvmPath}");
            Logger.Info("JVM dependency check: static import candidates (not a loader search trace)");
            bool terminated = false;
            while (descriptors.RemainingBytes >= 20)
            {
                int lookup = descriptors.ReadInt32();
                int timestamp = descriptors.ReadInt32();
                int forwarder = descriptors.ReadInt32();
                int nameRva = descriptors.ReadInt32();
                int address = descriptors.ReadInt32();
                if ((lookup | timestamp | forwarder | nameRva | address) == 0) { terminated = true; break; }
                if (nameRva <= 0) { throw new BadImageFormatException("Invalid import name RVA"); }
                var nameReader = reader.GetSectionData(nameRva).GetReader();
                var nameBytes = new List<byte>();
                bool nameTerminated = false;
                while (nameReader.RemainingBytes > 0 && nameBytes.Count < 260)
                {
                    byte value = nameReader.ReadByte();
                    if (value == 0) { nameTerminated = true; break; }
                    nameBytes.Add(value);
                }
                if (nameBytes.Count == 0 || !nameTerminated)
                {
                    throw new BadImageFormatException("Invalid or unterminated import name");
                }
                string name = Encoding.ASCII.GetString(nameBytes.ToArray());
                if (name.Contains('\\') || name.Contains('/') || name.Contains(':'))
                {
                    Logger.Warn("JVM dependency check: unsupported import name '{0}'", name);
                    continue;
                }
                if (name.StartsWith("api-ms-win-", StringComparison.OrdinalIgnoreCase) || name.StartsWith("ext-ms-win-", StringComparison.OrdinalIgnoreCase))
                {
                    Logger.Info("JVM import {0}: Windows API-set contract (resolved by the OS)", name);
                    continue;
                }
                string serverPath = Path.Combine(serverDirectory, name);
                string binPath = Path.Combine(binDirectory, name);
                string appPath = Path.Combine(AppContext.BaseDirectory, name);
                string systemPath = Path.Combine(Environment.SystemDirectory, name);
                Logger.Info("JVM import {0}: server={1}; bin={2}; app={3}; system32={4}", name,
                    DescribeDllCandidate(serverPath), DescribeDllCandidate(binPath),
                    DescribeDllCandidate(appPath), DescribeDllCandidate(systemPath));
            }
            if (!terminated) { throw new BadImageFormatException("Unterminated PE import table"); }
        }
        catch (Exception ex) when (ex is IOException or BadImageFormatException or ArgumentException or InvalidOperationException)
        {
            Logger.Warn("JVM dependency check failed: {0}", ex);
        }
    }

    private static string DescribeDllCandidate(string path)
    {
        string? resolved = VirtualRelativePath(path) is not null
            ? FakeFileSystem.ToRealPath(path)
            : (File.Exists(path) ? path : null);
        return resolved is null ? $"{path} (missing)" : $"{resolved} (found)";
    }

    /// <summary>Compiles hook teardown paths before hooks are installed.</summary>
    private static void WarmupTeardownPaths()
    {
        FakeFileSystem.WarmupTeardown();
        Logger.Debug("Teardown paths warmed");
    }

    /// <summary>Warms hook, JNI, and launch paths before detours are installed.</summary>
    private static void PreJitWarmup(string realJava, string realJvm)
    {
        Logger.Info("Warming pipeline against real paths");
        // Clear stale materialized data before enabling hooks; warm file APIs used by hooks.
        FakeFileSystem.CleanupCache();
        _ = File.Exists(realJava);
        if (!Container.Active)
        {
            _ = new FileInfo(realJava).Length;
            Logger.Debug("Disk-backed JVM file metadata warmed");
        }
        else
        {
            Logger.Debug("Warming container-backed JVM files");
            string jvmKey = Container.JdkPrefix.Length == 0 ? "bin/server/jvm.dll" : Container.JdkPrefix + "/bin/server/jvm.dll";
            Container.Warmup(@"bin\java.dll", jvmKey);
            Logger.Debug("Container-backed JVM files warmed");
        }
        // Compile exception, path-mapping, and logging paths now to avoid JIT on hooked stacks.
        _ = FakeFileSystem.ToRealPath(Path.Combine(RUNTIME_PATH, "bin", "java.dll"));
        Logger.Debug("Virtual path mapping branches warmed");
        // Complete pending finalization before hooks are active.
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        // Warm the formatted logging path before hook installation.
        bool wb = true; int wi = 0; long wl = 0; uint wu = 4096;
        IntPtr wp = IntPtr.Zero; string ws = realJava;
        Logger.Info("Log format warmup: {0} {1} {2} {3} 0x{4:X} {5}", wb, wi, wl, wu, wp, ws);
        FakeFileSystem.WarmupLogPatterns();   // hook Log interpolation overloads
        FakeFileSystem.WarmupNativeRead(realJvm); // native read + Span copy path used by the hooks
        FakeFileSystem.WarmupImagePipeline(realJava); // PE parse + image layout path (fake SEC_IMAGE)
        FakeFileSystem.WarmupImagePipeline(realJvm);
        JniPlumbing.Warmup();          // JNI delegate Invoke stubs
        McLaunch.Warmup();             // JVM creation and Minecraft main invocation
        Logger.Info("Warmup complete");
    }
}

// JNI interop and JVM lifecycle helpers.
internal static class JniPlumbing
{
    public const uint LOAD_WITH_ALTERED_SEARCH_PATH = 0x00000008;
    private const int JNI_VERSION_1_8 = 0x00010008;
    private const int JNI_OK = 0;

    /// <summary>JNIEnv* returned by the successful JNI_CreateJavaVM call.</summary>
    public static IntPtr CreatedEnv;

    /// <summary>jclass of the last TARGET FindClass in the shared core (used by McLaunch stage D).</summary>
    public static IntPtr CreatedTargetClass;

    [StructLayout(LayoutKind.Sequential)]
    private struct JavaVMOption
    {
        public IntPtr optionString;   // 0x00
        public IntPtr extraInfo;      // 0x08  (total 16)
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JavaVMInitArgs
    {
        public int version;                 // 0x00
        public int nOptions;                // 0x04
        public IntPtr options;              // 0x08
        public byte ignoreUnrecognized;     // 0x10  jboolean must be byte (total 24 with pad)
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int JNI_CreateJavaVM_t(out IntPtr pvm, out IntPtr penv, IntPtr args);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate IntPtr FindClass_t(IntPtr env, [MarshalAs(UnmanagedType.LPStr)] string name);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int GetVersion_t(IntPtr env);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate IntPtr ExceptionOccurred_t(IntPtr env);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void ExceptionDescribe_t(IntPtr env);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void ExceptionClear_t(IntPtr env);

    // JNI table slots verified against the supported JDK 25 runtime.
    // NewStringUTF=167, NewObjectArray=172, SetObjectArrayElement=174; other slots below.
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate IntPtr GetStaticMethodID_t(IntPtr env, IntPtr clazz, string name, string sig);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate IntPtr NewStringUTF_t(IntPtr env, IntPtr bytes);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate IntPtr NewObjectArray_t(IntPtr env, int len, IntPtr clazz, IntPtr init);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void SetObjectArrayElement_t(IntPtr env, IntPtr array, int index, IntPtr value);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void DeleteLocalRef_t(IntPtr env, IntPtr localRef);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void CallStaticVoidMethodA_t(IntPtr env, IntPtr clazz, IntPtr methodID, IntPtr args);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr LoadLibraryExW(string fileName, IntPtr hFile, uint dwFlags);

    [DllImport("ntdll.dll")]
    public static extern int RtlGetLastNtStatus();

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

    private static T Get<T>(IntPtr hModule, string name) where T : Delegate
    {
        IntPtr p = GetProcAddress(hModule, name);
        if (p == IntPtr.Zero)
        {
            throw new EntryPointNotFoundException($"{name} (win32={Marshal.GetLastWin32Error()})");
        }
        return Marshal.GetDelegateForFunctionPointer<T>(p);
    }

    /// <summary>Pre-compiles JNI delegate stubs before hooks are installed.</summary>
    public static void Warmup()
    {
        if (Program.IsAot) { return; }
        RuntimeHelpers.PrepareMethod(typeof(JNI_CreateJavaVM_t).GetMethod("Invoke")!.MethodHandle);
        RuntimeHelpers.PrepareMethod(typeof(FindClass_t).GetMethod("Invoke")!.MethodHandle);
        RuntimeHelpers.PrepareMethod(typeof(GetVersion_t).GetMethod("Invoke")!.MethodHandle);
        RuntimeHelpers.PrepareMethod(typeof(ExceptionOccurred_t).GetMethod("Invoke")!.MethodHandle);
        RuntimeHelpers.PrepareMethod(typeof(ExceptionDescribe_t).GetMethod("Invoke")!.MethodHandle);
        RuntimeHelpers.PrepareMethod(typeof(ExceptionClear_t).GetMethod("Invoke")!.MethodHandle);
        // Pre-compile the methods used to invoke the Minecraft main class after hooks are active.
        RuntimeHelpers.PrepareMethod(typeof(GetStaticMethodID_t).GetMethod("Invoke")!.MethodHandle);
        RuntimeHelpers.PrepareMethod(typeof(NewStringUTF_t).GetMethod("Invoke")!.MethodHandle);
        RuntimeHelpers.PrepareMethod(typeof(NewObjectArray_t).GetMethod("Invoke")!.MethodHandle);
        RuntimeHelpers.PrepareMethod(typeof(SetObjectArrayElement_t).GetMethod("Invoke")!.MethodHandle);
        RuntimeHelpers.PrepareMethod(typeof(DeleteLocalRef_t).GetMethod("Invoke")!.MethodHandle);
        RuntimeHelpers.PrepareMethod(typeof(CallStaticVoidMethodA_t).GetMethod("Invoke")!.MethodHandle);
    }

    /// <summary>
    /// Creates the JVM and loads the target class. Returns 0 on success, 1 on VM creation failure,
    /// or 2 when the target class cannot be found.
    /// </summary>
    public static int CreateJvmAndFindClass(IntPtr hJvm, string classpath, string targetClass, string javaHome, bool virtualJna)
    {
        if (Marshal.SizeOf<JavaVMOption>() != 16) { throw new InvalidOperationException("JavaVMOption layout != 16"); }
        if (Marshal.SizeOf<JavaVMInitArgs>() != 24) { throw new InvalidOperationException("JavaVMInitArgs layout != 24"); }

        var createVm = Get<JNI_CreateJavaVM_t>(hJvm, "JNI_CreateJavaVM");
        var opts = new List<string> { "-Djava.class.path=" + classpath, "-Djava.home=" + javaHome, "-Djna.debug_load.jna=true" };
        if (virtualJna)
        {
            string jnaDirectory = Path.Combine(Program.RUNTIME_PATH, "cache", "natives");
            opts.Add("-Djna.boot.library.path=" + jnaDirectory);
            opts.Add("-Djna.nosys=true");
            opts.Add("-Djna.nounpack=true");
            Logger.Info("[jna] JNA boot path={0}; system dispatch search and classpath extraction disabled", jnaDirectory);
        }
        int n = opts.Count;
        IntPtr optMem = Marshal.AllocHGlobal(n * Marshal.SizeOf<JavaVMOption>());
        IntPtr[] optStrings = new IntPtr[n];
        try
        {
            for (int i = 0; i < n; i++)
            {
                optStrings[i] = Marshal.StringToHGlobalAnsi(opts[i]);
                IntPtr slot = IntPtr.Add(optMem, i * Marshal.SizeOf<JavaVMOption>());
                Marshal.WriteIntPtr(slot, 0, optStrings[i]);
                Marshal.WriteIntPtr(slot, IntPtr.Size, IntPtr.Zero); // extraInfo
            }
            Logger.Debug("VM options ({0}): [{1}]", opts.Count, string.Join(" | ", opts));

            IntPtr args = Marshal.AllocHGlobal(Marshal.SizeOf<JavaVMInitArgs>());
            try
            {
                Marshal.WriteInt32(args, 0, JNI_VERSION_1_8); // version
                Marshal.WriteInt32(args, 4, n);              // nOptions
                Marshal.WriteIntPtr(args, 8, optMem);        // options
                Marshal.WriteByte(args, 16, 0);              // ignoreUnrecognized = JNI_FALSE
                // 17..23 zeroed by AllocHGlobal

                IntPtr pvm = IntPtr.Zero, penv = IntPtr.Zero;
                Logger.Info("Calling JNI_CreateJavaVM with {0} options", n);
                int ret = createVm(out pvm, out penv, args);
                Logger.Info("JNI_CreateJavaVM returned {0}; pvm=0x{1:X}, penv=0x{2:X}", ret, pvm.ToInt64(), penv.ToInt64());
                CreatedEnv = penv;
                if (ret != JNI_OK)
                {
                    Logger.Error("JNI_CreateJavaVM failed with code {0}", ret);
                    return 1;
                }

                // fixed env usage: env argument = penv itself (&_jni_environment); the function
                // table (ReadIntPtr(penv)) is ONLY used to fetch function addresses.
                IntPtr table = Marshal.ReadIntPtr(penv);
                Logger.Debug("JNIEnv=0x{0:X}; function table=0x{1:X}", penv.ToInt64(), table.ToInt64());

                var fgv = Marshal.GetDelegateForFunctionPointer<GetVersion_t>(Marshal.ReadIntPtr(table, 4 * IntPtr.Size));
                Logger.Info("GetVersion returned 0x{0:X8}", fgv(penv));

                var ffc = Marshal.GetDelegateForFunctionPointer<FindClass_t>(Marshal.ReadIntPtr(table, 6 * IntPtr.Size));
                IntPtr ctl = ffc(penv, "java/lang/String");
                Logger.Debug("Control FindClass(java/lang/String) returned 0x{0:X}", ctl.ToInt64());
                if (ctl == IntPtr.Zero) { Logger.Warn("Control class java/lang/String was not found"); }

                // warmup + target through the SAME delegate (runAOT-3): the first app-classpath
                // FindClass on a fresh delegate deterministically fails, so the target class is
                // loaded once to warm the delegate, then looked up again for the real jclass.
                IntPtr warm = ffc(penv, targetClass);
                Logger.Debug("Warmup FindClass({0}) returned 0x{1:X}", targetClass, warm.ToInt64());
                IntPtr tgt = ffc(penv, targetClass);
                Logger.Info("Target FindClass({0}) returned 0x{1:X} ({2})", targetClass, tgt.ToInt64(), tgt == IntPtr.Zero ? "NULL" : "loaded");
                CreatedTargetClass = tgt;
                if (tgt == IntPtr.Zero)
                {
                    Logger.Error("Target class lookup failed: {0}", targetClass);
                    DiagnosePending(penv);
                    return 2;
                }
                return 0;
            }
            finally
            {
                Marshal.FreeHGlobal(args);
            }
        }
        finally
        {
            for (int i = 0; i < n; i++) { Marshal.FreeHGlobal(optStrings[i]); }
            Marshal.FreeHGlobal(optMem);
        }
    }


        /// <summary>
    /// Invoke Client.main(String[]) via JNI: GetStaticMethodID -> NewObjectArray/String[]
    /// (NewStringUTF + SetObjectArrayElement) -> CallStaticVoidMethodA with a jvalue array of one
    /// object slot. Pending exception after the call is diagnosed (the JVM main() normally exits
    /// via System.exit, so returning usually means shutdown).
    /// </summary>
    public static int CallStaticVoidMain(IntPtr penv, IntPtr cls, string[] arguments)
    {
        IntPtr table = Marshal.ReadIntPtr(penv);

        var fgsm = Marshal.GetDelegateForFunctionPointer<GetStaticMethodID_t>(Marshal.ReadIntPtr(table, 113 * IntPtr.Size));
        IntPtr mid = fgsm(penv, cls, "main", "([Ljava/lang/String;)V");
        Logger.Debug("GetStaticMethodID(Client.main) returned 0x{0:X}", mid.ToInt64());
        if (mid == IntPtr.Zero)
        {
            Logger.Error("GetStaticMethodID(Client.main) returned NULL");
            DiagnosePending(penv);
            return 1;
        }

        var fnoa = Marshal.GetDelegateForFunctionPointer<NewObjectArray_t>(Marshal.ReadIntPtr(table, 172 * IntPtr.Size));
        var fnewString = Marshal.GetDelegateForFunctionPointer<NewStringUTF_t>(Marshal.ReadIntPtr(table, 167 * IntPtr.Size));
        var fsetElement = Marshal.GetDelegateForFunctionPointer<SetObjectArrayElement_t>(Marshal.ReadIntPtr(table, 174 * IntPtr.Size));
        var fdeleteLocalRef = Marshal.GetDelegateForFunctionPointer<DeleteLocalRef_t>(Marshal.ReadIntPtr(table, 23 * IntPtr.Size));
        var ffc = Marshal.GetDelegateForFunctionPointer<FindClass_t>(Marshal.ReadIntPtr(table, 6 * IntPtr.Size));
        IntPtr strCls = ffc(penv, "java/lang/String");
        if (strCls == IntPtr.Zero)
        {
            Logger.Error("FindClass(java/lang/String) returned NULL");
            DiagnosePending(penv);
            return 2;
        }

        IntPtr array = fnoa(penv, arguments.Length, strCls, IntPtr.Zero);
        if (array == IntPtr.Zero)
        {
            Logger.Error("NewObjectArray for {0} argument(s) returned NULL", arguments.Length);
            DiagnosePending(penv);
            return 3;
        }

        Logger.Debug("Created Java String[{0}] for Minecraft arguments", arguments.Length);
        for (int i = 0; i < arguments.Length; i++)
        {
            byte[] encoded = EncodeModifiedUtf8(arguments[i]);
            IntPtr nativeBytes = Marshal.AllocHGlobal(encoded.Length);
            try
            {
                Marshal.Copy(encoded, 0, nativeBytes, encoded.Length);
                IntPtr value = fnewString(penv, nativeBytes);
                if (value == IntPtr.Zero)
                {
                    Logger.Error("NewStringUTF failed for argument {0}", i);
                    DiagnosePending(penv);
                    fdeleteLocalRef(penv, array);
                    return 4;
                }

                fsetElement(penv, array, i, value);
                fdeleteLocalRef(penv, value);
                Logger.Debug("Passed Minecraft argument {0} (UTF-16 length {1})", i, arguments[i].Length);
                if (HasPendingException(penv))
                {
                    Logger.Error("Setting Minecraft argument {0} raised a Java exception", i);
                    DiagnosePending(penv);
                    fdeleteLocalRef(penv, array);
                    return 4;
                }
            }
            finally
            {
                Marshal.FreeHGlobal(nativeBytes);
            }
        }

        IntPtr jvalues = Marshal.AllocHGlobal(IntPtr.Size);
        try
        {
            Marshal.WriteIntPtr(jvalues, 0, array);
            var fcsvm = Marshal.GetDelegateForFunctionPointer<CallStaticVoidMethodA_t>(Marshal.ReadIntPtr(table, 143 * IntPtr.Size));
            Logger.Info("Calling Client.main(String[]) with {0} argument(s)", arguments.Length);
            fcsvm(penv, cls, mid, jvalues);
            Logger.Info("Client.main returned");
            DiagnosePending(penv);
            return 0;
        }
        finally
        {
            Marshal.FreeHGlobal(jvalues);
            fdeleteLocalRef(penv, array);
        }
    }

    private static byte[] EncodeModifiedUtf8(string value)
    {
        int byteCount = 1;
        foreach (char character in value)
        {
            byteCount = checked(byteCount + (character == '\0' ? 2 : character <= 0x7F ? 1 : character <= 0x7FF ? 2 : 3));
        }

        byte[] bytes = new byte[byteCount];
        int offset = 0;
        foreach (char character in value)
        {
            if (character != '\0' && character <= 0x7F)
            {
                bytes[offset++] = (byte)character;
            }
            else if (character <= 0x7FF)
            {
                bytes[offset++] = (byte)(0xC0 | (character >> 6));
                bytes[offset++] = (byte)(0x80 | (character & 0x3F));
            }
            else
            {
                bytes[offset++] = (byte)(0xE0 | (character >> 12));
                bytes[offset++] = (byte)(0x80 | ((character >> 6) & 0x3F));
                bytes[offset++] = (byte)(0x80 | (character & 0x3F));
            }
        }
        return bytes;
    }

    private static bool HasPendingException(IntPtr penv)
    {
        IntPtr table = Marshal.ReadIntPtr(penv);
        var exOcc = Marshal.GetDelegateForFunctionPointer<ExceptionOccurred_t>(Marshal.ReadIntPtr(table, 15 * IntPtr.Size));
        return exOcc(penv) != IntPtr.Zero;
    }

    private static void DiagnosePending(IntPtr penv)
    {
        IntPtr table = Marshal.ReadIntPtr(penv);
        var exOcc = Marshal.GetDelegateForFunctionPointer<ExceptionOccurred_t>(Marshal.ReadIntPtr(table, 15 * IntPtr.Size));
        var exDesc = Marshal.GetDelegateForFunctionPointer<ExceptionDescribe_t>(Marshal.ReadIntPtr(table, 16 * IntPtr.Size));
        var exClear = Marshal.GetDelegateForFunctionPointer<ExceptionClear_t>(Marshal.ReadIntPtr(table, 17 * IntPtr.Size));
        if (exOcc(penv) != IntPtr.Zero)
        {
            Logger.Error("Pending Java exception:");
            exDesc(penv);
            exClear(penv);
            Logger.Debug("Pending Java exception cleared");
        }
        else
        {
            Logger.Debug("No pending Java exception");
        }
    }
}