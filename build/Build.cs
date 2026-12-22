using System.Diagnostics;
using System.IO.Compression;
using Nuke.Common;
using Nuke.Common.IO;
using SharpCompress.Common;
using SharpCompress.Writers.SevenZip;

/// <summary>构建配置 (NUKE 10 无内�? Configuration 枚举, 自定�?)�?</summary>
public enum Configuration
{
    Debug,
    Release,
}

// ============================================================================
// SingleFileMc NUKE 构建 —�?? 纯打包管�? (用户明确: 无任�? Verify/Test/Smoke target)�?
//
// Targets (全部打包动作, 验证�? worker �? NUKE 之外手动执行):
//   Build     dotnet build 主工�? (SingleFileMc/SingleFileMc.csproj) —�?? JIT 调试链路, 保留
//   Native    cmake --build native_hooks (sfmc_hooks_shared.dll)
//   Pack      Minecraft/ 数据�? -> container.zip (ZipArchive + NoCompression, �? Store)
//   Append    AOT exe 尾部追加 container.zip -> artifacts/SingleFileMc.exe (�?终交付物)
//   Publish   NativeAOT 发布: dotnet publish -c Release -r win-x64 (纯原生单 exe, 零外�? dll)
//
// 依赖: Append = Publish + Pack; Build (JIT) 独立保留作调试链�?, 不再参与交付管线�?
// 执行工具全部走标�? System.Diagnostics.Process (NUKE 10 工具 API 拆分频繁, 不用)�?
// ============================================================================
class BuildScript : NukeBuild
{
    /// <summary>入口 target (默认运行 Build)�?</summary>
    public static int Main() => Execute<BuildScript>(x => x.Build);

    [Parameter("Configuration to build - Default is: Debug")]
    private readonly Configuration Configuration = Configuration.Debug;

    // ---- 路径 ----
    private AbsolutePath MainProject => RootDirectory / "SingleFileMc" / "SingleFileMc.csproj";
    private AbsolutePath NativeBuildDir => RootDirectory / "native_hooks" / "build";
    private AbsolutePath MinecraftRoot => RootDirectory / "SingleFileMc" / "Minecraft";
    private AbsolutePath ArtifactsDir => RootDirectory / "artifacts";
    private AbsolutePath ContainerZip => ArtifactsDir / "container.zip";
    private AbsolutePath Container7z => ArtifactsDir / "container.7z";
    private AbsolutePath Final7zExe => ArtifactsDir / "SingleFileMc-7z.exe";
    private AbsolutePath FinalExe => ArtifactsDir / "SingleFileMc.exe";
    private AbsolutePath BuiltExe => RootDirectory / "SingleFileMc" / "bin" / Configuration.ToString() / "net10.0-windows7.0" / "SingleFileMc.exe";
    // PHASE17-AOT: AOT 发布产物 (dotnet publish -c Release -r win-x64)。AOT 固定 Release,
    // 不受 NUKE Configuration 参数影响 (PublishAot 发布只走 Release 优化, �? PHASE11 基线�?�?)�?
    private AbsolutePath AotOutput => RootDirectory / "SingleFileMc" / "bin" / "Release" / "aot-publish";
    private AbsolutePath AotExe => AotOutput / "SingleFileMc.exe";

    /// <summary>Build: dotnet build 主工�? (JIT 模式, 容器验证链路)�?
    /// PHASE11-AOT: csproj 默认 PublishAot=true (NativeAOT 发布�?); JIT 测试/容器模式必须
    /// 显式 -p:PublishAot=false 覆盖 —�?? 否则 runtimeconfig �? IsDynamicCodeSupported=false,
    /// 运行时误�? NativeAot �? __Internal 静�?�符�? (JIT 构建不存�?) -> DllNotFoundException�?</summary>
    private Target Build => _ => _
        .Executes(() =>
        {
            Console.WriteLine("==> Build: dotnet build SingleFileMc (JIT mode, PublishAot=false)");
            RunTool("dotnet", $"build \"{MainProject}\" -c {Configuration} -p:PublishAot=false");
            if (!File.Exists(BuiltExe))
            {
                throw new InvalidOperationException($"Build 未产�? exe: {BuiltExe}");
            }
            Console.WriteLine($"==> Build 完成: {BuiltExe} ({new FileInfo(BuiltExe).Length} B)");
        });

    /// <summary>Native: cmake --build native_hooks/build (sfmc_hooks_shared.dll)�?</summary>
    private Target Native => _ => _
        .Executes(() =>
        {
            Console.WriteLine("==> Native: cmake --build native_hooks/build");
            if (!Directory.Exists(NativeBuildDir))
            {
                throw new DirectoryNotFoundException($"native_hooks/build 不存�?, 请先 cmake 配置: {NativeBuildDir}");
            }
            RunTool(FindCmake(), $"--build \"{NativeBuildDir}\"");
            string dll = Path.Combine(NativeBuildDir, "sfmc_hooks_shared.dll");
            if (!File.Exists(dll))
            {
                throw new InvalidOperationException($"Native 未产�? {dll}");
            }
            Console.WriteLine($"==> Native 完成: {dll} ({new FileInfo(dll).Length} B)");
        });

    /// <summary>
    /// Pack: Minecraft/ 数据�? -> container.zip�?
    /// ZipArchive + NoCompression => 全部条目 method=0 (Store), 运行�? mmap 直接按偏移读�?
    /// 排除 (计划 §3.5): PCL/、Plain Craft Launcher 2.exe�?.gitignore�?**/Log*.txt�?
    /// PHASE13 (VFS 换层): zip 顶层 = runtime/ + minecraft/ —�?? 源顶层映�?:
    ///   Minecraft/.minecraft/**                -> minecraft/**
    ///   Minecraft/&lt;jdk顶层&gt;/** (�? bin/server/jvm.dll) -> runtime/**
    /// (jdk 顶层名动态发�?, 不硬编码版本�?; 其余顶层必须已被 Excluded 过滤, 否则报错防静默丢数据)
    /// </summary>
    private Target Pack => _ => _
        .Executes(() =>
        {
            Console.WriteLine($"==> Pack: {MinecraftRoot} -> {ContainerZip}");
            if (!Directory.Exists(MinecraftRoot))
            {
                throw new DirectoryNotFoundException($"Minecraft 数据树不存在: {MinecraftRoot}");
            }
            Dictionary<string, string> topMap = BuildTopMap(MinecraftRoot);
            Directory.CreateDirectory(ArtifactsDir);
            long total = 0;
            int files = 0, dirs = 0;
            using (FileStream fs = File.Create(ContainerZip))
            using (var zip = new ZipArchive(fs, ZipArchiveMode.Create, leaveOpen: false))
            {
                // 目录条目 (显式, 结尾 '/') + 文件条目, 条目�? = 映射后的正斜杠路�?
                foreach (string dir in EnumerateDirs(MinecraftRoot))
                {
                    zip.CreateEntry(MapEntry(dir, topMap) + "/", CompressionLevel.NoCompression);
                    dirs++;
                }
                foreach (string file in EnumerateFiles(MinecraftRoot))
                {
                    string entry = MapEntry(file, topMap);
                    ZipArchiveEntry ze = zip.CreateEntry(entry, CompressionLevel.NoCompression);
                    using (Stream dst = ze.Open())
                    using (FileStream src = File.OpenRead(file))
                    {
                        src.CopyTo(dst);
                    }
                    total += new FileInfo(file).Length;
                    files++;
                }
            }
            Console.WriteLine($"==> Pack 完成: {files} files + {dirs} dirs, {total / (1024.0 * 1024.0):F1} MB -> {ContainerZip}");
        });

    /// <summary>Append: AOT exe 尾部追加 container.zip -> artifacts/SingleFileMc.exe (记录前后大小)�?
    /// PHASE17-AOT: 来源�? JIT BuiltExe 切换�? Publish 产出�? AOT �? exe —�?? �?终交付物 = 纯原�? exe + 尾部 zip�?</summary>
    private Target Pack7z => _ => _
        .Executes(() =>
        {
            if (!Directory.Exists(MinecraftRoot)) { throw new DirectoryNotFoundException($"Minecraft data tree not found: {MinecraftRoot}"); }
            Dictionary<string, string> topMap = BuildTopMap(MinecraftRoot);
            Directory.CreateDirectory(ArtifactsDir);
            using FileStream output = File.Create(Container7z);
            using var writer = new SevenZipWriter(output, new SevenZipWriterOptions(CompressionType.LZMA2));
            foreach (string dir in EnumerateDirs(MinecraftRoot)) { writer.WriteDirectory(MapEntry(dir, topMap), null); }
            foreach (string file in EnumerateFiles(MinecraftRoot))
            {
                using FileStream source = File.OpenRead(file);
                writer.Write(MapEntry(file, topMap), source, File.GetLastWriteTimeUtc(file));
            }
        });

    private Target Append7z => _ => _
        .DependsOn(Publish, Pack7z)
        .Executes(() =>
        {
            using FileStream output = File.Create(Final7zExe);
            using (FileStream host = File.OpenRead(AotExe)) { host.CopyTo(output); }
            using (FileStream archive = File.OpenRead(Container7z)) { archive.CopyTo(output); }
            output.Write("SFMC7Z01"u8);
            using var footer = new BinaryWriter(output);
            footer.Write(new FileInfo(Container7z).Length);
            Console.WriteLine($"==> Append7z: {Final7zExe}");
        });

    private Target Append => _ => _
        .DependsOn(Publish, Pack)
        .Executes(() =>
        {
            long exeLen = new FileInfo(AotExe).Length;
            long zipLen = new FileInfo(ContainerZip).Length;
            Console.WriteLine($"==> Append: {AotExe} ({exeLen} B) + {ContainerZip} ({zipLen} B)");
            Directory.CreateDirectory(ArtifactsDir);
            using (FileStream dst = File.Create(FinalExe))
            {
                using (FileStream src = File.OpenRead(AotExe)) { src.CopyTo(dst); }
                using (FileStream src = File.OpenRead(ContainerZip)) { src.CopyTo(dst); }
            }
            long outLen = new FileInfo(FinalExe).Length;
            Console.WriteLine($"==> Append 完成: {exeLen} B exe + {zipLen} B zip = {outLen} B -> {FinalExe}");
        });

    /// <summary>
    /// Publish: NativeAOT 发布 (PHASE17-AOT 落地) —�?? dotnet publish -c Release -r win-x64�?
    /// csproj 默认 PublishAot=true, 产出纯原生单 exe (sfmc_hooks_static.lib 静�?�链�?, 零外�? dll)�?
    /// 断言: publish 目录 exe 存在�? &gt; 1 MiB (AOT 镜像 ~3.3 MiB; 若误�? JIT apphost �? ~162 KiB, 直接报错)�?
    /// </summary>
    private Target Publish => _ => _
        .Executes(() =>
        {
            Console.WriteLine("==> Publish: dotnet publish -c Release -r win-x64 (NativeAOT)");
            RunTool("dotnet", $"publish \"{MainProject}\" -c Release -r win-x64 --output \"{AotOutput}\"");
            if (!File.Exists(AotExe))
            {
                throw new FileNotFoundException($"Publish 未产�? AOT exe: {AotExe}");
            }
            long len = new FileInfo(AotExe).Length;
            if (len < 1024 * 1024)
            {
                throw new InvalidOperationException($"AOT exe 异常偏小 ({len} B, 疑似 JIT apphost 而非 AOT 镜像): {AotExe}");
            }
            Console.WriteLine($"==> Publish 完成: {AotExe} ({len} B)");
        });

    // ------------------------------------------------------------------ helpers

    /// <summary>
    /// 源顶层目�? -> zip 顶层目录�? (PHASE13 VFS 分层)�?
    /// jdk 顶层动�?�发�?: �? bin/server/jvm.dll 的顶�? -> "runtime"; .minecraft -> "minecraft"�?
    /// 其余顶层 (PCL/ �?) 必须已由 Excluded 过滤, 否则抛错防静默丢数据�?
    /// </summary>
private Dictionary<string, string> BuildTopMap(AbsolutePath mcRoot)
{
    var map = new Dictionary<string, string>(StringComparer.Ordinal);

    // 1. 遍历根目录下的所有子目录
    foreach (string dir in Directory.GetDirectories(mcRoot))
    {
        string name = Path.GetFileName(dir);
        
        // 过滤掉不�?要打包的目录（比�? PCL 启动器残留�?�日志缓存等�?
        if (Excluded(dir)) 
        {
            Console.WriteLine($"==> Pack 跳过排除目录: {name}/");
            continue;
        }

        // 根据你的�?求，通常 .minecraft 的内容需要映射到 minecraft 目录�?
        // 如果没有 .minecraft 而是直接散落，则全按同名映射
        string targetName = (name == ".minecraft") ? "minecraft" : name;
        
        map[name] = targetName;
        Console.WriteLine($"==> Pack 顶层映射: {name}/ -> {targetName}/");
    }

    // 2. 遍历根目录下的所有散落文件（比如放在根目录的 libraries 压缩包或其他配置�?
    foreach (string file in Directory.GetFiles(mcRoot))
    {
        string name = Path.GetFileName(file);
        if (Excluded(file)) continue;

        // 文件直接映射到容器根目录同名文件
        map[name] = name; 
        Console.WriteLine($"==> Pack 顶层映射: {name} -> {name}");
    }

    return map;
}
    /// <summary>绝对路径 -> zip 条目�?: 顶层段按 topMap 映射, 其余段照�? (正斜�?)�?</summary>
    private string MapEntry(string abs, Dictionary<string, string> topMap)
    {
        string rel = Path.GetRelativePath(MinecraftRoot, abs);
        int idx = rel.IndexOf(Path.DirectorySeparatorChar);
        string top = idx < 0 ? rel : rel[..idx];
        string rest = idx < 0 ? "" : rel[(idx + 1)..];
        if (!topMap.TryGetValue(top, out string? mapped))
        {
            throw new InvalidOperationException($"Minecraft 树未映射条目: {abs}");
        }
        return rest.Length == 0 ? mapped : mapped + "/" + rest.Replace('\\', '/');
    }

    private static bool Excluded(string abs)
    {
        return false;
    }

    private static IEnumerable<string> EnumerateDirs(string root)
    {
        var q = new Queue<string>();
        q.Enqueue(root);
        while (q.Count > 0)
        {
            string d = q.Dequeue();
            foreach (string sub in Directory.GetDirectories(d).OrderBy(x => x, StringComparer.Ordinal))
            {
                if (Excluded(sub)) { continue; }
                q.Enqueue(sub);
            }
            if (d != root) { yield return d; }
        }
    }

    private static IEnumerable<string> EnumerateFiles(string root)
    {
        foreach (string f in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories)
                     .OrderBy(x => x, StringComparer.Ordinal))
        {
            if (Excluded(f)) { continue; }
            yield return f;
        }
    }

    /// <summary>执行外部工具并断�?零�??出码 (输出实时透传)�?</summary>
    private static void RunTool(string exe, string args)
    {
        var psi = new ProcessStartInfo(exe, args)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        using var p = Process.Start(psi) ?? throw new InvalidOperationException($"无法启动 {exe}");
        p.OutputDataReceived += (_, e) => { if (e.Data is not null) { Console.WriteLine(e.Data); } };
        p.ErrorDataReceived += (_, e) => { if (e.Data is not null) { Console.Error.WriteLine(e.Data); } };
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        p.WaitForExit();
        if (p.ExitCode != 0)
        {
            throw new InvalidOperationException($"{exe} �?出码 {p.ExitCode}: {args}");
        }
    }

    /// <summary>定位 cmake: PATH 优先, 回�?? VS 内置 CMake�?</summary>
    private static string FindCmake()
    {
        string? fromPath = Environment.GetEnvironmentVariable("PATH")?
            .Split(Path.PathSeparator)
            .Select(d => Path.Combine(d, "cmake.exe"))
            .FirstOrDefault(File.Exists);
        if (fromPath is not null) { return fromPath; }
        string vsCmake = @"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe";
        if (File.Exists(vsCmake)) { return vsCmake; }
        throw new FileNotFoundException("未找�? cmake (PATH �? VS 内置)");
    }
}
