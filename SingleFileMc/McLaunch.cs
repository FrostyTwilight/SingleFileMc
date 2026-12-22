using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace SingleFileMc;

internal static class McLaunch
{
    private const string MainClass = "net/minecraft/client/main/Main";

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool SetDllDirectory(string path);

    /// <summary>Pre-compiles the JNI launch path before filesystem hooks are installed.</summary>
    public static void Warmup()
    {
        Logger.Info("Launch warmup started");
        if (Program.IsAot)
        {
            Logger.Debug("NativeAOT enabled; managed JIT warmup is not required");
            return;
        }

        PrepareMethod(typeof(McLaunch), nameof(Run));
        PrepareMethod(typeof(McLaunch), nameof(SetNativeDllDirectory));
        PrepareMethod(typeof(JniPlumbing), nameof(JniPlumbing.CreateJvmAndFindClass));
        PrepareMethod(typeof(JniPlumbing), nameof(JniPlumbing.CallStaticVoidMain));
        PrepareMethod(typeof(JniPlumbing), "DiagnosePending");
        Logger.Info("Launch warmup complete: mainClass={0}, classpath={1}", MainClass, Program.LIBRARIES_PATH);
    }

    private static void PrepareMethod(Type type, string name)
    {
#pragma warning disable IL2070 // 'this' argument does not satisfy 'DynamicallyAccessedMembersAttribute' in call to target method. The parameter of method does not have matching annotations.
        MethodInfo method = type.GetMethod(name, BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static)
                            ?? throw new InvalidOperationException($"Warmup method not found: {type.Name}.{name}");
#pragma warning restore IL2070 // 'this' argument does not satisfy 'DynamicallyAccessedMembersAttribute' in call to target method. The parameter of method does not have matching annotations.
        RuntimeHelpers.PrepareMethod(method.MethodHandle);
    }

    public static void SetNativeDllDirectory(string path)
    {
        if (SetDllDirectory(path))
        {
            Logger.Debug("JVM native-library search path set to {0}", path);
        }
        else
        {
            Logger.Warn("SetDllDirectory({0}) failed; Win32={1}", path, Marshal.GetLastWin32Error());
        }
    }

    /// <summary>Creates the JVM and invokes the configured Minecraft main class.</summary>
    public static int Run(IntPtr hJvm, string[] arguments, bool virtualJna)
    {
        string gameDirectory = Path.GetFullPath(Program.GAME_DIRECTORY);
        Directory.CreateDirectory(gameDirectory);
        Environment.CurrentDirectory = gameDirectory;
        Logger.Info("Game data directory set to {0}", gameDirectory);
        Logger.Info("Starting JVM launch: mainClass={0}, classpath={1}, container={2}", MainClass, Program.LIBRARIES_PATH, Container.Active);

        SetNativeDllDirectory(Program.RuntimeDllDirectory);

        string classPath = Program.RuntimeHomeDirectory + Path.PathSeparator + Program.LIBRARIES_PATH;
        Logger.Info("JVM options: -Djava.class.path={0}; -Djava.home={1}", classPath, Program.RuntimeHomeDirectory);
        int result = JniPlumbing.CreateJvmAndFindClass(hJvm, classPath, MainClass, Program.RuntimeHomeDirectory, virtualJna);
        if (result != 0)
        {
            FakeFileSystem.LogImageQueries();
            Logger.Error("JVM or main-class initialization failed: result={0}, mainClass={1}", result, MainClass);
            return result;
        }

        Logger.Info("Main class loaded; passing {0} game argument(s)", arguments.Length);
        result = JniPlumbing.CallStaticVoidMain(
            JniPlumbing.CreatedEnv, JniPlumbing.CreatedTargetClass, arguments);
        Logger.Info("Main invocation returned with JNI result {0}", result);
        FakeFileSystem.LogImageQueries();

        Logger.Debug("Removing filesystem hooks");
        FakeFileSystem.Shutdown();
        Logger.Debug("Filesystem hooks removed");
        return result;
    }
}
