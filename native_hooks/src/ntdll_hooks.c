// ============================================================================
//  ntdll_hooks.c �? sfmc_hooks native lib 实现
//
//  SingleFileMc Phase 3: 守卫 stub + _suppressHooks + Reverse P/Invoke 桥�??
//  本库【不】集�? MinHook 安装 —�?? patch 由托管层(修改�? MinHook.NET)执行,
//  本库只提�? detour 目标(Stub_*)与绑定注�?(SetCallbacks)�?
//
//  守卫模式(每个 stub �?�?):
//    NTSTATUS WINAPI Stub_X(...) {
//        if (IsSuppressHooks() > 0) return Orig_X(...);     // 内部调用 -> 直接 trampoline
//        if (Managed_X == NULL)     return Orig_X(...);     // 未注�? -> 透传
//        IncrSuppressHooks();                               // native 自动 ++
//        NTSTATUS st = Managed_X(...);                      // Reverse P/Invoke -> 托管回调
//        DecSuppressHooks();                                // native 自动 --
//        return st;
//    }
//  托管回调执行期间(�? JIT / File.Exists / ConcurrentDictionary 等内�? ntdll 调用),
//  同线�? _suppressHooks > 0 -> 再次进入任何 Stub_* 直接�? Orig trampoline -> 零�?�归�?
// ============================================================================
#include "ntdll_hooks.h"
#include <string.h>
#include <wchar.h>

// ---------------------------------------------------------------------------
// thread-static 守卫计数�?: 由被 hook �? ntdll 线程独占, 无锁
// ---------------------------------------------------------------------------
static __declspec(thread) int _suppressHooks;

// 绑定�?: 13 托管回调 + 13 Orig trampoline(SetCallbacks �?次�?�拷�?; 初始�? NULL)
static SFMC_BINDINGS s_bind;

// ---------------------------------------------------------------------------
// 前置分流辅助(MODIFIED: 2026-08-04, runNATIVE-5b* 崩溃修复)
//
// 背景: 托管回调�? [UnmanagedCallersOnly] �? unmanaged entry。CLR 内部托管线程
// (Finalizer/GC/ThreadPool �?)�? _suppressHooks==0 时若经本 stub 反向 P/Invoke
// 进入 Managed_*, CLR �?测到"线程已在托管执行" -> ReversePInvokeBadTransition
// failfast(0x80131506 "attempted to call a UnmanagedCallersOnly method from
// managed code", cdb 证据: JIT_ReversePInvokeEnterRare <- ReversePInvokeBadTransition
// <- EEPolicy::HandleFatalError, 调用�? Managed_NtClose)�?
//
// 结论: thread-static 守卫只能保护"�? stub 进入托管回调的线�?"自身的重�?, 保护
// 不了 CLR 内部线程。修�? = stub 前置分流: 只有【假目标�?(假文件句�? 0x5100xxxx /
// �? section 句柄 0x5200xxxx / Z:\ 虚拟路径 / 假映射基�?)才走 Managed 回调, 真实
// 句柄与真实路�?(CLR 内部线程的全部调�?)直接�? Orig trampoline, 永不 failfast�?
// ---------------------------------------------------------------------------

// 假文件句�?: 0x51000000-0x51FFFFFF(FakeHandles 分配�?, 见托管侧 MakeFakeFileHandle)
static BOOLEAN IsFakeFileHandle(HANDLE h)
{
    return ((ULONG_PTR)h & 0xFFFF0000UL) == 0x51000000UL;
}

// �? section 句柄: 0x52000000-0x52FFFFFF(FakeSections 分配�?)
static BOOLEAN IsFakeSectionHandle(HANDLE h)
{
    return ((ULONG_PTR)h & 0xFFFF0000UL) == 0x52000000UL;
}

// Z: 虚拟路径前缀 \??\Z:\ (7 个宽字符, 大小写不敏感; NULL 安全)
static BOOLEAN IsZPath(POBJECT_ATTRIBUTES oa)
{
    PUNICODE_STRING un;
    if (oa == NULL || oa->ObjectName == NULL)
        return FALSE;
    un = oa->ObjectName;
    if (un->Buffer == NULL || un->Length < 7 * sizeof(WCHAR))
        return FALSE;
    return _wcsnicmp(un->Buffer, L"\\??\\Z:\\", 7) == 0;
}

// 假映射基�?�?: NtUnmapViewOfSection 无句柄参�?, 只有 BaseAddress; native 侧镜�?
// 托管 FakeMappedBases, 记录�? Managed 分支成功映射的基�?(数据映射 + �? SEC_IMAGE)�?
// 数量�?(活跃映射几十�?), SRWLOCK 保护即可; 表满时停止记�?(保守 -> �? Orig)�?
#define FAKE_MAP_SLOTS 512
static SRWLOCK s_mapLock = SRWLOCK_INIT;
static ULONG_PTR s_fakeBases[FAKE_MAP_SLOTS];
static BOOLEAN s_fakeBaseIsImage[FAKE_MAP_SLOTS];
static int s_fakeBaseCount;
static int s_imageQueryCompatibility;

typedef NTSTATUS (NTAPI *SFMC_QUERY_VM)(HANDLE, PVOID, int, PVOID, SIZE_T, PSIZE_T);
typedef struct { ULONG type; ULONG flags; ULONG_PTR rva; SIZE_T size; } SFMC_IMAGE_EXTENSION;
typedef struct { ULONG_PTR address; SIZE_T length; LONG status; ULONG threadId; LONG returnedStatus; } SFMC_QUERY_RESULT;
static SFMC_QUERY_VM s_queryVm;
static SRWLOCK s_queryLock = SRWLOCK_INIT;
static SFMC_QUERY_RESULT s_queryResults[32];
static unsigned s_queryCount;

SFMC_API void SfmcSetQueryVmOriginal(void *original) { s_queryVm = (SFMC_QUERY_VM)original; }
SFMC_API void SfmcSetImageQueryCompatibility(int enabled) { s_imageQueryCompatibility = enabled; }
SFMC_API unsigned SfmcGetQueryVmResults(SFMC_QUERY_RESULT *results, unsigned capacity)
{
    AcquireSRWLockShared(&s_queryLock);
    unsigned n = s_queryCount < capacity ? s_queryCount : capacity;
    if (n) memcpy(results, s_queryResults, n * sizeof(*results));
    ReleaseSRWLockShared(&s_queryLock);
    return n;
}
SFMC_API NTSTATUS NTAPI Stub_NtQueryVirtualMemory(HANDLE process, PVOID address, int infoClass,
    PVOID buffer, SIZE_T length, PSIZE_T returnLength)
{
    NTSTATUS status = s_queryVm(process, address, infoClass, buffer, length, returnLength);
    NTSTATUS returnedStatus = status;
    BOOLEAN tracked = FALSE;
    if (process == (HANDLE)(LONG_PTR)-1 && infoClass == 14)
    {
        AcquireSRWLockShared(&s_mapLock);
        for (int i = 0; i < s_fakeBaseCount; i++)
        {
            if (s_fakeBases[i] != (ULONG_PTR)address || !s_fakeBaseIsImage[i])
                continue;
            tracked = TRUE;
            if (s_imageQueryCompatibility && status == (NTSTATUS)0xC0000141L &&
                buffer != NULL && length == sizeof(SFMC_IMAGE_EXTENSION))
            {
                __try
                {
                    SFMC_IMAGE_EXTENSION *extension = (SFMC_IMAGE_EXTENSION *)buffer;
                    if (extension->type == 0 && extension->flags == 0)
                    {
                        if (returnLength != NULL) *returnLength = sizeof(*extension);
                        extension->rva = 0;
                        extension->size = 0;
                        returnedStatus = 0;
                    }
                }
                __except (EXCEPTION_EXECUTE_HANDLER) { }
            }
            break;
        }
        ReleaseSRWLockShared(&s_mapLock);
    }
    if (tracked)
    {
        AcquireSRWLockExclusive(&s_queryLock);
        if (s_queryCount < 32)
        {
            SFMC_QUERY_RESULT *result = &s_queryResults[s_queryCount++];
            result->address = (ULONG_PTR)address;
            result->length = length;
            result->status = status;
            result->threadId = GetCurrentThreadId();
            result->returnedStatus = returnedStatus;
        }
        ReleaseSRWLockExclusive(&s_queryLock);
    }
    return returnedStatus;
}

static void RecordFakeMappedBase(ULONG_PTR base, BOOLEAN isImage)
{
    if (base == 0)
        return;
    AcquireSRWLockExclusive(&s_mapLock);
    for (int i = 0; i < s_fakeBaseCount; i++)
    {
        if (s_fakeBases[i] == base)
        {
            s_fakeBaseIsImage[i] = isImage;
            ReleaseSRWLockExclusive(&s_mapLock);
            return;
        }
    }
    if (s_fakeBaseCount < FAKE_MAP_SLOTS)
    {
        s_fakeBases[s_fakeBaseCount] = base;
        s_fakeBaseIsImage[s_fakeBaseCount++] = isImage;
    }
    ReleaseSRWLockExclusive(&s_mapLock);
}

static BOOLEAN RemoveFakeMappedBase(ULONG_PTR base)
{
    BOOLEAN found = FALSE;
    AcquireSRWLockExclusive(&s_mapLock);
    for (int i = 0; i < s_fakeBaseCount; i++)
    {
        if (s_fakeBases[i] == base)
        {
            --s_fakeBaseCount;
            s_fakeBases[i] = s_fakeBases[s_fakeBaseCount];
            s_fakeBaseIsImage[i] = s_fakeBaseIsImage[s_fakeBaseCount];
            found = TRUE;
            break;
        }
    }
    ReleaseSRWLockExclusive(&s_mapLock);
    return found;
}

// 假数�? section �?: 托管 Hook_NtCreateSection 对非 SEC_IMAGE 假文件创建�?�真实内�?
// section】并在托管侧注册(FakeSections: 真实句柄 -> 假字�?), 后续 NtMapViewOfSection
// �?�? Managed 把假字节 memcpy �? view。native 镜像该注�?, �? map/query/close 分流�?
#define FAKE_SECTION_SLOTS 256
static SRWLOCK s_sectionLock = SRWLOCK_INIT;
static ULONG_PTR s_fakeDataSections[FAKE_SECTION_SLOTS];
static int s_fakeDataSectionCount;

static BOOLEAN IsFakeDataSection(HANDLE h)
{
    BOOLEAN hit = FALSE;
    ULONG_PTR v = (ULONG_PTR)h;
    if (v == 0)
        return FALSE;
    AcquireSRWLockShared(&s_sectionLock);
    for (int i = 0; i < s_fakeDataSectionCount; i++)
    {
        if (s_fakeDataSections[i] == v)
        {
            hit = TRUE;
            break;
        }
    }
    ReleaseSRWLockShared(&s_sectionLock);
    return hit;
}

static void RecordFakeDataSection(ULONG_PTR h)
{
    if (h == 0)
        return;
    AcquireSRWLockExclusive(&s_sectionLock);
    for (int i = 0; i < s_fakeDataSectionCount; i++)
    {
        if (s_fakeDataSections[i] == h)
        {
            ReleaseSRWLockExclusive(&s_sectionLock);
            return;
        }
    }
    if (s_fakeDataSectionCount < FAKE_SECTION_SLOTS)
    {
        s_fakeDataSections[s_fakeDataSectionCount++] = h;
    }
    ReleaseSRWLockExclusive(&s_sectionLock);
}

// ---------------------------------------------------------------------------
// 守卫函数导出
// ---------------------------------------------------------------------------
SFMC_API void IncrSuppressHooks(void)
{
    _suppressHooks++;
}

SFMC_API void DecSuppressHooks(void)
{
    if (_suppressHooks > 0)
        _suppressHooks--;
}

SFMC_API int IsSuppressHooks(void)
{
    return _suppressHooks > 0 ? 1 : 0;
}

// 注册绑定; 返回 0 = 成功, -1 = 参数非法
SFMC_API int SetCallbacks(const SFMC_BINDINGS *bindings)
{
    if (bindings == NULL)
        return -1;
    memcpy(&s_bind, bindings, sizeof(SFMC_BINDINGS));
    return 0;
}

// ---------------------------------------------------------------------------
// PHASE11-AOT: 按名返回 Stub_* 地址�?
// 背景: NativeAOT 单文件下 sfmc_hooks �? static .lib 链入 exe, 符号不在 exe 导出�?,
// 托管侧无�? NativeLibrary.GetExport —�?? 本函数是静�?�链接下按名取地�?的唯�?入口;
// shared 构建同样导出, 两种模式共用同一调用点�??
// ---------------------------------------------------------------------------
BOOL WINAPI Stub_ConsoleWriteFile(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
BOOL WINAPI Stub_ConsoleWriteA(HANDLE, const VOID *, DWORD, LPDWORD, LPVOID);
BOOL WINAPI Stub_ConsoleWriteW(HANDLE, const VOID *, DWORD, LPDWORD, LPVOID);

SFMC_API void *SfmcGetExport(const char *name)
{
    if (name == NULL)
        return NULL;
    if (strcmp(name, "Stub_NtQueryVirtualMemory") == 0) return (void *)Stub_NtQueryVirtualMemory;
    if (strcmp(name, "Stub_ConsoleWriteFile") == 0) return (void *)Stub_ConsoleWriteFile;
    if (strcmp(name, "Stub_ConsoleWriteA") == 0) return (void *)Stub_ConsoleWriteA;
    if (strcmp(name, "Stub_ConsoleWriteW") == 0) return (void *)Stub_ConsoleWriteW;
    if (strcmp(name, "Stub_NtCreateFile") == 0)           return (void *)Stub_NtCreateFile;
    if (strcmp(name, "Stub_NtOpenFile") == 0)             return (void *)Stub_NtOpenFile;
    if (strcmp(name, "Stub_NtReadFile") == 0)             return (void *)Stub_NtReadFile;
    if (strcmp(name, "Stub_NtClose") == 0)                return (void *)Stub_NtClose;
    if (strcmp(name, "Stub_NtQueryInformationFile") == 0) return (void *)Stub_NtQueryInformationFile;
    if (strcmp(name, "Stub_NtQueryAttributesFile") == 0)  return (void *)Stub_NtQueryAttributesFile;
    if (strcmp(name, "Stub_NtQueryFullAttributesFile") == 0) return (void *)Stub_NtQueryFullAttributesFile;
    if (strcmp(name, "Stub_NtQueryVolumeInformationFile") == 0) return (void *)Stub_NtQueryVolumeInformationFile;
    if (strcmp(name, "Stub_NtSetInformationFile") == 0)   return (void *)Stub_NtSetInformationFile;
    if (strcmp(name, "Stub_NtCreateSection") == 0)        return (void *)Stub_NtCreateSection;
    if (strcmp(name, "Stub_NtMapViewOfSection") == 0)     return (void *)Stub_NtMapViewOfSection;
    if (strcmp(name, "Stub_NtUnmapViewOfSection") == 0)   return (void *)Stub_NtUnmapViewOfSection;
    if (strcmp(name, "Stub_NtQuerySection") == 0)         return (void *)Stub_NtQuerySection;
    if (strcmp(name, "Stub_NtQueryDirectoryFile") == 0)   return (void *)Stub_NtQueryDirectoryFile;
    if (strcmp(name, "Stub_NtQueryDirectoryFileEx") == 0) return (void *)Stub_NtQueryDirectoryFileEx;
    if (strcmp(name, "Stub_NtDuplicateObject") == 0)      return (void *)Stub_NtDuplicateObject;
    if (strcmp(name, "Stub_NtWriteFile") == 0)            return (void *)Stub_NtWriteFile;
    if (strcmp(name, "Stub_NtLockFile") == 0)             return (void *)Stub_NtLockFile;
    if (strcmp(name, "Stub_NtUnlockFile") == 0)           return (void *)Stub_NtUnlockFile;
    return NULL;
}

// ---------------------------------------------------------------------------
// 13 个守�? stub (签名�? phnt)
// ---------------------------------------------------------------------------
SFMC_API NTSTATUS NTAPI Stub_NtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK IoStatusBlock,
    PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess,
    ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength)
{
    if (IsSuppressHooks() > 0 || s_bind.NtCreateFile == NULL || !IsZPath(ObjectAttributes))
    {
        return s_bind.OrigNtCreateFile(FileHandle, DesiredAccess, ObjectAttributes,
            IoStatusBlock, AllocationSize, FileAttributes, ShareAccess,
            CreateDisposition, CreateOptions, EaBuffer, EaLength);
    }
    IncrSuppressHooks();
    NTSTATUS st = s_bind.NtCreateFile(FileHandle, DesiredAccess, ObjectAttributes,
        IoStatusBlock, AllocationSize, FileAttributes, ShareAccess,
        CreateDisposition, CreateOptions, EaBuffer, EaLength);
    DecSuppressHooks();
    return st;
}

SFMC_API NTSTATUS NTAPI Stub_NtOpenFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK IoStatusBlock,
    ULONG ShareAccess, ULONG OpenOptions)
{
    if (IsSuppressHooks() > 0 || s_bind.NtOpenFile == NULL || !IsZPath(ObjectAttributes))
    {
        return s_bind.OrigNtOpenFile(FileHandle, DesiredAccess, ObjectAttributes,
            IoStatusBlock, ShareAccess, OpenOptions);
    }
    IncrSuppressHooks();
    NTSTATUS st = s_bind.NtOpenFile(FileHandle, DesiredAccess, ObjectAttributes,
        IoStatusBlock, ShareAccess, OpenOptions);
    DecSuppressHooks();
    return st;
}

SFMC_API NTSTATUS NTAPI Stub_NtReadFile(HANDLE FileHandle, HANDLE Event,
    PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
    PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key)
{
    if (IsSuppressHooks() > 0 || s_bind.NtReadFile == NULL || !IsFakeFileHandle(FileHandle))
    {
        return s_bind.OrigNtReadFile(FileHandle, Event, ApcRoutine, ApcContext,
            IoStatusBlock, Buffer, Length, ByteOffset, Key);
    }
    IncrSuppressHooks();
    NTSTATUS st = s_bind.NtReadFile(FileHandle, Event, ApcRoutine, ApcContext,
        IoStatusBlock, Buffer, Length, ByteOffset, Key);
    DecSuppressHooks();
    return st;
}

SFMC_API NTSTATUS NTAPI Stub_NtClose(HANDLE Handle)
{
    if (IsSuppressHooks() > 0 || s_bind.NtClose == NULL
        || (!IsFakeFileHandle(Handle) && !IsFakeSectionHandle(Handle) && !IsFakeDataSection(Handle)))
    {
        return s_bind.OrigNtClose(Handle);
    }
    IncrSuppressHooks();
    NTSTATUS st = s_bind.NtClose(Handle);
    DecSuppressHooks();
    return st;
}

SFMC_API NTSTATUS NTAPI Stub_NtQueryInformationFile(HANDLE FileHandle,
    PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass)
{
    if (IsSuppressHooks() > 0 || s_bind.NtQueryInformationFile == NULL || !IsFakeFileHandle(FileHandle))
    {
        return s_bind.OrigNtQueryInformationFile(FileHandle, IoStatusBlock,
            FileInformation, Length, FileInformationClass);
    }
    IncrSuppressHooks();
    NTSTATUS st = s_bind.NtQueryInformationFile(FileHandle, IoStatusBlock,
        FileInformation, Length, FileInformationClass);
    DecSuppressHooks();
    return st;
}

SFMC_API NTSTATUS NTAPI Stub_NtQueryAttributesFile(POBJECT_ATTRIBUTES ObjectAttributes,
    PFILE_BASIC_INFORMATION FileInformation)
{
    if (IsSuppressHooks() > 0 || s_bind.NtQueryAttributesFile == NULL || !IsZPath(ObjectAttributes))
    {
        return s_bind.OrigNtQueryAttributesFile(ObjectAttributes, FileInformation);
    }
    IncrSuppressHooks();
    NTSTATUS st = s_bind.NtQueryAttributesFile(ObjectAttributes, FileInformation);
    DecSuppressHooks();
    return st;
}

SFMC_API NTSTATUS NTAPI Stub_NtQueryFullAttributesFile(POBJECT_ATTRIBUTES ObjectAttributes,
    PFILE_NETWORK_OPEN_INFORMATION FileInformation)
{
    if (IsSuppressHooks() > 0 || s_bind.NtQueryFullAttributesFile == NULL || !IsZPath(ObjectAttributes))
    {
        return s_bind.OrigNtQueryFullAttributesFile(ObjectAttributes, FileInformation);
    }
    IncrSuppressHooks();
    NTSTATUS st = s_bind.NtQueryFullAttributesFile(ObjectAttributes, FileInformation);
    DecSuppressHooks();
    return st;
}

SFMC_API NTSTATUS NTAPI Stub_NtQueryVolumeInformationFile(HANDLE FileHandle,
    PIO_STATUS_BLOCK IoStatusBlock, PVOID FsInformation, ULONG Length,
    FS_INFORMATION_CLASS FsInformationClass)
{
    if (IsSuppressHooks() > 0 || s_bind.NtQueryVolumeInformationFile == NULL || !IsFakeFileHandle(FileHandle))
    {
        return s_bind.OrigNtQueryVolumeInformationFile(FileHandle, IoStatusBlock,
            FsInformation, Length, FsInformationClass);
    }
    IncrSuppressHooks();
    NTSTATUS st = s_bind.NtQueryVolumeInformationFile(FileHandle, IoStatusBlock,
        FsInformation, Length, FsInformationClass);
    DecSuppressHooks();
    return st;
}

SFMC_API NTSTATUS NTAPI Stub_NtSetInformationFile(HANDLE FileHandle,
    PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass)
{
    if (IsSuppressHooks() > 0 || s_bind.NtSetInformationFile == NULL || !IsFakeFileHandle(FileHandle))
    {
        return s_bind.OrigNtSetInformationFile(FileHandle, IoStatusBlock,
            FileInformation, Length, FileInformationClass);
    }
    IncrSuppressHooks();
    NTSTATUS st = s_bind.NtSetInformationFile(FileHandle, IoStatusBlock,
        FileInformation, Length, FileInformationClass);
    DecSuppressHooks();
    return st;
}

SFMC_API NTSTATUS NTAPI Stub_NtCreateSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes, PLARGE_INTEGER MaximumSize,
    ULONG SectionPageProtection, ULONG AllocationAttributes, HANDLE FileHandle)
{
    NTSTATUS st = 0;
    if (IsSuppressHooks() > 0 || s_bind.NtCreateSection == NULL || !IsFakeFileHandle(FileHandle))
    {
        return s_bind.OrigNtCreateSection(SectionHandle, DesiredAccess, ObjectAttributes,
            MaximumSize, SectionPageProtection, AllocationAttributes, FileHandle);
    }
    IncrSuppressHooks();
    st = s_bind.NtCreateSection(SectionHandle, DesiredAccess, ObjectAttributes,
        MaximumSize, SectionPageProtection, AllocationAttributes, FileHandle);
    DecSuppressHooks();
    // 托管可能返回真实内核 section(�? SEC_IMAGE data map)或假 section(0x52xxxxxx);
    // 前�?�需记录供后�? map/query/close 分流�?
    if (st == 0 && SectionHandle != NULL && !IsFakeSectionHandle(*SectionHandle))
        RecordFakeDataSection((ULONG_PTR)*SectionHandle);
    return st;
}

SFMC_API NTSTATUS NTAPI Stub_NtMapViewOfSection(HANDLE SectionHandle, HANDLE ProcessHandle,
    PVOID *BaseAddress, ULONG_PTR ZeroBits, SIZE_T CommitSize, PLARGE_INTEGER SectionOffset,
    PSIZE_T ViewSize, SECTION_INHERIT InheritDisposition, ULONG AllocationType, ULONG Win32Protect)
{
    NTSTATUS st = 0;
    if (IsSuppressHooks() > 0 || s_bind.NtMapViewOfSection == NULL
        || (!IsFakeSectionHandle(SectionHandle) && !IsFakeDataSection(SectionHandle)))
    {
        return s_bind.OrigNtMapViewOfSection(SectionHandle, ProcessHandle, BaseAddress,
            ZeroBits, CommitSize, SectionOffset, ViewSize, InheritDisposition,
            AllocationType, Win32Protect);
    }
    IncrSuppressHooks();
    st = s_bind.NtMapViewOfSection(SectionHandle, ProcessHandle, BaseAddress,
        ZeroBits, CommitSize, SectionOffset, ViewSize, InheritDisposition,
        AllocationType, Win32Protect);
    DecSuppressHooks();
    // 记录假映射基�?(�? Stub_NtUnmapViewOfSection 分流; 托管回调成功�? *BaseAddress 已写)
    if (st == 0 && BaseAddress != NULL && ProcessHandle == (HANDLE)(LONG_PTR)-1)
        RecordFakeMappedBase((ULONG_PTR)*BaseAddress, IsFakeSectionHandle(SectionHandle));
    return st;
}

SFMC_API NTSTATUS NTAPI Stub_NtUnmapViewOfSection(HANDLE ProcessHandle, PVOID BaseAddress)
{
    // Unmap 无句柄参�?: �? BaseAddress 是否假映射基�?分流(native 镜像托管 FakeMappedBases)
    if (IsSuppressHooks() > 0 || s_bind.NtUnmapViewOfSection == NULL ||
        ProcessHandle != (HANDLE)(LONG_PTR)-1 || !RemoveFakeMappedBase((ULONG_PTR)BaseAddress))
    {
        return s_bind.OrigNtUnmapViewOfSection(ProcessHandle, BaseAddress);
    }
    IncrSuppressHooks();
    NTSTATUS st = s_bind.NtUnmapViewOfSection(ProcessHandle, BaseAddress);
    DecSuppressHooks();
    return st;
}

SFMC_API NTSTATUS NTAPI Stub_NtQuerySection(HANDLE SectionHandle,
    SECTION_INFORMATION_CLASS SectionInformationClass, PVOID SectionInformation,
    SIZE_T SectionInformationLength, PSIZE_T ReturnLength)
{
    if (IsSuppressHooks() > 0 || s_bind.NtQuerySection == NULL
        || (!IsFakeSectionHandle(SectionHandle) && !IsFakeDataSection(SectionHandle)))
    {
        return s_bind.OrigNtQuerySection(SectionHandle, SectionInformationClass,
            SectionInformation, SectionInformationLength, ReturnLength);
    }
    IncrSuppressHooks();
    NTSTATUS st = s_bind.NtQuerySection(SectionHandle, SectionInformationClass,
        SectionInformation, SectionInformationLength, ReturnLength);
    DecSuppressHooks();
    return st;
}

// ---------------------------------------------------------------------------
// PHASE9: NtQueryDirectoryFile 守卫 stub (FindFirstFileW/FindNextFileW 核心)
// 只对假文件句�?(0x5100xxxx, 含目录假句柄)进入托管; 真实句柄/真实路径�? Orig�?
// BOOLEAN (1 字节) �? PUNICODE_STRING 直接透传, 不在 native 侧解释�??
// ---------------------------------------------------------------------------
SFMC_API NTSTATUS NTAPI Stub_NtQueryDirectoryFile(HANDLE FileHandle, HANDLE Event,
    PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
    PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS FileInformationClass,
    BOOLEAN ReturnSingleEntry, PUNICODE_STRING FileName, BOOLEAN RestartScan)
{
    if (IsSuppressHooks() > 0 || s_bind.NtQueryDirectoryFile == NULL || !IsFakeFileHandle(FileHandle))
    {
        return s_bind.OrigNtQueryDirectoryFile(FileHandle, Event, ApcRoutine, ApcContext,
            IoStatusBlock, FileInformation, Length, FileInformationClass,
            ReturnSingleEntry, FileName, RestartScan);
    }
    IncrSuppressHooks();
    NTSTATUS st = s_bind.NtQueryDirectoryFile(FileHandle, Event, ApcRoutine, ApcContext,
        IoStatusBlock, FileInformation, Length, FileInformationClass,
        ReturnSingleEntry, FileName, RestartScan);
    DecSuppressHooks();
    return st;
}

// ---------------------------------------------------------------------------
// PHASE9 (�?): NtQueryDirectoryFileEx 守卫 stub (Win11 25H2 kernelbase FindFirstFileExW
// 的实际调用目�?)。QueryFlags: SL_RESTART_SCAN=1, SL_RETURN_SINGLE_ENTRY=2,
// SL_INDEX_SPECIFIED=4 —�?? �? NtQueryDirectoryFile �? RestartScan/ReturnSingleEntry 等价,
// 托管侧映射回同一业务体�??
// ---------------------------------------------------------------------------
SFMC_API NTSTATUS NTAPI Stub_NtQueryDirectoryFileEx(HANDLE FileHandle, HANDLE Event,
    PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
    PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS FileInformationClass,
    ULONG QueryFlags, PUNICODE_STRING FileName)
{
    if (IsSuppressHooks() > 0 || s_bind.NtQueryDirectoryFileEx == NULL || !IsFakeFileHandle(FileHandle))
    {
        return s_bind.OrigNtQueryDirectoryFileEx(FileHandle, Event, ApcRoutine, ApcContext,
            IoStatusBlock, FileInformation, Length, FileInformationClass,
            QueryFlags, FileName);
    }
    IncrSuppressHooks();
    NTSTATUS st = s_bind.NtQueryDirectoryFileEx(FileHandle, Event, ApcRoutine, ApcContext,
        IoStatusBlock, FileInformation, Length, FileInformationClass,
        QueryFlags, FileName);
    DecSuppressHooks();
    return st;
}

// ---------------------------------------------------------------------------
// PHASE16: NtDuplicateObject 守卫 stub —�?? kernelbase!DuplicateHandle �? IAT 调用目标�?
// JDK 25 FileChannelImpl.map -> duplicateForMapping -> DuplicateHandle(fake 文件句柄)
// 必须先可复制: 只对假文件句�? (0x5100xxxx) 进托�? (托管侧新建假句柄共享同一 NativeBuffer,
// AddRef), 真实句柄/跨进程一�? Orig�?
// ---------------------------------------------------------------------------
SFMC_API NTSTATUS NTAPI Stub_NtDuplicateObject(HANDLE SourceProcessHandle, HANDLE SourceHandle,
    HANDLE TargetProcessHandle, PHANDLE TargetHandle, ACCESS_MASK DesiredAccess,
    ULONG HandleAttributes, ULONG Options)
{
    if (IsSuppressHooks() > 0 || s_bind.NtDuplicateObject == NULL || !IsFakeFileHandle(SourceHandle))
    {
        return s_bind.OrigNtDuplicateObject(SourceProcessHandle, SourceHandle,
            TargetProcessHandle, TargetHandle, DesiredAccess, HandleAttributes, Options);
    }
    IncrSuppressHooks();
    NTSTATUS st = s_bind.NtDuplicateObject(SourceProcessHandle, SourceHandle,
        TargetProcessHandle, TargetHandle, DesiredAccess, HandleAttributes, Options);
    DecSuppressHooks();
    return st;
}

// ---------------------------------------------------------------------------
// PHASE18: NtWriteFile 守卫 stub (�? 17 个钩�?) —�?? natives 虚拟�? (Z:\cache\natives 可写�?)�?
// JVM 提取�? (JNA jna.tmpdir / LWJGL SharedLibraryExtractPath / Netty workdir) �?
// kernelbase WriteFile -> IAT 调本函数。只对假文件句柄 (0x5100xxxx) 进托�?; 托管侧按
// AccessMode 分流 (只读句柄�? ACCESS_DENIED, 可写 natives 句柄写入可变缓冲); 真实句柄 Orig�?
// ---------------------------------------------------------------------------
SFMC_API NTSTATUS NTAPI Stub_NtWriteFile(HANDLE FileHandle, HANDLE Event,
    PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
    PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key)
{
    if (IsSuppressHooks() > 0 || s_bind.NtWriteFile == NULL || !IsFakeFileHandle(FileHandle))
    {
        return s_bind.OrigNtWriteFile(FileHandle, Event, ApcRoutine, ApcContext,
            IoStatusBlock, Buffer, Length, ByteOffset, Key);
    }
    IncrSuppressHooks();
    NTSTATUS st = s_bind.NtWriteFile(FileHandle, Event, ApcRoutine, ApcContext,
        IoStatusBlock, Buffer, Length, ByteOffset, Key);
    DecSuppressHooks();
    return st;
}

// ---------------------------------------------------------------------------
// PHASE18 (�? 18/19 个钩�?): NtLockFile/NtUnlockFile —�?? natives 虚拟�? (tryLock 契约)�?
// NativeLibrariesBootstrap.tryLock (FileChannelImpl.tryLock) �? FileKey.init 成功后调�?
// lock0 -> LockFile -> NtLockFile; 释放�? UnlockFile -> NtUnlockFile。只对假文件句柄进托�?
// (托管侧授�?/释放�?, 空操作即正确); 真实句柄�? Orig�?
// ---------------------------------------------------------------------------
SFMC_API NTSTATUS NTAPI Stub_NtLockFile(HANDLE FileHandle, HANDLE Event,
    PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
    PLARGE_INTEGER ByteOffset, PLARGE_INTEGER Length, ULONG Key,
    BOOLEAN FailImmediately, BOOLEAN ExclusiveLock)
{
    if (IsSuppressHooks() > 0 || s_bind.NtLockFile == NULL || !IsFakeFileHandle(FileHandle))
    {
        return s_bind.OrigNtLockFile(FileHandle, Event, ApcRoutine, ApcContext,
            IoStatusBlock, ByteOffset, Length, Key, FailImmediately, ExclusiveLock);
    }
    IncrSuppressHooks();
    NTSTATUS st = s_bind.NtLockFile(FileHandle, Event, ApcRoutine, ApcContext,
        IoStatusBlock, ByteOffset, Length, Key, FailImmediately, ExclusiveLock);
    DecSuppressHooks();
    return st;
}

SFMC_API NTSTATUS NTAPI Stub_NtUnlockFile(HANDLE FileHandle,
    PIO_STATUS_BLOCK IoStatusBlock, PLARGE_INTEGER ByteOffset,
    PLARGE_INTEGER Length, ULONG Key)
{
    if (IsSuppressHooks() > 0 || s_bind.NtUnlockFile == NULL || !IsFakeFileHandle(FileHandle))
    {
        return s_bind.OrigNtUnlockFile(FileHandle, IoStatusBlock, ByteOffset, Length, Key);
    }
    IncrSuppressHooks();
    NTSTATUS st = s_bind.NtUnlockFile(FileHandle, IoStatusBlock, ByteOffset, Length, Key);
    DecSuppressHooks();
    return st;
}
