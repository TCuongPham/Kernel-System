#include <ntifs.h>
#include <ntimage.h>
#include <intrin.h>

#define MSR_IA32_LSTAR            0xC0000082 // MSR chứa địa chỉ của KiSystemCall64 trên x64
#define POOL_TAG_SYSCALL          'csyS'  // driver pool tag cho vùng nhớ stub Assembly

// Các quyền truy cập sẽ chặn khi mở handle tới proc
#define PROCESS_TERMINATE_BIT     0x0001 // Quyền terminate process
#define PROCESS_VM_OPERATION_BIT  0x0008 // Quyền thực hiện các thao tác trên VM (Virtual Memory)
#define PROCESS_VM_READ_BIT       0x0010 // Quyền đọc bộ nhớ của process
#define PROCESS_VM_WRITE_BIT      0x0020 // Quyền ghi bộ nhớ của process
#define PROTECTED_ACCESS_MASK     (PROCESS_TERMINATE_BIT | PROCESS_VM_OPERATION_BIT | PROCESS_VM_READ_BIT | PROCESS_VM_WRITE_BIT) 

NTKERNELAPI UCHAR* PsGetProcessImageFileName(_In_ PEPROCESS Process);

static ULONG_PTR        g_OriginalLstar = 0; // Địa chỉ KiSystemCall64 gốc
static PUCHAR           g_HookStub = NULL;   // Vùng nhớ thực thi chứa mã Assembly
static ULONG            g_SsnNtOpenProcess = 0; // SSN của NtOpenProcess (từ ntdll.dll)

static volatile LONG    g_ActiveThreads = 0; // Số lượng luồng đang thực thi trong Hook
static volatile LONG    g_IsUnloading = 0; // Cờ đánh dấu driver đang gỡ

// 1. Tìm SSN của NtOpenProcess từ file ntdll.dll trên đĩa
static BOOLEAN GetNtOpenProcessSsn(_Out_ PULONG OutSsn)
{
    if (OutSsn == NULL) {
        return FALSE;
    }

    UNICODE_STRING filePath;
    RtlInitUnicodeString(&filePath, L"\\SystemRoot\\System32\\ntdll.dll");

    OBJECT_ATTRIBUTES objAttr;
    InitializeObjectAttributes(
        &objAttr,
        &filePath,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        NULL,
        NULL
    );

    HANDLE fileHandle = NULL;
    IO_STATUS_BLOCK ioStatus = { 0 };
    NTSTATUS status = ZwCreateFile(
        &fileHandle,
        FILE_READ_DATA | SYNCHRONIZE,
        &objAttr,
        &ioStatus,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ,
        FILE_OPEN,
        FILE_SYNCHRONOUS_IO_NONALERT,
        NULL,
        0
    );
    if (!NT_SUCCESS(status)) {
        return FALSE;
    }

    HANDLE sectionHandle = NULL;
    status = ZwCreateSection(
        &sectionHandle,
        SECTION_MAP_READ,
        NULL,
        NULL,
        PAGE_READONLY,
        SEC_IMAGE_NO_EXECUTE,
        fileHandle
    );
    ZwClose(fileHandle);
    if (!NT_SUCCESS(status)) {
        return FALSE;
    }

    PVOID baseView = NULL;
    SIZE_T viewSize = 0;
    status = ZwMapViewOfSection(
        sectionHandle,
        NtCurrentProcess(),
        &baseView,
        0,
        0,
        NULL,
        &viewSize,
        ViewUnmap,
        0,
        PAGE_READONLY
    );
    ZwClose(sectionHandle);
    if (!NT_SUCCESS(status) || baseView == NULL) {
        return FALSE;
    }

    BOOLEAN found = FALSE;
    __try {
        const UCHAR* base = (const UCHAR*)baseView;
        const PIMAGE_DOS_HEADER dosHdr = (const PIMAGE_DOS_HEADER)base;

        if (dosHdr->e_magic == IMAGE_DOS_SIGNATURE &&
            dosHdr->e_lfanew > 0 &&
            (SIZE_T)dosHdr->e_lfanew + sizeof(IMAGE_NT_HEADERS64) < viewSize)
        {
            const PIMAGE_NT_HEADERS64 ntHdr = (const PIMAGE_NT_HEADERS64)(base + dosHdr->e_lfanew);
            if (ntHdr->Signature == IMAGE_NT_SIGNATURE) {
                const PIMAGE_DATA_DIRECTORY exportDirEntry =
                    &ntHdr->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

                ULONG exportRva = exportDirEntry->VirtualAddress;
                ULONG exportSize = exportDirEntry->Size;

                if (exportRva != 0 && exportSize != 0 && exportRva + sizeof(IMAGE_EXPORT_DIRECTORY) <= viewSize) {
                    const PIMAGE_EXPORT_DIRECTORY exportDir = (const PIMAGE_EXPORT_DIRECTORY)(base + exportRva);
                    const ULONG* funcRvas = (const ULONG*)(base + exportDir->AddressOfFunctions);
                    const ULONG* nameRvas = (const ULONG*)(base + exportDir->AddressOfNames);
                    const USHORT* ordinals = (const USHORT*)(base + exportDir->AddressOfNameOrdinals);

                    for (ULONG i = 0; i < exportDir->NumberOfNames; i++) {
                        if (nameRvas[i] < viewSize) {
                            const char* funcName = (const char*)(base + nameRvas[i]);
                            if (strcmp(funcName, "NtOpenProcess") == 0) {
                                USHORT ord = ordinals[i];
                                ULONG fnRva = funcRvas[ord];
                                if (fnRva < viewSize - 16) {
                                    const UCHAR* stub = base + fnRva;
                                    // Tìm opcode B8 <imm32> (mov eax, SSN)
                                    for (ULONG k = 0; k < 12; k++) {
                                        if (stub[k] == 0xB8) {
                                            ULONG ssn = *(const ULONG*)(stub + k + 1);
                                            if (ssn < 0x2000) {
                                                *OutSsn = ssn;
                                                found = TRUE;
                                            }
                                            break;
                                        }
                                    }
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        found = FALSE;
    }

    ZwUnmapViewOfSection(NtCurrentProcess(), baseView);
    return found;
}

// 2. Hàm kiểm tra để chặn NtOpenProcess
//    Tham số: DesiredAccess (RCX), ClientId từ UserMode (RDX)
static BOOLEAN ShouldBlockNtOpenProcess(
    _In_ ACCESS_MASK DesiredAccess,
    _In_opt_ PCLIENT_ID ClientId)
{
	InterlockedIncrement(&g_ActiveThreads); // Tăng biến đếm luồng vào hàm

    BOOLEAN shouldBlock = FALSE;

	// Kiểm tra điều kiện: Driver chưa gỡ, ClientId hợp lệ, DesiredAccess có quyền đã định nghĩa
    if (InterlockedCompareExchange(&g_IsUnloading, 0, 0) == 0 &&
        ClientId != NULL &&
        (ULONG_PTR)ClientId < MmUserProbeAddress &&
        (DesiredAccess & PROTECTED_ACCESS_MASK) != 0)
    {
        HANDLE targetPid = NULL;
		BOOLEAN smapEnabled = ((__readcr4() & 0x200000ULL) != 0); // Kiểm tra SMAP (Supervisor Mode Access Prevention) có bật không

        __try {
			ProbeForRead(ClientId, sizeof(CLIENT_ID), sizeof(UCHAR)); // Kiểm tra vùng nhớ do User Mode truyền xuống có hợp lệ
            if (smapEnabled) {
				_stac(); // Bật SMAP để cho phép truy cập vùng nhớ User Mode
            }
			targetPid = ClientId->UniqueProcess; // Lấy PID từ ClientId
            if (smapEnabled) {
				_clac(); // Tắt SMAP sau khi truy cập xong
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            if (smapEnabled) {
                _clac();
            }
            targetPid = NULL;
        }

        if (targetPid != NULL && targetPid != PsGetCurrentProcessId()) {
            PEPROCESS targetProcess = NULL;
			// Lấy object PEPROCESS từ PID
            if (NT_SUCCESS(PsLookupProcessByProcessId(targetPid, &targetProcess)) && targetProcess != NULL) {
                const char* imgName = (const char*)PsGetProcessImageFileName(targetProcess);
				// Kiểm tra tên tiến trình
                if (imgName != NULL && _stricmp(imgName, "notepad.exe") == 0) {
                    DbgPrintEx(
                        DPFLTR_IHVDRIVER_ID,
                        DPFLTR_INFO_LEVEL,
                        "[Win11-Syscall] Chan NtOpenProcess (Access=0x%X) vao notepad.exe tu PID %lu\n",
                        DesiredAccess,
                        HandleToULong(PsGetCurrentProcessId())
                    );
                    shouldBlock = TRUE;
                }
                ObDereferenceObject(targetProcess);
            }
        }
    }
	// Giảm biến đếm luồng ra khỏi hàm
    InterlockedDecrement(&g_ActiveThreads);
    return shouldBlock;
}

// 3. Tạo Stub Assembly x64 trong vùng nhớ NonPagedPoolExecute
//    (tắt KVA Shadow ngăn CPU không tìm thấy trang nhớ)
static PUCHAR CreateSyscallHookStub(
    _In_ ULONG TargetSsn,
    _In_ ULONG_PTR OriginalLstar,
    _In_ ULONG_PTR HandlerFunc)
{
    static const UCHAR stubTemplate[] = {
        /* 0x00 */ 0x3D, 0x00, 0x00, 0x00, 0x00,                   // cmp eax, <TargetSsn> 
        /* 0x05 */ 0x74, 0x0E,                                     // je HandleNtOpenProcess (+14 bytes)
        /* 0x07 */ 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,             // jmp qword ptr [rip+0]
        /* 0x0D */ 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // <OriginalLstar>

        // HandleNtOpenProcess:
		/* 0x15 */ 0x0F, 0x01, 0xF8,                               // swapgs -- Đổi thanh ghi GS từ User Mode sang Kernel KPCR
        /* 0x18 */ 0x65, 0x48, 0x89, 0x24, 0x25, 0x10, 0x00, 0x00, 0x00, // mov gs:[10h], rsp -- Lưu User RSP vào vùng nhớ KPCR.UserRsp
		/* 0x21 */ 0x65, 0x48, 0x8B, 0x24, 0x25, 0xA8, 0x01, 0x00, 0x00, // mov rsp, gs:[1A8h] -- Lấy Kernel RSP từ KPCR.KernelRsp vào RSP
		/* 0x2A */ 0x50,                                           // push rax -- Lưu SSN hiện tại (eax) vào kernel stack
		/* 0x2B */ 0x51,                                           // push rcx -- Lưu User RIP vào kernel stack
		/* 0x2C */ 0x52,                                           // push rdx -- Lưu DesiredAccess (rcx) vào kernel stack
		/* 0x2D */ 0x41, 0x50,                                     // push r8 -- Lưu ObjectAttributes vào kernel stack
		/* 0x2F */ 0x41, 0x51,                                     // push r9 -- Lưu ClientId vào kernel stack
		/* 0x31 */ 0x41, 0x52,                                     // push r10 -- Lưu ProcessHandle vào kernel stack
        /* 0x33 */ 0x41, 0x53,                                     // push r11 -- Lưu User RFLAGS vào kernel stack
		/* 0x35 */ 0x48, 0x83, 0xEC, 0x28,                         // sub rsp, 28h -- Mở rộng stack thêm 32 bytes trống và 16 bytes padding
		/* 0x39 */ 0xFB,                                           // sti -- Bật lại ngắt 
        /* 0x3A */ 0x48, 0x89, 0xD1,                               // mov rcx, rdx (DesiredAccess) 
        /* 0x3D */ 0x4C, 0x89, 0xCA,                               // mov rdx, r9  (ClientId)
        /* 0x40 */ 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, <HandlerFunc>
        /* 0x4A */ 0xFF, 0xD0,                                     // call rax
        /* 0x4C */ 0xFA,                                           // cli
        /* 0x4D */ 0x84, 0xC0,                                     // test al, al
        /* 0x4F */ 0x75, 0x29,                                     // jnz BlockSyscall (+41 bytes)

        // AllowSyscall:
        /* 0x51 */ 0x48, 0x83, 0xC4, 0x28,                         // add rsp, 28h
        /* 0x55 */ 0x41, 0x5B,                                     // pop r11
        /* 0x57 */ 0x41, 0x5A,                                     // pop r10
        /* 0x59 */ 0x41, 0x59,                                     // pop r9
        /* 0x5B */ 0x41, 0x58,                                     // pop r8
        /* 0x5D */ 0x5A,                                           // pop rdx
        /* 0x5E */ 0x59,                                           // pop rcx
        /* 0x5F */ 0x58,                                           // pop rax
		/* 0x60 */ 0x65, 0x48, 0x8B, 0x24, 0x25, 0x10, 0x00, 0x00, 0x00, // mov rsp, gs:[10h] -- Khôi phục User RSP 
		/* 0x69 */ 0x0F, 0x01, 0xF8,                               // swapgs -- Đổi thanh ghi GS từ Kernel sang User KPCR
        /* 0x6C */ 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,             // jmp qword ptr [rip+0]
        /* 0x72 */ 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // <OriginalLstar>

        // BlockSyscall:
        /* 0x7A */ 0x48, 0x83, 0xC4, 0x28,                         // add rsp, 28h
        /* 0x7E */ 0x41, 0x5B,                                     // pop r11
        /* 0x80 */ 0x41, 0x5A,                                     // pop r10
        /* 0x82 */ 0x41, 0x59,                                     // pop r9
        /* 0x84 */ 0x41, 0x58,                                     // pop r8
        /* 0x86 */ 0x5A,                                           // pop rdx
        /* 0x87 */ 0x59,                                           // pop rcx
        /* 0x88 */ 0x58,                                           // pop rax
        /* 0x89 */ 0xB8, 0x22, 0x00, 0x00, 0xC0,                   // mov eax, 0C0000022h (STATUS_ACCESS_DENIED) -- Đặt mã lỗi
        /* 0x8E */ 0x65, 0x48, 0x8B, 0x24, 0x25, 0x10, 0x00, 0x00, 0x00, // mov rsp, gs:[10h]
        /* 0x97 */ 0x0F, 0x01, 0xF8,                               // swapgs
		/* 0x9A */ 0x48, 0x0F, 0x07                                // sysretq -- Trả về User Mode với RAX=STATUS_ACCESS_DENIED
    };

	// Tạo vùng nhớ NonPagedPoolExecute để chứa stub Assembly
    PUCHAR mem = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED_EXECUTE, sizeof(stubTemplate), POOL_TAG_SYSCALL);
    if (mem == NULL) {
        return NULL;
    }

    RtlCopyMemory(mem, stubTemplate, sizeof(stubTemplate)); // Chép byte mã máy stubTemplate vào vùng nhớ mem
    RtlCopyMemory(mem + 0x01, &TargetSsn, sizeof(ULONG));
    RtlCopyMemory(mem + 0x0D, &OriginalLstar, sizeof(ULONG_PTR));
    RtlCopyMemory(mem + 0x42, &HandlerFunc, sizeof(ULONG_PTR));
    RtlCopyMemory(mem + 0x72, &OriginalLstar, sizeof(ULONG_PTR));

	return mem; // Trả về con trỏ tới vùng stub Assembly
}

// 4. Đồng bộ CPU core để ghi MSR IA32_LSTAR
static ULONG_PTR IpiSetLstarCallback(_In_ ULONG_PTR Argument)
{
    ULONG_PTR newLstar = Argument;
    __writemsr(MSR_IA32_LSTAR, newLstar);
    return 0;
}

// 5. Gỡ hook: khôi phục MSR IA32_LSTAR trên tất cả core -> chờ -> free stub
VOID DriverUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);

    InterlockedExchange(&g_IsUnloading, 1);

    if (g_OriginalLstar != 0) {
        KeIpiGenericCall(IpiSetLstarCallback, g_OriginalLstar);
    }

    LARGE_INTEGER interval;
    interval.QuadPart = -10000LL * 25; // 25ms
    while (InterlockedCompareExchange(&g_ActiveThreads, 0, 0) > 0) {
        KeDelayExecutionThread(KernelMode, FALSE, &interval);
    }

    interval.QuadPart = -10000LL * 100; // 100ms
    KeDelayExecutionThread(KernelMode, FALSE, &interval);

	// Giải phóng vùng nhớ stub Assembly
    if (g_HookStub != NULL) {
        ExFreePoolWithTag(g_HookStub, POOL_TAG_SYSCALL);
        g_HookStub = NULL;
    }
}

// 6. DriverEntry
NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);
    DriverObject->DriverUnload = DriverUnload;

	// Tìm SSN của NtOpenProcess từ ntdll.dll trên đĩa
    if (!GetNtOpenProcessSsn(&g_SsnNtOpenProcess)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "[Win11-Syscall] Khong lay duoc SSN cua NtOpenProcess.\n");
        return STATUS_NOT_FOUND;
    }

	// Lấy địa chỉ KiSystemCall64 từ MSR IA32_LSTAR
    g_OriginalLstar = (ULONG_PTR)__readmsr(MSR_IA32_LSTAR);
    if (g_OriginalLstar == 0) {
        return STATUS_NOT_FOUND;
    }

	// Tạo stub Assembly x64 trong vùng nhớ NonPagedPoolExecute
    g_HookStub = CreateSyscallHookStub(
        g_SsnNtOpenProcess,
        g_OriginalLstar,
        (ULONG_PTR)ShouldBlockNtOpenProcess
    );
    if (g_HookStub == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    // Ghi đè MSR IA32_LSTAR đồng bộ trên các nhân CPU
    KeIpiGenericCall(IpiSetLstarCallback, (ULONG_PTR)g_HookStub);

    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "[Win11-Syscall] Da hook IA32_LSTAR chan NtOpenProcess (SSN=0x%X) vao notepad.exe\n",
        g_SsnNtOpenProcess
    );
    return STATUS_SUCCESS;
}
