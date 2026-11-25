#include <ntifs.h>
#include <ntimage.h>
#include <intrin.h>

#define MSR_IA32_LSTAR           0xC0000082 // MSR chứa địa chỉ của KiSystemCall64
#define STUB_SIZE                12         // Kích thước stub nhảy 64-bit: mov rax, <addr> (10 bytes) + jmp rax (2 bytes)
#define WIN32K_SSN_BASE          0x1000     // SSN của SSDT Shadow (win32k) bắt đầu từ 0x1000
#define QUERY_WINDOW_PID         0          // Index 0 của NtUserQueryWindow trả về PID sở hữu cửa sổ

#define WM_SYSCOMMAND_MSG        0x0112     // Thông điệp WM_SYSCOMMAND
#define SC_MINIMIZE_CMD          0xF020     // Lệnh SC_MINIMIZE (bấm nút _ hoặc menu Minimize)

// Cấu trúc quản lý bảng SSDT
typedef struct _KSERVICE_TABLE_DESCRIPTOR {
    LONG* ServiceTableBase; // Con trỏ tới mảng KiServiceTable chứa các entry SSDT (offset 32-bit)
    ULONG* ServiceCounterTableBase;
    ULONG  NumberOfServices; // Số lượng syscall trong bảng
    UCHAR* ParamTableBase; // Mảng số lượng tham số của từng syscall
} KSERVICE_TABLE_DESCRIPTOR, * PKSERVICE_TABLE_DESCRIPTOR;

// Khai báo kiểu con trỏ hàm cho NtUserMessageCall và NtUserQueryWindow
typedef LONG_PTR(NTAPI* PFN_NT_USER_MESSAGE_CALL)(
    _In_ HANDLE hWnd,
    _In_ ULONG Msg, // Mã thông điệp Windows
    _In_ ULONG_PTR wParam, // mã lệnh hệ thống
    _In_ LONG_PTR lParam,
    _In_opt_ ULONG_PTR ResultInfo,  
    _In_ ULONG dwType, // Mã phân loại nguồn từ user32.dll
    _In_ INT bAnsi
    );

typedef HANDLE(NTAPI* PFN_NT_USER_QUERY_WINDOW)(
    _In_ HANDLE hWnd,
    _In_ ULONG Index
    );

NTKERNELAPI UCHAR* PsGetProcessImageFileName(_In_ PEPROCESS Process); // Lấy tên file thực thi của tiến trình

static LONG*                      g_SsdtEntryPtr = NULL; // Con trỏ tới entry của NtUserMessageCall trong SSDT Shadow
static LONG                       g_OriginalSsdtEntry = 0; // Giá trị entry gốc (offset 32-bit)
static PFN_NT_USER_MESSAGE_CALL   g_OriginalNtUserMessageCall = NULL; // Con trỏ tới hàm gốc NtUserMessageCall
static PFN_NT_USER_QUERY_WINDOW   g_NtUserQueryWindow = NULL; // Con trỏ tới NtUserQueryWindow để lấy PID từ hWnd

static UCHAR*                     g_CodeCaveAddr = NULL; // Địa chỉ của vùng nhớ cave để lưu mã hook
static UCHAR                      g_OriginalCaveBytes[STUB_SIZE] = { 0 }; // Bytes gốc trong vùng nhớ cave
static BOOLEAN                    g_CavePatched = FALSE; // Cờ đánh dấu xem cave được sửa chưa

static volatile LONG              g_ActiveThreads = 0; // Số lượng luồng đang thực thi trong Hook
static volatile LONG              g_IsUnloading = 0; // Cờ đánh dấu driver gỡ bỏ

// 1. Ghi vào vùng nhớ chỉ đọc của kernel thông qua MDL 
static NTSTATUS WriteKernelMemoryMdl(
    _In_ PVOID TargetAddress, // Địa chỉ vùng nhớ kernel cần ghi
    _In_reads_bytes_(Length) PVOID SourceBuffer, // Bộ đệm chứa dữ liệu cần ghi
    _In_ SIZE_T Length)
{
    if (TargetAddress == NULL || SourceBuffer == NULL || Length == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    // Tạo cấu trúc MDL lưu mô tả vùng nhớ đích 
    PMDL mdl = IoAllocateMdl(TargetAddress, (ULONG)Length, FALSE, FALSE, NULL);
    if (mdl == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    BOOLEAN locked = FALSE;
    __try {
        MmProbeAndLockPages(mdl, KernelMode, IoReadAccess); // Khóa trang nhớ (hỗ trợ cả Session Space của win32k)
        locked = TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        IoFreeMdl(mdl);
        return GetExceptionCode();
    }

    // Ánh xạ trang nhớ vật lý mô tả bởi MDL sang một địa chỉ ảo thứ hai
    PVOID mappedAddr = MmMapLockedPagesSpecifyCache(
        mdl,
        KernelMode,
        MmNonCached, // Không cache
        NULL, // Không cần base address
        FALSE,
        NormalPagePriority // Ưu tiên normal
    );

    if (mappedAddr == NULL) {
        if (locked) {
            MmUnlockPages(mdl);
        }
        IoFreeMdl(mdl);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    // Thay đổi quyền truy cập của vùng nhớ sang PAGE_READWRITE để ghi dữ liệu
    NTSTATUS status = MmProtectMdlSystemAddress(mdl, PAGE_READWRITE);
    if (NT_SUCCESS(status)) {
        if (Length == sizeof(LONG)) {
            // Nếu ghi 4 byte (LONG) (SSDT entry) dùng InterlockedExchange (ghi atomic)
            InterlockedExchange((volatile LONG*)mappedAddr, *(const LONG*)SourceBuffer);
        }
        else {
            // Nếu ghi nhiều dùng RtlCopyMemory (không atomic)
            RtlCopyMemory(mappedAddr, SourceBuffer, Length);
        }
    }
    // Giải phóng ánh xạ và MDL
    MmUnmapLockedPages(mappedAddr, mdl);
    if (locked) {
        MmUnlockPages(mdl);
    }
    IoFreeMdl(mdl);
    return status;
}

// 2. Hàm lấy offset 32-bit từ ServiceTableBase tới địa chỉ hàm hook 
// Win11 x64 sử dụng offset 32-bit (<<4) trong SSDT entry để trỏ tới địa chỉ hàm gốc
static BOOLEAN EncodeSsdtOffset(
    _In_ const LONG* ServiceTableBase, // Địa chỉ base của mảng ServiceTableBase trong SSDT
    _In_ ULONG_PTR TargetFunctionAddress, // Địa chỉ hàm hook (Code Cave)
    _In_ LONG OriginalEntry, // Giá trị entry gốc (offset 32-bit)
    _Out_ LONG* OutEncodedValue) // Giá trị entry mới ghi vào SSDT
{
    if (ServiceTableBase == NULL || OutEncodedValue == NULL) {
        return FALSE;
    }

    // Tính toán offset 32-bit từ ServiceTableBase tới TargetFunctionAddress
    LONGLONG delta = (LONGLONG)TargetFunctionAddress - (LONGLONG)ServiceTableBase;
    // Kiểm tra xem offset có nằm trong phạm vi 28-bit signed ([-0x08000000, 0x07FFFFFF])
    if (delta < -0x08000000LL || delta > 0x07FFFFFFLL) {
        return FALSE;
    }

    // Mã hóa offset: (delta << 4) | (OriginalEntry & 0xF) (4 bit thông tin tham số)
    *OutEncodedValue = (LONG)((delta << 4) | (OriginalEntry & 0xF));
    return TRUE;
}

// 3. Dò KeServiceDescriptorTableShadow từ MSR IA32_LSTAR (KiSystemCall64)
static PKSERVICE_TABLE_DESCRIPTOR FindSsdtShadowFromLstar(VOID)
{
    // Đọc MSR IA32_LSTAR để lấy địa chỉ của KiSystemCall64Shadow (điểm entry của syscall)
    ULONG_PTR lstar = (ULONG_PTR)__readmsr(MSR_IA32_LSTAR);
    if (lstar == 0 || !MmIsAddressValid((PVOID)lstar)) {
        return NULL;
    }

    const UCHAR* scanBase = (const UCHAR*)lstar; // Bắt đầu quét từ địa chỉ KiSystemCall64Shadow

    // 1. Vượt qua KiSystemCall64Shadow:
    //    Tìm lệnh jmp rel32 (0xE9) nhảy ra khỏi vùng KVASCODE sang nt!KiSystemServiceUser

    //	Quét trong phạm vi 0x400 byte từ lstar để tìm jmp rel32
    for (SIZE_T i = 0; i < 0x400 - 5; i++) {
        if (!MmIsAddressValid((PVOID)(scanBase + i + 4))) {
            break;
        }
        // Nếu tìm thấy opcode 0xE9 (jmp rel32)
        if (scanBase[i] == 0xE9) {
            LONG rel32 = *(const LONG*)(scanBase + i + 1); // Lấy giá trị rel32 nhảy
            // Kiểm tra rel32 có lớn hơn 0x10000 (nhảy ra khỏi vùng KVASCODE)
            if (rel32 < -0x10000 || rel32 > 0x10000) {
                // Tính địa chỉ đích nhảy: (current + 5 + rel32)
                ULONG_PTR jmpTarget = (ULONG_PTR)(scanBase + i + 5) + (LONGLONG)rel32;

                if (MmIsAddressValid((PVOID)jmpTarget)) {
                    scanBase = (const UCHAR*)jmpTarget; // Nhảy sang KiSystemServiceUser
                    break;
                }
            }
        }
    }

    // 2. Quét từ KiSystemServiceUser tới KiSystemServiceRepeat (trong phạm vi 0x400 byte)
    //    Tìm cặp LEA liên tiếp để nạp địa chỉ bảng SSDT và SSDT Shadow:
    //      4C 8D 15 <disp32>   (lea r10, [nt!KeServiceDescriptorTable])
    //      4C 8D 1D <disp32>   (lea r11, [nt!KeServiceDescriptorTableShadow])
    for (SIZE_T i = 0; i < 0x400 - 14; i++) {
        if (!MmIsAddressValid((PVOID)(scanBase + i + 13))) {
            break;
        }
        // Kiểm tra chuỗi byte của 2 lệnh LEA
        if (scanBase[i] == 0x4C && scanBase[i + 1] == 0x8D && scanBase[i + 2] == 0x15 &&
            scanBase[i + 7] == 0x4C && scanBase[i + 8] == 0x8D && scanBase[i + 9] == 0x1D)
        {
            // Lấy disp32 của lệnh LEA thứ hai (KeServiceDescriptorTableShadow)
            LONG disp = *(const LONG*)(scanBase + i + 10);
            // Tính địa chỉ của KeServiceDescriptorTableShadow: (current + 14 + disp32)
            ULONG_PTR candidateAddr = (ULONG_PTR)(scanBase + i + 14) + (LONGLONG)disp;

            if (MmIsAddressValid((PVOID)candidateAddr) &&
                MmIsAddressValid((PVOID)(candidateAddr + sizeof(KSERVICE_TABLE_DESCRIPTOR) * 2 - 1)))
            {
                PKSERVICE_TABLE_DESCRIPTOR desc = (PKSERVICE_TABLE_DESCRIPTOR)candidateAddr; // Mảng 2 descriptor: [0]=ntoskrnl, [1]=win32k
                if (desc[0].ServiceTableBase != NULL && MmIsAddressValid(desc[0].ServiceTableBase)) {
                    return desc;
                }
            }
        }
    }
    return NULL;
}

// 4. Tra cứu SSN của hàm GUI (NtUserShowWindow, NtUserQueryWindow) bằng cách đọc file win32u.dll
static BOOLEAN GetWin32kSsn(_In_ PCSTR FunctionName, _Out_ PULONG OutSsn)
{
    if (FunctionName == NULL || OutSsn == NULL) {
        return FALSE;
    }
    // Mở file win32u.dll từ thư mục System32 để đọc header PE và tra cứu export table
    UNICODE_STRING filePath;
    RtlInitUnicodeString(&filePath, L"\\SystemRoot\\System32\\win32u.dll");

    // Khởi tạo OBJECT_ATTRIBUTES để mở file win32u.dll
    OBJECT_ATTRIBUTES objAttr;
    InitializeObjectAttributes(
        &objAttr,
        &filePath,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, // Không phân biệt chữ hoa chữ thường, handle kernel
        NULL, // Không có root directory
        NULL
    );

    HANDLE fileHandle = NULL;
    IO_STATUS_BLOCK ioStatus = { 0 }; // Thông tin trạng thái I/O
    // Mở file win32u.dll với quyền đọc dữ liệu và đồng bộ hóa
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

    // Ánh xạ win32u.dll dưới dạng section vào không gian địa chỉ của tiến trình hiện tại để tra RVA của NtUserShowWindow
    // Tạo section từ file win32u.dll
    HANDLE sectionHandle = NULL;
    status = ZwCreateSection(
        &sectionHandle,
        SECTION_MAP_READ, // Chỉ đọc
        NULL,
        NULL,
        PAGE_READONLY,
        SEC_IMAGE_NO_EXECUTE, // Không thực thi
        fileHandle
    );
    ZwClose(fileHandle); // Đóng handle file sau khi tạo section
    if (!NT_SUCCESS(status)) {
        return FALSE;
    }

    // Ánh xạ section vào không gian địa chỉ của tiến trình hiện tại
    PVOID baseView = NULL;
    SIZE_T viewSize = 0;
    status = ZwMapViewOfSection(
        sectionHandle,
        NtCurrentProcess(), // Ánh xạ vào tiến trình hiện tại
        &baseView, // Con trỏ tới base address của win32u.dll trong tiến trình hiện tại
        0,
        0,
        NULL,
        &viewSize, // Nhận kích thước vùng nhớ đã map
        ViewUnmap,
        0,
        PAGE_READONLY // Chỉ đọc
    );
    ZwClose(sectionHandle); // Đóng handle section sau khi ánh xạ
    if (!NT_SUCCESS(status) || baseView == NULL) {
        return FALSE;
    }

    BOOLEAN found = FALSE;
    // Sử dụng __try/__except tránh crash nếu đọc sai địa chỉ
    __try {
        // Đọc header PE của win32u.dll
        const UCHAR* base = (const UCHAR*)baseView;
        const PIMAGE_DOS_HEADER dosHdr = (const PIMAGE_DOS_HEADER)base;

        // Kiểm tra signature của DOS header và e_lfanew 
        if (dosHdr->e_magic == IMAGE_DOS_SIGNATURE &&
            dosHdr->e_lfanew > 0 &&
            (SIZE_T)dosHdr->e_lfanew + sizeof(IMAGE_NT_HEADERS64) < viewSize)
        {
            // Đọc NT header và kiểm tra signature
            const PIMAGE_NT_HEADERS64 ntHdr = (const PIMAGE_NT_HEADERS64)(base + dosHdr->e_lfanew);
            if (ntHdr->Signature == IMAGE_NT_SIGNATURE) {
                // Lấy entry của export directory từ DataDirectory
                const PIMAGE_DATA_DIRECTORY exportDirEntry =
                    &ntHdr->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

                ULONG exportRva = exportDirEntry->VirtualAddress; // RVA của export directory
                ULONG exportSize = exportDirEntry->Size;

                if (exportRva != 0 && exportSize != 0 && exportRva + sizeof(IMAGE_EXPORT_DIRECTORY) <= viewSize) {
                    // Lấy con trỏ tới IMAGE_EXPORT_DIRECTORY
                    const PIMAGE_EXPORT_DIRECTORY exportDir = (const PIMAGE_EXPORT_DIRECTORY)(base + exportRva);

                    const ULONG* funcRvas = (const ULONG*)(base + exportDir->AddressOfFunctions);
                    const ULONG* nameRvas = (const ULONG*)(base + exportDir->AddressOfNames);
                    const USHORT* ordinals = (const USHORT*)(base + exportDir->AddressOfNameOrdinals);

                    for (ULONG i = 0; i < exportDir->NumberOfNames; i++) {
                        if (nameRvas[i] < viewSize) {
                            const char* funcName = (const char*)(base + nameRvas[i]);
                            // Tìm tên hàm mục tiêu trong win32u.dll
                            if (strcmp(funcName, FunctionName) == 0) {
                                USHORT ord = ordinals[i];
                                ULONG fnRva = funcRvas[ord]; // RVA của hàm
                                if (fnRva < viewSize - 16) {
                                    const UCHAR* stub = base + fnRva; // Con trỏ tới stub của hàm
                                    // Tìm opcode B8 <imm32> (mov eax, SSN) trong 12 byte đầu
                                    for (ULONG k = 0; k < 12; k++) {
                                        if (stub[k] == 0xB8) {
                                            ULONG ssn = *(const ULONG*)(stub + k + 1); // Lấy SSN từ imm32
                                            if (ssn >= WIN32K_SSN_BASE && ssn < 0x3000) {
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
    // Giải phóng ánh xạ section ntdll.dll
    ZwUnmapViewOfSection(NtCurrentProcess(), baseView);
    return found;
}

// 5. Tìm vùng Code Cave (chuỗi byte padding 0xCC) trong phạm vi +/- 64MB quanh SSDT để chèn lệnh nhảy đến hàm hook
static UCHAR* FindCodeCaveNearSsdt(_In_ const LONG* ServiceTableBase, _In_ SIZE_T NeededBytes)
{
    // Kiểm tra tham số đầu vào hợp lệ
    if (ServiceTableBase == NULL || NeededBytes == 0 || NeededBytes > 64) {
        return NULL;
    }

    // Quét lân cận gần (64MB) ServiceTableBase để hợp lệ cho offset 32-bit
    const UCHAR* startScan = (const UCHAR*)ServiceTableBase - 0x04000000ULL;
    const UCHAR* endScan = (const UCHAR*)ServiceTableBase + 0x04000000ULL;

    // Quét từng byte trong phạm vi tìm kiếm
    for (const UCHAR* p = startScan; p < endScan - NeededBytes; p += 16) {
        if (!MmIsAddressValid((PVOID)p) || !MmIsAddressValid((PVOID)(p + NeededBytes - 1))) {
            continue;
        }

        BOOLEAN allCc = TRUE; // Kiểm tra các byte trong vùng có là 0xCC
        for (SIZE_T j = 0; j < NeededBytes; j++) {
            if (p[j] != 0xCC) {
                allCc = FALSE;
                break;
            }
        }
        if (allCc) {
            return (UCHAR*)p;
        }
    }
    return NULL;
}

// 6. Tìm tiến trình GUI (explorer.exe) để attach vào Session Space của win32k.sys
static PEPROCESS FindGuiProcess(VOID)
{
    for (ULONG pid = 4; pid < 65536; pid += 4) {
        PEPROCESS proc = NULL;
        if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &proc))) {
            const char* imgName = (const char*)PsGetProcessImageFileName(proc);
            if (imgName != NULL && _stricmp(imgName, "explorer.exe") == 0) {
                return proc; // Caller phải gọi ObDereferenceObject(proc) sau khi dùng xong
            }
            ObDereferenceObject(proc);
        }
    }
    return NULL;
}

// 7. Kiểm tra cửa sổ hWnd có thuộc về tiến trình notepad.exe hay không
static BOOLEAN IsProtectedNotepadWindow(_In_opt_ HANDLE hWnd)
{
    if (hWnd == NULL || g_NtUserQueryWindow == NULL) {
        return FALSE;
    }

    // Gọi NtUserQueryWindow(hWnd, 0) để lấy PID sở hữu cửa sổ
    HANDLE ownerPid = g_NtUserQueryWindow(hWnd, QUERY_WINDOW_PID);
    if (ownerPid == NULL) {
        return FALSE;
    }

	// Tra cứu tiến trình từ PID
    PEPROCESS targetProcess = NULL;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(ownerPid, &targetProcess)) || targetProcess == NULL) {
        return FALSE;
    }

    BOOLEAN match = FALSE;
    const char* imgName = (const char*)PsGetProcessImageFileName(targetProcess);
    if (imgName != NULL && _stricmp(imgName, "notepad.exe") == 0) {
        match = TRUE;
    }

    ObDereferenceObject(targetProcess);
    return match;
}

// 8. Hàm Hook chặn WM_SYSCOMMAND + SC_MINIMIZE (NtUserMessageCall) cho notepad.exe
LONG_PTR NTAPI HookedNtUserMessageCall(
    _In_ HANDLE hWnd,
    _In_ ULONG Msg,
    _In_ ULONG_PTR wParam,
    _In_ LONG_PTR lParam,
    _In_opt_ ULONG_PTR ResultInfo,
    _In_ ULONG dwType,
    _In_ INT bAnsi)
{
    // Tăng biến đếm luồng vào hàm hook
    InterlockedIncrement(&g_ActiveThreads);

    // Kiểm tra dk: Driver chưa ở trạng thái gỡ, lời gọi từ user, WM_SYSCOMMAND (SC_MINIMIZE) và cửa sổ thuộc notepad.exe
    if (InterlockedCompareExchange(&g_IsUnloading, 0, 0) == 0 &&
        ExGetPreviousMode() == UserMode &&
        Msg == WM_SYSCOMMAND_MSG &&
        (wParam & 0xFFF0) == SC_MINIMIZE_CMD &&
        IsProtectedNotepadWindow(hWnd))
    {
        DbgPrintEx(
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_INFO_LEVEL,
            "[Win11-Shadow] Chan SC_MINIMIZE cua notepad.exe (hWnd=%p)\n",
            hWnd
        );
        InterlockedDecrement(&g_ActiveThreads);
        return 0; // Từ chối thu nhỏ cửa sổ
    }

    // Nếu không thỏa mãn điều kiện thì gọi hàm gốc NtUserMessageCall
    LONG_PTR ret = 0;
    if (g_OriginalNtUserMessageCall != NULL) {
        ret = g_OriginalNtUserMessageCall(hWnd, Msg, wParam, lParam, ResultInfo, dwType, bAnsi);
    }

    InterlockedDecrement(&g_ActiveThreads);
    return ret;
}

// 9. Gỡ hook: attach Session Space -> khôi phục SSDT Shadow entry -> chờ thread thoát -> khôi phục Code Cave
VOID DriverUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);

    InterlockedExchange(&g_IsUnloading, 1); // Đánh dấu driver đang gỡ bỏ

    PEPROCESS guiProcess = FindGuiProcess();
	KAPC_STATE apcState; // Lưu trạng thái APC để attach vào tiến trình GUI
    BOOLEAN attached = FALSE;

    if (guiProcess != NULL) {
        KeStackAttachProcess(guiProcess, &apcState);
        attached = TRUE;
    }

    // 1. Khôi phục SSDT Shadow entry trước ngăn luồng mới vào Code Cave
    if (g_SsdtEntryPtr != NULL && g_OriginalSsdtEntry != 0) {
        WriteKernelMemoryMdl(
            g_SsdtEntryPtr,
            &g_OriginalSsdtEntry,
            sizeof(g_OriginalSsdtEntry)
        );
    }

    if (attached) {
        KeUnstackDetachProcess(&apcState);
    }

    // 2. Chờ các luồng đang xử lý bên trong HookedNtUserShowWindow thoát ra
    LARGE_INTEGER interval;
    interval.QuadPart = -10000LL * 25; // 25ms
    while (InterlockedCompareExchange(&g_ActiveThreads, 0, 0) > 0) {
        KeDelayExecutionThread(KernelMode, FALSE, &interval);
    }

    // 3. Chờ thêm 100ms 
    interval.QuadPart = -10000LL * 100;
    KeDelayExecutionThread(KernelMode, FALSE, &interval);

    // 4. Khôi phục lại byte 0xCC cho Code Cave trong Session Space
    if (g_CavePatched && g_CodeCaveAddr != NULL) {
        if (guiProcess != NULL) {
            KeStackAttachProcess(guiProcess, &apcState);
            WriteKernelMemoryMdl(
                g_CodeCaveAddr,
                g_OriginalCaveBytes,
                STUB_SIZE
            );
            KeUnstackDetachProcess(&apcState);
        }
    }
	// 5. Giải phóng tham chiếu tiến trình GUI
    if (guiProcess != NULL) {
        ObDereferenceObject(guiProcess);
    }
}

// 10. DriverEntry
NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);
    DriverObject->DriverUnload = DriverUnload;

    // Tìm KeServiceDescriptorTableShadow từ MSR IA32_LSTAR
    PKSERVICE_TABLE_DESCRIPTOR shadowTable = FindSsdtShadowFromLstar();
    if (shadowTable == NULL) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "[Win11-Shadow] Khong tim thay SSDT Shadow.\n");
        return STATUS_NOT_FOUND;
    }

    // Lấy SSN của NtUserMessageCall và NtUserQueryWindow từ win32u.dll
    ULONG ssnMessageCall = 0;
    ULONG ssnQueryWindow = 0;
    if (!GetWin32kSsn("NtUserMessageCall", &ssnMessageCall) ||
        !GetWin32kSsn("NtUserQueryWindow", &ssnQueryWindow))
    {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "[Win11-Shadow] Khong lay duoc SSN tu win32u.dll.\n");
        return STATUS_NOT_FOUND;
    }
	// Tính index trong mảng ServiceTableBase của SSDT Shadow
    ULONG idxMessageCall = ssnMessageCall - WIN32K_SSN_BASE;
    ULONG idxQueryWindow = ssnQueryWindow - WIN32K_SSN_BASE;

    // Attach vào tiến trình GUI (explorer.exe) để truy cập Session Space của win32k.sys (Shadow[1])
    PEPROCESS guiProcess = FindGuiProcess();
    if (guiProcess == NULL) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "[Win11-Shadow] Khong tim thay tien trinh GUI (explorer.exe).\n");
        return STATUS_NOT_FOUND;
    }

    KAPC_STATE apcState;
    KeStackAttachProcess(guiProcess, &apcState);

    NTSTATUS status = STATUS_SUCCESS;
    PKSERVICE_TABLE_DESCRIPTOR win32kTable = &shadowTable[1]; // Phần tử [1] là W32pServiceTable của win32k

    if (win32kTable->ServiceTableBase == NULL ||
        !MmIsAddressValid(win32kTable->ServiceTableBase) ||
        idxMessageCall >= win32kTable->NumberOfServices ||
        idxQueryWindow >= win32kTable->NumberOfServices)
    {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "[Win11-Shadow] W32pServiceTable hoac SSN khong hop le.\n");
        status = STATUS_NOT_FOUND;
        goto ExitAttach;
    }

    // Giải mã địa chỉ hàm gốc NtUserQueryWindow từ Shadow[1]
    LONG queryEntry = win32kTable->ServiceTableBase[idxQueryWindow];
    g_NtUserQueryWindow = (PFN_NT_USER_QUERY_WINDOW)((UCHAR*)win32kTable->ServiceTableBase + ((LONGLONG)queryEntry >> 4));

    // Lưu trữ con trỏ tới entry SSDT Shadow của NtUserMessageCall và giá trị gốc
    g_SsdtEntryPtr = &win32kTable->ServiceTableBase[idxMessageCall];
    g_OriginalSsdtEntry = *g_SsdtEntryPtr;

    // Lấy địa chỉ hàm gốc hiện tại từ entry SSDT Shadow (offset << 4 tính từ ServiceTableBase)
    LONGLONG origOffset = (LONGLONG)g_OriginalSsdtEntry >> 4;
    g_OriginalNtUserMessageCall = (PFN_NT_USER_MESSAGE_CALL)((UCHAR*)win32kTable->ServiceTableBase + origOffset);

    // Tìm Code Cave quanh W32pServiceTable
    g_CodeCaveAddr = FindCodeCaveNearSsdt(win32kTable->ServiceTableBase, STUB_SIZE);
    if (g_CodeCaveAddr == NULL) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "[Win11-Shadow] Khong tim thay Code Cave phu hop.\n");
        status = STATUS_NOT_FOUND;
        goto ExitAttach;
    }

    RtlCopyMemory(g_OriginalCaveBytes, g_CodeCaveAddr, STUB_SIZE); // Lưu byte gốc trong Code Cave

    // Stub nhảy 64-bit: mov rax, HookedNtUserMessageCall (48 B8 <8 bytes>) ; jmp rax (FF E0)
    UCHAR stub[STUB_SIZE] = {
        0x48, 0xB8,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xE0
    };
    ULONG_PTR hookAddr = (ULONG_PTR)HookedNtUserMessageCall;
    RtlCopyMemory(stub + 2, &hookAddr, sizeof(ULONG_PTR));

    // Ghi stub vào Code Cave
    status = WriteKernelMemoryMdl(g_CodeCaveAddr, stub, STUB_SIZE);
    if (!NT_SUCCESS(status)) {
        goto ExitAttach;
    }
    g_CavePatched = TRUE; // Đánh dấu Code Cave đã được ghi đè

    // Mã hóa offset 32-bit từ ServiceTableBase tới Code Cave và ghi vào SSDT Shadow entry
    LONG encodedStub = 0;
    if (!EncodeSsdtOffset(win32kTable->ServiceTableBase, (ULONG_PTR)g_CodeCaveAddr, g_OriginalSsdtEntry, &encodedStub)) {
        WriteKernelMemoryMdl(g_CodeCaveAddr, g_OriginalCaveBytes, STUB_SIZE);
        g_CavePatched = FALSE;
        status = STATUS_INVALID_ADDRESS;
        goto ExitAttach;
    }

    status = WriteKernelMemoryMdl(g_SsdtEntryPtr, &encodedStub, sizeof(encodedStub));
    if (!NT_SUCCESS(status)) {
        WriteKernelMemoryMdl(g_CodeCaveAddr, g_OriginalCaveBytes, STUB_SIZE);
        g_CavePatched = FALSE;
        goto ExitAttach;
    }

    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "[Win11-Shadow] Hook NtUserMessageCall (SSN=0x%X) cho notepad.exe\n",
        ssnMessageCall
    );

ExitAttach:
    KeUnstackDetachProcess(&apcState);
    ObDereferenceObject(guiProcess);
    return status;
}