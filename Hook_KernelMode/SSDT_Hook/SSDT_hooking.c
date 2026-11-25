#include <ntddk.h>
#include <ntimage.h>
#include <intrin.h>

#define MSR_IA32_LSTAR           0xC0000082 // MSR chứa địa chỉ của KiSystemCall64
#define PROCESS_TERMINATE_ACCESS 0x0001     // Quyền truy cập để gọi NtTerminateProcess
#define STUB_SIZE                12         // Kích thước stub nhảy 64-bit: mov rax, <addr> (10 bytes) + jmp rax (2 bytes)

// Cấu trúc quản lý bảng SSDT
typedef struct _KSERVICE_TABLE_DESCRIPTOR {
	LONG* ServiceTableBase; // Con trỏ tới mảng KiServiceTable chứa các entry SSDT (offset 32-bit)
	ULONG* ServiceCounterTableBase; 
	ULONG  NumberOfServices; // Số lượng syscall trong bảng
	UCHAR* ParamTableBase; // Mảng số lượng tham số của từng syscall
} KSERVICE_TABLE_DESCRIPTOR, * PKSERVICE_TABLE_DESCRIPTOR;

// Khai báo kiểu con trỏ hàm cho NtTerminateProcess
typedef NTSTATUS(NTAPI* PFN_NT_TERMINATE_PROCESS)(
    _In_opt_ HANDLE ProcessHandle,
    _In_ NTSTATUS ExitStatus
    );

NTKERNELAPI UCHAR* PsGetProcessImageFileName(_In_ PEPROCESS Process); // Lấy tên file thực thi của tiến trình

static LONG*                      g_SsdtEntryPtr = NULL; // Con trỏ tới entry của NtTerminateProcess trong SSDT
static LONG                       g_OriginalSsdtEntry = 0; // Giá trị entry gốc (offset 32-bit)
static PFN_NT_TERMINATE_PROCESS   g_OriginalNtTerminate = NULL; // Con trỏ tới hàm gốc NtTerminateProcess

static UCHAR*                     g_CodeCaveAddr = NULL; // Địa chỉ của vùng nhớ cave để lưu mã hook
static UCHAR                      g_OriginalCaveBytes[STUB_SIZE] = { 0 }; // Bytes gốc trong vùng nhớ cave
static BOOLEAN                    g_CavePatched = FALSE; // Cờ đánh dấu xem cave được sửa chưa

static volatile LONG              g_ActiveThreads = 0; // Số lượng luồng đang thực thi trong HookedNtTerminateProcess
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
	MmBuildMdlForNonPagedPool(mdl); // Xây dựng MDL cho vùng nhớ non-paged 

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

// 3. Tìm KeServiceDescriptorTable từ MSR IA32_LSTAR (KiSystemCall64)
static PKSERVICE_TABLE_DESCRIPTOR FindSsdtFromLstar(VOID)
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
			// Lấy disp32 của lệnh LEA đầu tiên (KeServiceDescriptorTable)
            LONG disp = *(const LONG*)(scanBase + i + 3);
			// Tính địa chỉ của KeServiceDescriptorTable: (current + 7 + disp32)
            ULONG_PTR candidateAddr = (ULONG_PTR)(scanBase + i + 7) + (LONGLONG)disp;

            if (MmIsAddressValid((PVOID)candidateAddr) &&
                MmIsAddressValid((PVOID)(candidateAddr + sizeof(KSERVICE_TABLE_DESCRIPTOR) - 1)))
            {
				PKSERVICE_TABLE_DESCRIPTOR desc = (PKSERVICE_TABLE_DESCRIPTOR)candidateAddr; // Ép kiểu sang con trỏ KSERVICE_TABLE_DESCRIPTOR
                if (desc->ServiceTableBase != NULL && MmIsAddressValid(desc->ServiceTableBase)) {
                    return desc;
                }
            }
        }
    }
    return NULL;
}

// 4. Tra cứu SSN của NtTerminateProcess bằng cách đọc file ntdll.dll 
static BOOLEAN GetNtTerminateProcessSsn(_Out_ PULONG OutSsn)
{
    if (OutSsn == NULL) {
        return FALSE;
    }
	// Mở file ntdll.dll từ thư mục System32 để đọc header PE và tra cứu export table
    UNICODE_STRING filePath;
    RtlInitUnicodeString(&filePath, L"\\SystemRoot\\System32\\ntdll.dll"); 

	// Khởi tạo OBJECT_ATTRIBUTES để mở file ntdll.dll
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
	// Mở file ntdll.dll với quyền đọc dữ liệu và đồng bộ hóa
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

    // Ánh xạ ntdll.dll dưới dạng section vào không gian địa chỉ của tiến trình hiện tại để tra RVA của NtTerminateProcess
	// Tạo section từ file ntdll.dll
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
		&baseView, // Con trỏ tới base address của ntdll.dll trong tiến trình hiện tại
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
        // Đọc header PE của ntdll.dll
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
							// Tìm tên hàm "NtTerminateProcess"
                            if (strcmp(funcName, "NtTerminateProcess") == 0) {
                                USHORT ord = ordinals[i];
								ULONG fnRva = funcRvas[ord]; // RVA của hàm NtTerminateProcess
                                if (fnRva < viewSize - 16) {
									const UCHAR* stub = base + fnRva; // Con trỏ tới stub của hàm NtTerminateProcess
                                    // Tìm opcode B8 <imm32> (mov eax, SSN) trong 12 byte đầu
                                    for (ULONG k = 0; k < 12; k++) {
                                        if (stub[k] == 0xB8) {
											ULONG ssn = *(const ULONG*)(stub + k + 1); // Lấy SSN từ imm32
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

// 6. Kiểm tra handle trỏ tới proc mục tiêu (và không phải tự tắt)
static BOOLEAN IsProtectedNotepadHandle(_In_opt_ HANDLE ProcessHandle)
{
    // Bỏ qua nếu process tự đóng (NULL hoặc pseudo-handle -1)
    if (ProcessHandle == NULL || ProcessHandle == NtCurrentProcess()) {
        return FALSE;
    }

	// Tham chiếu object PEPROCESS từ handle ProcessHandle với quyền PROCESS_TERMINATE_ACCESS
    PEPROCESS targetProcess = NULL;
    NTSTATUS status = ObReferenceObjectByHandle(
        ProcessHandle, 
		PROCESS_TERMINATE_ACCESS, // Quyền truy cập để gọi NtTerminateProcess
        *PsProcessType, 
        ExGetPreviousMode(), 
		(PVOID*)&targetProcess, // Nhận con trỏ PEPROCESS
        NULL
    );

    if (!NT_SUCCESS(status) || targetProcess == NULL) {
        return FALSE;
    }

    BOOLEAN match = FALSE;
	// Kiểm tra tên tiến trình có phải là "notepad.exe" hay không
    if (targetProcess != PsGetCurrentProcess()) {
        const char* imgName = (const char*)PsGetProcessImageFileName(targetProcess);
        if (imgName != NULL && _stricmp(imgName, "notepad.exe") == 0) {
            match = TRUE;
        }
    }
	// Giải phóng tham chiếu object PEPROCESS
    ObDereferenceObject(targetProcess);
    return match;
}

// 7. Hàm Hook chặn NtTerminateProcess
NTSTATUS NTAPI HookedNtTerminateProcess(
    _In_opt_ HANDLE ProcessHandle,
    _In_ NTSTATUS ExitStatus)
{
    // Tăng biến đếm luồng vào hàm hook
    InterlockedIncrement(&g_ActiveThreads); 

    // Kiểm tra dk: Driver chưa ở trạng thái gỡ, lời gọi từ user, kiểm tra handle
    if (InterlockedCompareExchange(&g_IsUnloading, 0, 0) == 0 &&
        ExGetPreviousMode() == UserMode &&
        IsProtectedNotepadHandle(ProcessHandle))
    {
        InterlockedDecrement(&g_ActiveThreads);
        return STATUS_ACCESS_DENIED;
    }
    // Nếu không thỏa mãn điều kiện thì terminate
    PFN_NT_TERMINATE_PROCESS origFn = g_OriginalNtTerminate;
    InterlockedDecrement(&g_ActiveThreads);

    if (origFn != NULL) {
        return origFn(ProcessHandle, ExitStatus);
    }

    return STATUS_SUCCESS;
}

// 8. Gỡ hook: khôi phục SSDT entry -> chờ thread thoát -> khôi phục Code Cave
VOID DriverUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);

	InterlockedExchange(&g_IsUnloading, 1); // Đánh dấu driver đang gỡ bỏ

    // 1. Khôi phục SSDT entry trước ngăn luồng mới vào Code Cave
    if (g_SsdtEntryPtr != NULL && g_OriginalSsdtEntry != 0) {
        WriteKernelMemoryMdl(
            g_SsdtEntryPtr,
            &g_OriginalSsdtEntry,
            sizeof(g_OriginalSsdtEntry)
        );
    }

    // 2. Chờ các luồng đang xử lý bên trong HookedNtTerminateProcess thoát ra
    LARGE_INTEGER interval;
    interval.QuadPart = -10000LL * 25; // 25ms
    while (InterlockedCompareExchange(&g_ActiveThreads, 0, 0) > 0) {
        KeDelayExecutionThread(KernelMode, FALSE, &interval); 
    }

    // 3. Chờ thêm 100ms 
    interval.QuadPart = -10000LL * 100;
    KeDelayExecutionThread(KernelMode, FALSE, &interval);

    // 4. Khôi phục lại byte 0xCC cho Code Cave 
    if (g_CavePatched && g_CodeCaveAddr != NULL) {
        WriteKernelMemoryMdl(
            g_CodeCaveAddr,
            g_OriginalCaveBytes,
            STUB_SIZE
        );
    }
}

// 9. DriverEntry
NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);
    DriverObject->DriverUnload = DriverUnload;

	// Tìm KSERVICE_TABLE_DESCRIPTOR từ MSR IA32_LSTAR
    PKSERVICE_TABLE_DESCRIPTOR ssdtBase = FindSsdtFromLstar();
    if (ssdtBase == NULL || ssdtBase->ServiceTableBase == NULL) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "[Win11-SSDT] Khong tim thay SSDT.\n");
        return STATUS_NOT_FOUND;
    }

	// Lấy SSN của NtTerminateProcess từ ntdll.dll
    ULONG ssn = 0;
    if (!GetNtTerminateProcessSsn(&ssn) || ssn >= ssdtBase->NumberOfServices) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "[Win11-SSDT] Khong lay duoc SSN hop le.\n");
        return STATUS_NOT_FOUND;
    }

	// Lưu trữ con trỏ tới entry SSDT và giá trị gốc
    g_SsdtEntryPtr = &ssdtBase->ServiceTableBase[ssn];
    g_OriginalSsdtEntry = *g_SsdtEntryPtr;

    // Lấy địa chỉ hàm gốc hiện tại từ entry SSDT (offset << 4 tính từ ServiceTableBase)
    LONGLONG origOffset = (LONGLONG)g_OriginalSsdtEntry >> 4;
    g_OriginalNtTerminate = (PFN_NT_TERMINATE_PROCESS)((UCHAR*)ssdtBase->ServiceTableBase + origOffset);

    // Tìm Code Cave nằm trong cửa sổ địa chỉ quanh ServiceTableBase
    g_CodeCaveAddr = FindCodeCaveNearSsdt(ssdtBase->ServiceTableBase, STUB_SIZE);
    if (g_CodeCaveAddr == NULL) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "[Win11-SSDT] Khong tim thay Code Cave phu hop.\n");
        return STATUS_NOT_FOUND;
    }

	RtlCopyMemory(g_OriginalCaveBytes, g_CodeCaveAddr, STUB_SIZE); // Lưu byte gốc trong Code Cave

    // Stub nhảy 64-bit: mov rax, HookedNtTerminateProcess (48 B8 <8 bytes>) ; jmp rax (FF E0)
    UCHAR stub[STUB_SIZE] = {
        0x48, 0xB8,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xE0
    };
    ULONG_PTR hookAddr = (ULONG_PTR)HookedNtTerminateProcess;
    RtlCopyMemory(stub + 2, &hookAddr, sizeof(ULONG_PTR));

	// Ghi stub vào Code Cave
    NTSTATUS status = WriteKernelMemoryMdl(g_CodeCaveAddr, stub, STUB_SIZE);
    if (!NT_SUCCESS(status)) {
        return status;
    }
	g_CavePatched = TRUE; // Đánh dấu Code Cave đã được ghi đè

	// Mã hóa offset 32-bit từ ServiceTableBase tới Code Cave và ghi vào SSDT entry
    LONG encodedStub = 0;
    if (!EncodeSsdtOffset(ssdtBase->ServiceTableBase, (ULONG_PTR)g_CodeCaveAddr, g_OriginalSsdtEntry, &encodedStub)) {
        WriteKernelMemoryMdl(g_CodeCaveAddr, g_OriginalCaveBytes, STUB_SIZE);
        g_CavePatched = FALSE;
        return STATUS_INVALID_ADDRESS;
    }

    status = WriteKernelMemoryMdl(g_SsdtEntryPtr, &encodedStub, sizeof(encodedStub));
    if (!NT_SUCCESS(status)) {
        WriteKernelMemoryMdl(g_CodeCaveAddr, g_OriginalCaveBytes, STUB_SIZE);
        g_CavePatched = FALSE;
        return status;
    }

    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "[Win11-SSDT] Hook NtTerminateProcess (SSN=0x%X) cho notepad.exe\n",
        ssn
    );
    return STATUS_SUCCESS;
}