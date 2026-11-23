#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <tlhelp32.h>
#include <iostream>
#include <string>

#pragma comment(lib, "Advapi32.lib")

// Tìm PID đầu tiên của tiến trình theo tên 
DWORD FindProcessIdByName(const wchar_t* processName)
{
    // Chụp snapshot tiến trình
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) {
        return 0;
    }

    PROCESSENTRY32W pe{}; // Khởi tạo struct chứa thông tin proc
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;

    if (Process32FirstW(hSnap, &pe)) {
        do {
            // So sánh chuỗi không phân biệt hoa/thường
            if (_wcsicmp(pe.szExeFile, processName) == 0) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(hSnap, &pe));
    }

    CloseHandle(hSnap);
    return pid;
}

// Kiểm tra DLL trong danh sách module của tiến trình
bool IsModuleLoadedInProcess(DWORD pid, const wchar_t* dllFileName)
{
    // Chụp snapshot module
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (hSnap == INVALID_HANDLE_VALUE) {
        return false;
    }

    MODULEENTRY32W me{}; // Khởi tạo struct chứa thông tin module
    me.dwSize = sizeof(me);
    bool found = false;

    if (Module32FirstW(hSnap, &me)) {
        do {
            if (_wcsicmp(me.szModule, dllFileName) == 0) {
                found = true;
                break;
            }
        } while (Module32NextW(hSnap, &me));
    }

    CloseHandle(hSnap);
    return found;
}

// Lấy đường dẫn tới HookPayload.dll cùng thư mục với Injector.exe
std::wstring GetPayloadDllPath()
{
    // Lấy đường dẫn tiến trình đang chạy (Injector.exe)
    wchar_t exePath[MAX_PATH] = { 0 };
    DWORD len = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return L"";
    }

    std::wstring path(exePath, len);
    size_t pos = path.find_last_of(L"\\/"); // Lấy vị trí dấu / cuối
    if (pos == std::wstring::npos) {
        return L"HookPayload.dll";
    }
    // Ghép tên dll nạp vào đường dẫn
    return path.substr(0, pos + 1) + L"HookPayload.dll";
}

// Cấp quyền đọc + thực thi cho ALL APPLICATION PACKAGES (với mã: S-1-15-2-1) đối với file DLL 
void GrantAppContainerReadExecute(const std::wstring& filePath)
{
    PSID appPkgSid = nullptr;
    // Chuyển chuỗi sang cấu trúc nhị phân Sid
    if (!ConvertStringSidToSidW(L"S-1-15-2-1", &appPkgSid)) {
        return;
    }

    // Lấy danh sách quyền hiện tại
    PACL oldDacl = nullptr; // Con trỏ tới ds quyền trong pSD
    PSECURITY_DESCRIPTOR pSD = nullptr; // Vùng nhớ chứa cấu trúc mô tả bảo mật
    if (GetNamedSecurityInfoW(filePath.c_str(), SE_FILE_OBJECT,
                              DACL_SECURITY_INFORMATION,
                              nullptr, nullptr, &oldDacl, nullptr, &pSD) == ERROR_SUCCESS) {
        EXPLICIT_ACCESSW ea{}; 
        ea.grfAccessPermissions = GENERIC_READ | GENERIC_EXECUTE; // Cấp quyền đọc + thực thi
		ea.grfAccessMode = GRANT_ACCESS;  // Thêm quyền mới 
        ea.grfInheritance = NO_INHERITANCE; 
		ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP; 
		ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(appPkgSid); // Gán SID của ALL APPLICATION PACKAGES

        PACL newDacl = nullptr;

        // Thêm quy tắc mới ea vào các mục quyền trong oldDacl
        if (SetEntriesInAclW(1, &ea, oldDacl, &newDacl) == ERROR_SUCCESS) {
            SetNamedSecurityInfoW(const_cast<LPWSTR>(filePath.c_str()), SE_FILE_OBJECT,
                                  DACL_SECURITY_INFORMATION,
                                  nullptr, nullptr, newDacl, nullptr); // Ghi đè newDacl
            LocalFree(newDacl);
        }
        LocalFree(pSD);
    }
    LocalFree(appPkgSid);
}

// Thực hiện DLL Injection bằng VirtualAllocEx + WriteProcessMemory + CreateRemoteThread(LoadLibraryW)
bool InjectDLL(DWORD pid, const std::wstring& dllPath)
{
	// Mở tiến trình đích với quyền cần thiết
    HANDLE hProcess = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | 
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ, 
        FALSE,
        pid
    );
    if (!hProcess) {
        std::wcerr << L"OpenProcess that bai! Ma loi: " << GetLastError() << L'\n';
        return false;
    }

	// Cấp phát bộ nhớ trong tiến trình đích để lưu đường dẫn DLL
    const size_t pathSize = (dllPath.size() + 1) * sizeof(wchar_t);
    LPVOID remoteMem = VirtualAllocEx(hProcess, nullptr, pathSize,
                                      MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteMem) {
        std::wcerr << L"VirtualAllocEx that bai! Ma loi: " << GetLastError() << L'\n';
        CloseHandle(hProcess);
        return false;
    }
	// Ghi đường dẫn DLL vào bộ nhớ đã cấp phát trong tiến trình đích
    if (!WriteProcessMemory(hProcess, remoteMem, dllPath.c_str(), pathSize, nullptr)) {
        std::wcerr << L"WriteProcessMemory that bai! Ma loi: " << GetLastError() << L'\n';
        VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return false;
    }

	// Lấy địa chỉ hàm LoadLibraryW từ kernel32.dll
    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    LPVOID pLoadLibraryW = hKernel32
        ? reinterpret_cast<LPVOID>(GetProcAddress(hKernel32, "LoadLibraryW"))
        : nullptr;
    if (!pLoadLibraryW) {
        std::wcerr << L"Khong lay duoc dia chi LoadLibraryW!\n";
        VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return false;
    }

	// Tạo thread trong tiến trình đích để gọi LoadLibraryW với đường dẫn DLL
    HANDLE hThread = CreateRemoteThread(
        hProcess,
		nullptr, // lpThreadAttributes
		0, // dwStackSize
		reinterpret_cast<LPTHREAD_START_ROUTINE>(pLoadLibraryW), // lpStartAddress
		remoteMem, // lpParameter: địa chỉ đường dẫn DLL trong tiến trình đích
		0, // dwCreationFlags
		nullptr // lpThreadId
    );
    if (!hThread) {
        std::wcerr << L"CreateRemoteThread that bai! Ma loi: " << GetLastError() << L'\n';
        VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return false;
    }

	// Chờ thread hoàn tất (tối đa 5 giây)
    WaitForSingleObject(hThread, 5000);

    // Dọn bộ nhớ đường dẫn trong tiến trình đích
    VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
    CloseHandle(hThread);
    CloseHandle(hProcess);

	// Kiểm tra xem DLL được nạp thành công
    return IsModuleLoadedInProcess(pid, L"HookPayload.dll");
}

// Entry point của injector
int wmain(int argc, wchar_t* argv[])
{
	// Lấy tên tiến trình mục tiêu từ tham số, mặc định notepad.exe
    const wchar_t* targetProcName = (argc >= 2) ? argv[1] : L"notepad.exe";

	// Lấy đường dẫn tới HookPayload.dll cùng thư mục với Injector.exe
    std::wstring dllPath = GetPayloadDllPath();
    if (dllPath.empty() || GetFileAttributesW(dllPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        std::wcerr << L"Khong tim thay HookPayload.dll tai: " << dllPath << L'\n';
        return 1;
    }

	// Cấp quyền đọc + thực thi cho ALL APPLICATION PACKAGES để tiến trình có thể load DLL
    GrantAppContainerReadExecute(dllPath);

	// Tìm PID của tiến trình mục tiêu
    DWORD pid = FindProcessIdByName(targetProcName);

    if (pid == 0) {
        std::wcerr << L"Khong tim thay tien trinh " << targetProcName << L"!\n";
        std::wcin.get();
        return 1;
    }

	// Kiểm tra xem DLL được nạp, nếu chưa thì inject
    if (IsModuleLoadedInProcess(pid, L"HookPayload.dll")) {
        std::wcout << L"[!] HookPayload.dll da duoc nap vao tien trinh nay truoc do.\n";
    } else {
        if (!InjectDLL(pid, dllPath)) {
            std::wcerr << L"Inject that bai! (Kiem tra bitness x64/Win32 hoac quyen Admin)\n";
            std::wcin.get();
            return 1;
        }
    }

    wchar_t tempPath[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tempPath);

    return 0;
}
