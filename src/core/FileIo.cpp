#include "core/FileIo.h"

#include "core/Cng.h"
#include "core/Errors.h"

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <cstring>
#include <memory>
#include <vector>

namespace fenc {

namespace {

// MinGW 头文件以错误的版本条件隐藏了这两个值（Windows 10 1607 起可用，见 FILE_INFO_BY_HANDLE_CLASS 文档）
constexpr auto kFileDispositionInfoEx = FILE_INFO_BY_HANDLE_CLASS(21);
constexpr auto kFileRenameInfoEx = FILE_INFO_BY_HANDLE_CLASS(22);

struct HandleCloser {
    void operator()(void* h) const
    {
        if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
};
using UniqueHandle = std::unique_ptr<void, HandleCloser>;

FileIdentity identityOf(HANDLE h)
{
    FileIdentity id;
    FILE_ID_INFO info;
    if (GetFileInformationByHandleEx(h, FileIdInfo, &info, sizeof info)) {
        id.volume = info.VolumeSerialNumber;
        std::memcpy(id.id, info.FileId.Identifier, 16);
        return id;
    }
    BY_HANDLE_FILE_INFORMATION bh;
    if (!GetFileInformationByHandle(h, &bh)) fail(ErrorCode::InputOpenFailed, "无法读取文件标识");
    id.volume = bh.dwVolumeSerialNumber;
    uint64_t idx = (uint64_t(bh.nFileIndexHigh) << 32) | bh.nFileIndexLow;
    std::memcpy(id.id, &idx, 8);
    return id;
}

FileState stateOf(HANDLE h)
{
    FileState s;
    s.identity = identityOf(h);
    FILE_BASIC_INFO basic;
    FILE_STANDARD_INFO std_;
    if (!GetFileInformationByHandleEx(h, FileBasicInfo, &basic, sizeof basic) ||
        !GetFileInformationByHandleEx(h, FileStandardInfo, &std_, sizeof std_))
        fail(ErrorCode::InputOpenFailed, "无法读取文件属性");
    s.size = uint64_t(std_.EndOfFile.QuadPart);
    s.lastWrite = basic.LastWriteTime.QuadPart;
    s.change = basic.ChangeTime.QuadPart;
    s.directory = std_.Directory != 0;
    return s;
}

std::wstring currentUserSidString()
{
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok))
        fail(ErrorCode::OutputWriteFailed, "无法读取当前用户");
    UniqueHandle guard(tok);
    DWORD len = 0;
    GetTokenInformation(tok, TokenUser, nullptr, 0, &len);
    std::vector<uint8_t> buf(len);
    if (!GetTokenInformation(tok, TokenUser, buf.data(), len, &len))
        fail(ErrorCode::OutputWriteFailed, "无法读取当前用户");
    LPWSTR str = nullptr;
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buf.data())->User.Sid, &str))
        fail(ErrorCode::OutputWriteFailed, "无法读取当前用户");
    std::wstring s(str);
    LocalFree(str);
    return s;
}

bool setDeleteOnClose(HANDLE h, bool del)
{
    FILE_DISPOSITION_INFO_EX info{};
    info.Flags = FILE_DISPOSITION_FLAG_ON_CLOSE |
                 (del ? FILE_DISPOSITION_FLAG_DELETE : FILE_DISPOSITION_FLAG_DO_NOT_DELETE);
    return SetFileInformationByHandle(h, kFileDispositionInfoEx, &info, sizeof info) != 0;
}

} // namespace

bool FileIdentity::operator==(const FileIdentity& o) const
{
    return volume == o.volume && std::memcmp(id, o.id, 16) == 0;
}

bool FileState::sameContentStamp(const FileState& o) const
{
    return identity == o.identity && size == o.size && lastWrite == o.lastWrite &&
           change == o.change;
}

std::optional<FileState> queryFileState(const std::wstring& path)
{
    HANDLE h = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) return std::nullopt;
        failWin32Output(e, path);
    }
    UniqueHandle guard(h);
    return stateOf(h);
}

std::wstring absolutePath(const std::wstring& path)
{
    DWORD n = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    if (!n) fail(ErrorCode::InvalidArgument, "路径无效");
    std::wstring out(n, L'\0');
    n = GetFullPathNameW(path.c_str(), n, out.data(), nullptr);
    out.resize(n);
    return out;
}

std::wstring parentDirectory(const std::wstring& absPath)
{
    size_t pos = absPath.find_last_of(L"\\/");
    if (pos == std::wstring::npos) fail(ErrorCode::InvalidArgument, "路径无效");
    std::wstring dir = absPath.substr(0, pos);
    if (dir.size() == 2 && dir[1] == L':') dir.push_back(L'\\');
    return dir;
}

// ---------------------------------------------------------------- InputFile

InputFile::InputFile(const std::wstring& path) : path_(absolutePath(path))
{
    DWORD attrs = GetFileAttributesW(path_.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY))
        fail(ErrorCode::InvalidArgument, "输入是文件夹：" + toUtf8(path_));

    HANDLE h = CreateFileW(path_.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    locked_ = h != INVALID_HANDLE_VALUE;
    if (!locked_ && GetLastError() == ERROR_SHARING_VIOLATION) {
        // 其他程序已以写方式打开：无法锁定，改为在结束时检测变化
        h = CreateFileW(path_.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                        OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    }
    if (h == INVALID_HANDLE_VALUE) failWin32Input(GetLastError(), path_);
    h_ = h;
    state_ = stateOf(h);
}

InputFile::~InputFile()
{
    if (h_) CloseHandle(h_);
}

size_t InputFile::read(uint8_t* buf, size_t n)
{
    DWORD got = 0;
    if (!ReadFile(h_, buf, DWORD(n), &got, nullptr)) {
        DWORD e = GetLastError();
        if (e == ERROR_LOCK_VIOLATION) fail(ErrorCode::InputBusy, toUtf8(path_));
        fail(ErrorCode::InputOpenFailed, "读取失败，错误码 " + std::to_string(e));
    }
    return got;
}

bool InputFile::readExact(uint8_t* buf, size_t n)
{
    size_t done = 0;
    while (done < n) {
        size_t got = read(buf + done, n - done);
        if (got == 0) return false;
        done += got;
    }
    return true;
}

void InputFile::verifyUnchanged() const
{
    FileState now = stateOf(h_);
    if (!now.sameContentStamp(state_)) fail(ErrorCode::InputChanged);
}

// ------------------------------------------------------------- AtomicOutput

AtomicOutput::AtomicOutput(const std::wstring& target, bool overwrite, const FileIdentity& input,
                           uint64_t expectedSize)
    : target_(absolutePath(target)), input_(input)
{
    if (auto st = queryFileState(target_)) {
        if (st->directory) fail(ErrorCode::InvalidArgument, "输出路径是文件夹");
        if (st->identity == input_) fail(ErrorCode::SameFile);
        if (!overwrite) fail(ErrorCode::TargetExists, toUtf8(target_));
        expectedTarget_ = st;
    }

    const std::wstring dir = parentDirectory(target_);
    DWORD dattrs = GetFileAttributesW(dir.c_str());
    if (dattrs == INVALID_FILE_ATTRIBUTES || !(dattrs & FILE_ATTRIBUTE_DIRECTORY))
        fail(ErrorCode::OutputWriteFailed, "目标目录不存在：" + toUtf8(dir));

    // 受保护的 DACL：只授予当前用户完全控制，不继承父目录权限
    const std::wstring sddl = L"D:P(A;;FA;;;" + currentUserSidString() + L")";
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd,
                                                              nullptr))
        fail(ErrorCode::OutputWriteFailed, "无法创建临时文件权限");
    SECURITY_ATTRIBUTES sa{sizeof sa, sd, FALSE};

    HANDLE h = INVALID_HANDLE_VALUE;
    DWORD err = 0;
    for (int attempt = 0; attempt < 8 && h == INVALID_HANDLE_VALUE; ++attempt) {
        uint8_t rnd[8];
        randomBytes(rnd, sizeof rnd);
        temp_ = dir;
        if (temp_.back() != L'\\') temp_.push_back(L'\\');
        temp_ += kTempPrefix + fromUtf8(toHex(rnd, sizeof rnd)) + L".tmp";
        h = CreateFileW(temp_.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE, 0, &sa, CREATE_NEW,
                        FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, nullptr);
        err = GetLastError();
        if (h == INVALID_HANDLE_VALUE && err != ERROR_FILE_EXISTS) break;
    }
    LocalFree(sd);
    if (h == INVALID_HANDLE_VALUE) {
        temp_.clear();
        failWin32Output(err, dir);
    }
    h_ = h;

    // 进程意外退出时由系统删除临时文件；不支持的文件系统上退回显式删除
    deleteOnClose_ = setDeleteOnClose(h, true);

    // 预分配空间以便尽早发现磁盘空间不足
    FILE_ALLOCATION_INFO alloc;
    alloc.AllocationSize.QuadPart = LONGLONG(expectedSize);
    if (expectedSize && !SetFileInformationByHandle(h, FileAllocationInfo, &alloc, sizeof alloc)) {
        DWORD e = GetLastError();
        if (e == ERROR_DISK_FULL || e == ERROR_HANDLE_DISK_FULL) {
            abort();
            fail(ErrorCode::DiskFull);
        }
    }
}

AtomicOutput::~AtomicOutput() { abort(); }

void AtomicOutput::write(const uint8_t* p, size_t n)
{
    while (n) {
        DWORD chunk = DWORD(n > (1u << 30) ? (1u << 30) : n);
        DWORD wrote = 0;
        if (!WriteFile(h_, p, chunk, &wrote, nullptr)) {
            DWORD e = GetLastError();
            abort();
            failWin32Output(e, target_);
        }
        p += wrote;
        n -= wrote;
    }
}

void AtomicOutput::renameTo(bool replace)
{
    const size_t nameBytes = target_.size() * sizeof(wchar_t);
    std::vector<uint8_t> buf(sizeof(FILE_RENAME_INFO) + nameBytes + sizeof(wchar_t), 0);
    auto* info = reinterpret_cast<FILE_RENAME_INFO*>(buf.data());
    info->Flags = FILE_RENAME_FLAG_POSIX_SEMANTICS | (replace ? FILE_RENAME_FLAG_REPLACE_IF_EXISTS : 0);
    info->RootDirectory = nullptr;
    info->FileNameLength = DWORD(nameBytes);
    std::memcpy(info->FileName, target_.c_str(), nameBytes);

    if (SetFileInformationByHandle(h_, kFileRenameInfoEx, info, DWORD(buf.size()))) return;
    DWORD e = GetLastError();
    if (e == ERROR_INVALID_PARAMETER || e == ERROR_NOT_SUPPORTED ||
        e == ERROR_INVALID_FUNCTION) {
        // 旧文件系统不支持 FileRenameInfoEx，退回经典重命名
        info->Flags = 0;
        info->ReplaceIfExists = replace ? TRUE : FALSE;
        if (SetFileInformationByHandle(h_, FileRenameInfo, info, DWORD(buf.size()))) return;
        e = GetLastError();
    }
    if (e == ERROR_ALREADY_EXISTS || e == ERROR_FILE_EXISTS)
        fail(ErrorCode::TargetExists, "目标在处理期间被其他程序创建：" + toUtf8(target_));
    failWin32Output(e, target_);
}

void AtomicOutput::commit()
{
    if (!h_ || committed_) fail(ErrorCode::OutputWriteFailed, "输出已关闭");
    try {
        if (!FlushFileBuffers(h_)) failWin32Output(GetLastError(), target_);

        // 内容已完整且通过认证：恢复为继承目标目录的权限，与新建文件一致
        ACL emptyAcl;
        if (InitializeAcl(&emptyAcl, sizeof emptyAcl, ACL_REVISION))
            SetNamedSecurityInfoW(const_cast<LPWSTR>(temp_.c_str()), SE_FILE_OBJECT,
                                  DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                                  nullptr, nullptr, &emptyAcl, nullptr);

        if (deleteOnClose_ && !setDeleteOnClose(h_, false))
            fail(ErrorCode::OutputWriteFailed, "无法保留输出文件");
        deleteOnClose_ = false;

        if (!expectedTarget_) {
            // 新建：不替换。若目标在此期间被他人创建，重命名失败并保留对方的文件
            renameTo(false);
        } else {
            // 替换：先以拒绝写入的方式打开目标，确认它仍是用户确认替换时的那个文件
            HANDLE t = CreateFileW(target_.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                   nullptr, OPEN_EXISTING, 0, nullptr);
            if (t == INVALID_HANDLE_VALUE) {
                DWORD e = GetLastError();
                if (e == ERROR_FILE_NOT_FOUND) {
                    renameTo(false);
                } else if (e == ERROR_SHARING_VIOLATION) {
                    fail(ErrorCode::TargetChanged, "目标正被其他程序使用");
                } else {
                    failWin32Output(e, target_);
                }
            } else {
                UniqueHandle guard(t);
                FileState now = stateOf(t);
                if (now.identity == input_) fail(ErrorCode::SameFile);
                if (!now.sameContentStamp(*expectedTarget_)) fail(ErrorCode::TargetChanged);
                renameTo(true);
            }
        }
    } catch (...) {
        abort();
        throw;
    }
    committed_ = true;
    CloseHandle(h_);
    h_ = nullptr;
}

void AtomicOutput::abort() noexcept
{
    if (!h_) return;
    if (!committed_) {
        // 截断后删除，尽量不在磁盘上留下明文
        FILE_END_OF_FILE_INFO eof{};
        SetFileInformationByHandle(h_, FileEndOfFileInfo, &eof, sizeof eof);
        FILE_DISPOSITION_INFO del{TRUE};
        if (!SetFileInformationByHandle(h_, FileDispositionInfo, &del, sizeof del))
            setDeleteOnClose(h_, true);
    }
    CloseHandle(h_);
    h_ = nullptr;
}

} // namespace fenc
