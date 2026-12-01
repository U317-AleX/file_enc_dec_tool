#pragma once

#include <cstdint>
#include <optional>
#include <string>

namespace fenc {

// 卷序列号 + 128 位文件 ID。硬链接、短文件名、大小写不同或经符号链接访问的同一文件具有相同标识。
struct FileIdentity {
    uint64_t volume = 0;
    uint8_t id[16] = {};
    bool operator==(const FileIdentity& o) const;
    bool operator!=(const FileIdentity& o) const { return !(*this == o); }
};

struct FileState {
    FileIdentity identity;
    uint64_t size = 0;
    int64_t lastWrite = 0;
    int64_t change = 0;
    bool directory = false;
    bool sameContentStamp(const FileState& o) const;
};

// 路径不存在时返回空。
std::optional<FileState> queryFileState(const std::wstring& path);

std::wstring absolutePath(const std::wstring& path);
std::wstring parentDirectory(const std::wstring& absPath);

// 只读打开输入文件。优先拒绝其他进程写入（锁定），若文件已被其他程序以写方式打开则退而检测变化。
class InputFile {
public:
    explicit InputFile(const std::wstring& path);
    ~InputFile();
    InputFile(const InputFile&) = delete;
    InputFile& operator=(const InputFile&) = delete;

    uint64_t size() const { return state_.size; }
    const FileIdentity& identity() const { return state_.identity; }
    bool locked() const { return locked_; }
    const std::wstring& path() const { return path_; }

    // 读取至多 n 字节，返回实际字节数；0 表示文件结束。
    size_t read(uint8_t* buf, size_t n);
    // 恰好读取 n 字节，不足时返回 false。
    bool readExact(uint8_t* buf, size_t n);
    // 对比打开时的长度和修改时间，变化时抛出 InputChanged。
    void verifyUnchanged() const;

private:
    void* h_ = nullptr;
    std::wstring path_;
    FileState state_;
    bool locked_ = false;
};

// 目标目录中的临时文件（仅当前用户可读写），全部成功后原子提交到目标路径。
// 未提交即析构或调用 abort() 时删除临时文件，原有目标保持不变。
class AtomicOutput {
public:
    // overwrite=false 时目标已存在则抛出 TargetExists；
    // overwrite=true 时记录目标当前状态，提交时若目标被他人修改则抛出 TargetChanged。
    AtomicOutput(const std::wstring& target, bool overwrite, const FileIdentity& input,
                 uint64_t expectedSize);
    ~AtomicOutput();
    AtomicOutput(const AtomicOutput&) = delete;
    AtomicOutput& operator=(const AtomicOutput&) = delete;

    void write(const uint8_t* p, size_t n);
    void commit();
    void abort() noexcept;

    const std::wstring& targetPath() const { return target_; }
    const std::wstring& tempPath() const { return temp_; }

private:
    void renameTo(bool replace);

    void* h_ = nullptr;
    std::wstring target_;
    std::wstring temp_;
    FileIdentity input_;
    std::optional<FileState> expectedTarget_;
    bool deleteOnClose_ = false;
    bool committed_ = false;
};

// 临时文件名前缀，测试用来确认没有残留。
constexpr const wchar_t* kTempPrefix = L"~fenc-";

} // namespace fenc
