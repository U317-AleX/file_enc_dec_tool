#pragma once

#include <stdexcept>
#include <string>

namespace fenc {

// 面向用户的错误分类。界面根据分类给出可操作的提示，消息中不得包含口令、私钥或文件密钥。
enum class ErrorCode {
    Ok = 0,
    Cancelled,           // 用户取消
    AuthFailed,          // 错误口令、错误密钥或内容被篡改
    NotFencFile,         // 魔数不符
    UnsupportedVersion,  // 版本或参数不受支持
    CorruptHeader,       // 文件头字段越界或长度不符
    InputOpenFailed,     // 无法打开输入
    InputAccessDenied,   // 输入无读取权限
    InputBusy,           // 输入正被其他程序写入
    InputChanged,        // 处理期间源文件发生变化
    OutputAccessDenied,  // 目标目录无写权限
    OutputWriteFailed,   // 写入失败
    DiskFull,            // 空间不足
    TargetExists,        // 目标已存在且未确认替换
    TargetChanged,       // 确认替换后目标被其他程序修改
    SameFile,            // 源与目标是同一文件
    InvalidArgument,     // 参数无效（空口令、目标是目录等）
    InvalidPublicKey,    // 公钥格式、类型或长度不符
    KeyNotFound,         // 本机没有匹配的私钥
    KeyStoreFailed,      // 密钥存储操作失败
    FileTooLarge,        // 超出分块序号可表示范围
    CryptoFailed,        // 其他 CNG 错误
};

class FencError : public std::runtime_error {
public:
    FencError(ErrorCode code, const std::string& messageUtf8)
        : std::runtime_error(messageUtf8), code_(code) {}
    ErrorCode code() const noexcept { return code_; }

private:
    ErrorCode code_;
};

// 返回分类对应的默认中文提示（UTF-8）。
const char* defaultMessage(ErrorCode code);

[[noreturn]] void fail(ErrorCode code);
[[noreturn]] void fail(ErrorCode code, const std::string& detailUtf8);

// 将 Win32 错误码映射为文件操作的错误分类。
[[noreturn]] void failWin32Input(unsigned long winError, const std::wstring& path);
[[noreturn]] void failWin32Output(unsigned long winError, const std::wstring& path);

std::string toUtf8(const std::wstring& s);
std::wstring fromUtf8(const std::string& s);

} // namespace fenc
