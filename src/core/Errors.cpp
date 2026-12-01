#include "core/Errors.h"

#include <windows.h>

namespace fenc {

const char* defaultMessage(ErrorCode code)
{
    switch (code) {
    case ErrorCode::Ok: return "操作成功";
    case ErrorCode::Cancelled: return "操作已取消，未生成输出文件";
    case ErrorCode::AuthFailed: return "凭据不匹配或文件损坏";
    case ErrorCode::NotFencFile: return "不是本工具生成的加密文件（.fenc）";
    case ErrorCode::UnsupportedVersion: return "不支持的密文格式版本或参数，请使用更新版本的工具";
    case ErrorCode::CorruptHeader: return "凭据不匹配或文件损坏（文件头无效）";
    case ErrorCode::InputOpenFailed: return "无法打开输入文件";
    case ErrorCode::InputAccessDenied: return "没有读取输入文件的权限，请检查文件权限或以有权限的账户运行";
    case ErrorCode::InputBusy: return "输入文件正被其他程序写入，请关闭相关程序后重试";
    case ErrorCode::InputChanged: return "处理期间源文件发生了变化，已放弃本次输出，请重试";
    case ErrorCode::OutputAccessDenied: return "没有在目标目录写入的权限，请选择其他保存位置";
    case ErrorCode::OutputWriteFailed: return "写入输出文件失败，请检查目标磁盘后重试";
    case ErrorCode::DiskFull: return "目标磁盘空间不足，请释放空间或选择其他保存位置";
    case ErrorCode::TargetExists: return "目标文件已存在";
    case ErrorCode::TargetChanged: return "目标文件在处理期间被其他程序修改，已保留该文件，请重新选择保存位置";
    case ErrorCode::SameFile: return "输出位置与输入文件是同一文件，请另选保存位置";
    case ErrorCode::InvalidArgument: return "参数无效";
    case ErrorCode::InvalidPublicKey: return "公钥无效：需要 DER 编码的 RSA-3072 SubjectPublicKeyInfo";
    case ErrorCode::KeyNotFound: return "本机没有与该文件收件人匹配的私钥";
    case ErrorCode::KeyStoreFailed: return "访问 Windows 密钥存储失败";
    case ErrorCode::FileTooLarge: return "文件过大，超出 v1 格式支持的范围";
    case ErrorCode::CryptoFailed: return "密码操作失败";
    }
    return "未知错误";
}

void fail(ErrorCode code) { throw FencError(code, defaultMessage(code)); }

void fail(ErrorCode code, const std::string& detailUtf8)
{
    throw FencError(code, std::string(defaultMessage(code)) + "（" + detailUtf8 + "）");
}

void failWin32Input(unsigned long e, const std::wstring& path)
{
    const std::string p = toUtf8(path);
    switch (e) {
    case ERROR_ACCESS_DENIED: fail(ErrorCode::InputAccessDenied, p);
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION: fail(ErrorCode::InputBusy, p);
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND: fail(ErrorCode::InputOpenFailed, "文件不存在：" + p);
    default: fail(ErrorCode::InputOpenFailed, p + "，错误码 " + std::to_string(e));
    }
}

void failWin32Output(unsigned long e, const std::wstring& path)
{
    const std::string p = toUtf8(path);
    switch (e) {
    case ERROR_ACCESS_DENIED:
    case ERROR_WRITE_PROTECT: fail(ErrorCode::OutputAccessDenied, p);
    case ERROR_DISK_FULL:
    case ERROR_HANDLE_DISK_FULL: fail(ErrorCode::DiskFull);
    case ERROR_PATH_NOT_FOUND: fail(ErrorCode::OutputWriteFailed, "目标目录不存在：" + p);
    default: fail(ErrorCode::OutputWriteFailed, p + "，错误码 " + std::to_string(e));
    }
}

std::string toUtf8(const std::wstring& s)
{
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    std::string out(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring fromUtf8(const std::string& s)
{
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring out(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), n);
    return out;
}

} // namespace fenc
