#pragma once

#include "core/Cng.h"
#include "core/Format.h"

#include <string>

namespace fenc {

enum class Stage {
    Opening,        // 打开文件、检查目标
    GeneratingKey,  // 生成文件密钥并用公钥封装
    DerivingKey,    // PBKDF2 派生口令密钥
    UnwrappingKey,  // 用私钥解封文件密钥
    Processing,     // 分块加密/解密
    Committing,     // 刷新并原子提交
    Done,
};

// 工作线程通过该接口报告进度并查询取消请求。
class ProgressSink {
public:
    virtual ~ProgressSink() = default;
    virtual void stage(Stage) {}
    virtual void bytes(uint64_t /*done*/, uint64_t /*total*/) {}
    virtual bool cancelled() { return false; }
};

struct EncryptOptions {
    std::wstring input;
    std::wstring output;
    bool overwrite = false;
    Mode mode = Mode::Password;
    SecureBuffer password;  // 口令模式：UTF-8 口令字节
    Bytes recipientSpki;    // 收件人模式：DER SubjectPublicKeyInfo
};

struct DecryptOptions {
    std::wstring input;
    std::wstring output;
    bool overwrite = false;
    SecureBuffer password;  // 口令模式
    std::wstring keyName;   // 收件人模式：本机私钥名称
};

struct CipherInfo {
    Header header;
    uint64_t cipherSize = 0;
    bool lengthConsistent = false; // 文件总长度是否与文件头一致
};

// 只读取并校验文件头，供界面识别模式并提示所需凭据。
CipherInfo inspect(const std::wstring& path);

void encryptFile(const EncryptOptions& opt, ProgressSink& progress);
void decryptFile(const DecryptOptions& opt, ProgressSink& progress);

} // namespace fenc
