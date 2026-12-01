#pragma once

#include "core/Cng.h"

#include <array>
#include <string>
#include <vector>

namespace fenc {

struct KeyInfo {
    std::wstring keyName;                 // Windows 密钥存储中的名称
    Bytes spki;                           // DER SubjectPublicKeyInfo
    std::array<uint8_t, 32> fingerprint{};
};

// 当前用户「Microsoft Software Key Storage Provider」中的 RSA-3072 持久化私钥。
// 私钥不可导出，只能在本机当前账户下用于解封文件密钥。
namespace keystore {

constexpr const wchar_t* kKeyNamePrefix = L"FileEncDec-";

// 生成新的持久化密钥对。
KeyInfo generate();
// 按名称打开已有密钥并读取公钥；不存在时抛出 KeyNotFound。
KeyInfo open(const std::wstring& keyName);
// 列出本工具创建的全部密钥名称。
std::vector<std::wstring> list();
// 删除密钥；不存在时视为成功。
void remove(const std::wstring& keyName);
// 使用私钥以 RSA-OAEP-SHA-256（空标签）解封 32 字节文件密钥。
SecureBuffer unwrap(const std::wstring& keyName, const Bytes& wrapped);
// 检查私钥是否可导出（用于测试不可导出策略）。
bool privateKeyExportable(const std::wstring& keyName);

} // namespace keystore

// 使用收件人公钥以 RSA-OAEP-SHA-256（空标签）封装文件密钥。只需公钥，不访问密钥存储。
Bytes rsaOaepWrap(const Bytes& spki, const SecureBuffer& fileKey);

} // namespace fenc
