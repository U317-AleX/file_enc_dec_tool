#include "core/KeyStore.h"

#include "core/Der.h"
#include "core/Errors.h"

#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>

#include <cstdio>

#ifndef NTE_BAD_KEYSET
#define NTE_BAD_KEYSET ((SECURITY_STATUS)0x80090016L)
#endif
#ifndef NTE_NO_MORE_ITEMS
#define NTE_NO_MORE_ITEMS ((SECURITY_STATUS)0x8009002AL)
#endif

namespace fenc {

namespace {

[[noreturn]] void failSs(const char* what, SECURITY_STATUS s)
{
    char buf[16];
    snprintf(buf, sizeof buf, "0x%08lX", (unsigned long)s);
    fail(ErrorCode::KeyStoreFailed, std::string(what) + " " + buf);
}

class NHandle {
public:
    NHandle() = default;
    ~NHandle()
    {
        if (h_) NCryptFreeObject(h_);
    }
    NHandle(const NHandle&) = delete;
    NHandle& operator=(const NHandle&) = delete;
    NCRYPT_HANDLE* out() { return &h_; }
    NCRYPT_HANDLE get() const { return h_; }

private:
    NCRYPT_HANDLE h_ = 0;
};

void openProvider(NHandle& prov)
{
    SECURITY_STATUS s =
        NCryptOpenStorageProvider(reinterpret_cast<NCRYPT_PROV_HANDLE*>(prov.out()),
                                  MS_KEY_STORAGE_PROVIDER, 0);
    if (s != ERROR_SUCCESS) failSs("打开密钥存储提供程序", s);
}

bool validName(const std::wstring& name)
{
    return name.rfind(keystore::kKeyNamePrefix, 0) == 0 && name.size() < 128;
}

void openKey(NHandle& prov, NHandle& key, const std::wstring& name)
{
    if (!validName(name)) fail(ErrorCode::KeyNotFound, "密钥标识无效");
    openProvider(prov);
    SECURITY_STATUS s = NCryptOpenKey(prov.get(), reinterpret_cast<NCRYPT_KEY_HANDLE*>(key.out()),
                                      name.c_str(), 0, NCRYPT_SILENT_FLAG);
    if (s == NTE_BAD_KEYSET) fail(ErrorCode::KeyNotFound);
    if (s != ERROR_SUCCESS) failSs("打开私钥", s);
}

KeyInfo publicInfo(NCRYPT_KEY_HANDLE key, const std::wstring& name)
{
    DWORD len = 0;
    SECURITY_STATUS s = NCryptExportKey(key, 0, BCRYPT_RSAPUBLIC_BLOB, nullptr, nullptr, 0, &len, 0);
    if (s != ERROR_SUCCESS) failSs("导出公钥", s);
    Bytes blob(len);
    s = NCryptExportKey(key, 0, BCRYPT_RSAPUBLIC_BLOB, nullptr, blob.data(), len, &len, 0);
    if (s != ERROR_SUCCESS) failSs("导出公钥", s);
    blob.resize(len);
    KeyInfo info;
    info.keyName = name;
    info.spki = encodeSpki(fromRsaPublicBlob(blob.data(), blob.size()));
    decodeSpki(info.spki); // 确认是 RSA-3072
    info.fingerprint = spkiFingerprint(info.spki);
    return info;
}

} // namespace

namespace keystore {

KeyInfo generate()
{
    NHandle prov;
    openProvider(prov);
    uint8_t rnd[16];
    randomBytes(rnd, sizeof rnd);
    const std::wstring name = kKeyNamePrefix + fromUtf8(toHex(rnd, sizeof rnd));

    NHandle key;
    SECURITY_STATUS s = NCryptCreatePersistedKey(prov.get(),
                                                 reinterpret_cast<NCRYPT_KEY_HANDLE*>(key.out()),
                                                 BCRYPT_RSA_ALGORITHM, name.c_str(), 0, 0);
    if (s != ERROR_SUCCESS) failSs("创建密钥", s);

    DWORD bits = DWORD(kRsaBits);
    s = NCryptSetProperty(key.get(), NCRYPT_LENGTH_PROPERTY, (PBYTE)&bits, sizeof bits, 0);
    if (s != ERROR_SUCCESS) failSs("设置密钥长度", s);
    DWORD exportPolicy = 0; // 不可导出
    s = NCryptSetProperty(key.get(), NCRYPT_EXPORT_POLICY_PROPERTY, (PBYTE)&exportPolicy,
                          sizeof exportPolicy, NCRYPT_PERSIST_FLAG);
    if (s != ERROR_SUCCESS) failSs("设置导出策略", s);
    DWORD usage = NCRYPT_ALLOW_DECRYPT_FLAG;
    s = NCryptSetProperty(key.get(), NCRYPT_KEY_USAGE_PROPERTY, (PBYTE)&usage, sizeof usage,
                          NCRYPT_PERSIST_FLAG);
    if (s != ERROR_SUCCESS) failSs("设置密钥用途", s);

    s = NCryptFinalizeKey(key.get(), NCRYPT_SILENT_FLAG);
    if (s != ERROR_SUCCESS) {
        NCryptDeleteKey(key.get(), 0);
        *key.out() = 0;
        failSs("生成密钥", s);
    }
    return publicInfo(key.get(), name);
}

KeyInfo open(const std::wstring& keyName)
{
    NHandle prov, key;
    openKey(prov, key, keyName);
    return publicInfo(key.get(), keyName);
}

std::vector<std::wstring> list()
{
    NHandle prov;
    openProvider(prov);
    std::vector<std::wstring> names;
    NCryptKeyName* item = nullptr;
    PVOID state = nullptr;
    for (;;) {
        SECURITY_STATUS s = NCryptEnumKeys(prov.get(), nullptr, &item, &state, NCRYPT_SILENT_FLAG);
        if (s != ERROR_SUCCESS) break;
        if (item->pszName && validName(item->pszName)) names.emplace_back(item->pszName);
        NCryptFreeBuffer(item);
        item = nullptr;
    }
    if (state) NCryptFreeBuffer(state);
    return names;
}

void remove(const std::wstring& keyName)
{
    NHandle prov, key;
    try {
        openKey(prov, key, keyName);
    } catch (const FencError& e) {
        if (e.code() == ErrorCode::KeyNotFound) return;
        throw;
    }
    SECURITY_STATUS s = NCryptDeleteKey(key.get(), 0);
    *key.out() = 0; // 成功或失败后句柄均已释放
    if (s != ERROR_SUCCESS) failSs("删除密钥", s);
}

SecureBuffer unwrap(const std::wstring& keyName, const Bytes& wrapped)
{
    if (wrapped.size() != kRsaBytes) fail(ErrorCode::AuthFailed);
    NHandle prov, key;
    openKey(prov, key, keyName);
    BCRYPT_OAEP_PADDING_INFO pad{BCRYPT_SHA256_ALGORITHM, nullptr, 0};
    SecureBuffer out(kRsaBytes);
    DWORD got = 0;
    SECURITY_STATUS s = NCryptDecrypt(key.get(), (PBYTE)wrapped.data(), DWORD(wrapped.size()), &pad,
                                      out.data(), DWORD(out.size()), &got,
                                      NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG);
    if (s != ERROR_SUCCESS || got != 32) fail(ErrorCode::AuthFailed);
    return SecureBuffer(out.data(), 32);
}

bool privateKeyExportable(const std::wstring& keyName)
{
    NHandle prov, key;
    openKey(prov, key, keyName);
    DWORD len = 0;
    SECURITY_STATUS s =
        NCryptExportKey(key.get(), 0, BCRYPT_RSAPRIVATE_BLOB, nullptr, nullptr, 0, &len, 0);
    if (s != ERROR_SUCCESS) return false;
    SecureBuffer blob(len);
    s = NCryptExportKey(key.get(), 0, BCRYPT_RSAPRIVATE_BLOB, nullptr, blob.data(), len, &len, 0);
    return s == ERROR_SUCCESS;
}

} // namespace keystore

Bytes rsaOaepWrap(const Bytes& spki, const SecureBuffer& fileKey)
{
    const Bytes blob = toRsaPublicBlob(decodeSpki(spki));
    BCRYPT_ALG_HANDLE alg = nullptr;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_RSA_ALGORITHM, nullptr, 0);
    if (st < 0) fail(ErrorCode::CryptoFailed, "打开 RSA");
    BCRYPT_KEY_HANDLE key = nullptr;
    st = BCryptImportKeyPair(alg, nullptr, BCRYPT_RSAPUBLIC_BLOB, &key, (PUCHAR)blob.data(),
                             ULONG(blob.size()), 0);
    if (st < 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        fail(ErrorCode::InvalidPublicKey);
    }
    BCRYPT_OAEP_PADDING_INFO pad{BCRYPT_SHA256_ALGORITHM, nullptr, 0};
    Bytes out(kRsaBytes);
    ULONG got = 0;
    st = BCryptEncrypt(key, (PUCHAR)fileKey.data(), ULONG(fileKey.size()), &pad, nullptr, 0,
                       out.data(), ULONG(out.size()), &got, BCRYPT_PAD_OAEP);
    BCryptDestroyKey(key);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (st < 0 || got != kRsaBytes) fail(ErrorCode::CryptoFailed, "RSA-OAEP 封装");
    return out;
}

} // namespace fenc
