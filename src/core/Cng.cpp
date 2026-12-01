#include "core/Cng.h"

#include "core/Errors.h"

#include <windows.h>
#include <bcrypt.h>

#include <cstring>
#include <limits>
#include <mutex>

#ifndef STATUS_AUTH_TAG_MISMATCH
#define STATUS_AUTH_TAG_MISMATCH ((NTSTATUS)0xC000A002L)
#endif

namespace fenc {

namespace {

bool ok(NTSTATUS s) { return s >= 0; }

[[noreturn]] void failNt(const char* what, NTSTATUS s)
{
    char buf[16];
    snprintf(buf, sizeof buf, "0x%08lX", (unsigned long)s);
    fail(ErrorCode::CryptoFailed, std::string(what) + " " + buf);
}

// 算法提供程序句柄在进程内共享，打开代价较高。
struct Providers {
    BCRYPT_ALG_HANDLE sha256 = nullptr;
    BCRYPT_ALG_HANDLE hmacSha256 = nullptr;
    BCRYPT_ALG_HANDLE aesGcm = nullptr;
    DWORD aesObjLen = 0;
};

const Providers& providers()
{
    static Providers p;
    static std::once_flag once;
    std::call_once(once, [] {
        NTSTATUS s = BCryptOpenAlgorithmProvider(&p.sha256, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
        if (!ok(s)) failNt("打开 SHA-256", s);
        s = BCryptOpenAlgorithmProvider(&p.hmacSha256, BCRYPT_SHA256_ALGORITHM, nullptr,
                                        BCRYPT_ALG_HANDLE_HMAC_FLAG);
        if (!ok(s)) failNt("打开 HMAC-SHA-256", s);
        s = BCryptOpenAlgorithmProvider(&p.aesGcm, BCRYPT_AES_ALGORITHM, nullptr, 0);
        if (!ok(s)) failNt("打开 AES", s);
        s = BCryptSetProperty(p.aesGcm, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                              sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
        if (!ok(s)) failNt("设置 GCM", s);
        ULONG got = 0;
        s = BCryptGetProperty(p.aesGcm, BCRYPT_OBJECT_LENGTH, (PUCHAR)&p.aesObjLen,
                              sizeof p.aesObjLen, &got, 0);
        if (!ok(s)) failNt("读取 AES 对象长度", s);
    });
    return p;
}

ULONG checkedUlong(size_t n)
{
    if (n > std::numeric_limits<ULONG>::max()) fail(ErrorCode::InvalidArgument, "缓冲区过大");
    return (ULONG)n;
}

} // namespace

void secureZero(void* p, size_t n)
{
    if (p && n) SecureZeroMemory(p, n);
}

SecureBuffer::SecureBuffer(size_t n) : data_(n ? new uint8_t[n]() : nullptr), size_(n) {}

SecureBuffer::SecureBuffer(const uint8_t* p, size_t n) : SecureBuffer(n)
{
    if (n) std::memcpy(data_, p, n);
}

SecureBuffer::~SecureBuffer() { clear(); }

SecureBuffer::SecureBuffer(SecureBuffer&& o) noexcept : data_(o.data_), size_(o.size_)
{
    o.data_ = nullptr;
    o.size_ = 0;
}

SecureBuffer& SecureBuffer::operator=(SecureBuffer&& o) noexcept
{
    if (this != &o) {
        clear();
        data_ = o.data_;
        size_ = o.size_;
        o.data_ = nullptr;
        o.size_ = 0;
    }
    return *this;
}

void SecureBuffer::clear()
{
    secureZero(data_, size_);
    delete[] data_;
    data_ = nullptr;
    size_ = 0;
}

void randomBytes(uint8_t* out, size_t n)
{
    NTSTATUS s = BCryptGenRandom(nullptr, out, checkedUlong(n), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!ok(s)) failNt("BCryptGenRandom", s);
}

std::array<uint8_t, 32> sha256(const uint8_t* p, size_t n)
{
    std::array<uint8_t, 32> out{};
    NTSTATUS s = BCryptHash(providers().sha256, nullptr, 0, (PUCHAR)p, checkedUlong(n),
                            out.data(), (ULONG)out.size());
    if (!ok(s)) failNt("SHA-256", s);
    return out;
}

SecureBuffer pbkdf2Sha256(const SecureBuffer& password, const uint8_t* salt, size_t saltLen,
                          uint64_t iterations, size_t outLen)
{
    SecureBuffer out(outLen);
    NTSTATUS s = BCryptDeriveKeyPBKDF2(providers().hmacSha256, (PUCHAR)password.data(),
                                       checkedUlong(password.size()), (PUCHAR)salt,
                                       checkedUlong(saltLen), iterations, out.data(),
                                       checkedUlong(outLen), 0);
    if (!ok(s)) failNt("PBKDF2", s);
    return out;
}

AesGcm::AesGcm(const SecureBuffer& key32)
{
    if (key32.size() != 32) fail(ErrorCode::InvalidArgument, "AES 密钥长度必须为 32 字节");
    const Providers& p = providers();
    keyObject_.assign(p.aesObjLen, 0);
    BCRYPT_KEY_HANDLE h = nullptr;
    NTSTATUS s = BCryptGenerateSymmetricKey(p.aesGcm, &h, keyObject_.data(),
                                            (ULONG)keyObject_.size(), (PUCHAR)key32.data(), 32, 0);
    if (!ok(s)) failNt("导入 AES 密钥", s);
    key_ = h;
}

AesGcm::~AesGcm()
{
    if (key_) BCryptDestroyKey((BCRYPT_KEY_HANDLE)key_);
    secureZero(keyObject_.data(), keyObject_.size());
}

void AesGcm::encrypt(const uint8_t nonce[12], const uint8_t* aad, size_t aadLen, uint8_t* buf,
                     size_t len, uint8_t tag[16])
{
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = (PUCHAR)nonce;
    info.cbNonce = 12;
    info.pbAuthData = (PUCHAR)aad;
    info.cbAuthData = checkedUlong(aadLen);
    info.pbTag = tag;
    info.cbTag = 16;
    ULONG out = 0;
    // 零长度记录也必须调用，以便生成标签；CNG 需要非空指针。
    uint8_t dummy = 0;
    uint8_t* p = len ? buf : &dummy;
    NTSTATUS s = BCryptEncrypt((BCRYPT_KEY_HANDLE)key_, p, checkedUlong(len), &info, nullptr, 0, p,
                               checkedUlong(len), &out, 0);
    if (!ok(s)) failNt("AES-GCM 加密", s);
}

void AesGcm::decrypt(const uint8_t nonce[12], const uint8_t* aad, size_t aadLen, uint8_t* buf,
                     size_t len, const uint8_t tag[16])
{
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = (PUCHAR)nonce;
    info.cbNonce = 12;
    info.pbAuthData = (PUCHAR)aad;
    info.cbAuthData = checkedUlong(aadLen);
    info.pbTag = (PUCHAR)tag;
    info.cbTag = 16;
    ULONG out = 0;
    uint8_t dummy = 0;
    uint8_t* p = len ? buf : &dummy;
    NTSTATUS s = BCryptDecrypt((BCRYPT_KEY_HANDLE)key_, p, checkedUlong(len), &info, nullptr, 0, p,
                               checkedUlong(len), &out, 0);
    if (s == STATUS_AUTH_TAG_MISMATCH) {
        secureZero(buf, len);
        fail(ErrorCode::AuthFailed);
    }
    if (!ok(s)) failNt("AES-GCM 解密", s);
}

std::string toHex(const uint8_t* p, size_t n, bool spaced)
{
    static const char* d = "0123456789ABCDEF";
    std::string s;
    s.reserve(n * 3);
    for (size_t i = 0; i < n; ++i) {
        if (spaced && i && i % 2 == 0) s.push_back(' ');
        s.push_back(d[p[i] >> 4]);
        s.push_back(d[p[i] & 15]);
    }
    return s;
}

} // namespace fenc
