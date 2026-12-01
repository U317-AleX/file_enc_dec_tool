#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace fenc {

using Bytes = std::vector<uint8_t>;

// 释放前清零的定长敏感缓冲区（口令字节、文件密钥）。禁止复制，避免产生无法清零的副本。
class SecureBuffer {
public:
    SecureBuffer() = default;
    explicit SecureBuffer(size_t n);
    SecureBuffer(const uint8_t* p, size_t n);
    ~SecureBuffer();
    SecureBuffer(SecureBuffer&& o) noexcept;
    SecureBuffer& operator=(SecureBuffer&& o) noexcept;
    SecureBuffer(const SecureBuffer&) = delete;
    SecureBuffer& operator=(const SecureBuffer&) = delete;

    uint8_t* data() { return data_; }
    const uint8_t* data() const { return data_; }
    size_t size() const { return size_; }
    bool empty() const { return size_ == 0; }
    void clear();

private:
    uint8_t* data_ = nullptr;
    size_t size_ = 0;
};

void secureZero(void* p, size_t n);

// BCryptGenRandom（系统首选 RNG）。
void randomBytes(uint8_t* out, size_t n);

std::array<uint8_t, 32> sha256(const uint8_t* p, size_t n);
inline std::array<uint8_t, 32> sha256(const Bytes& b) { return sha256(b.data(), b.size()); }

// PBKDF2-HMAC-SHA-256。
SecureBuffer pbkdf2Sha256(const SecureBuffer& password, const uint8_t* salt, size_t saltLen,
                          uint64_t iterations, size_t outLen);

// AES-256-GCM 密钥句柄，可对多条记录重复使用。
class AesGcm {
public:
    explicit AesGcm(const SecureBuffer& key32);
    ~AesGcm();
    AesGcm(const AesGcm&) = delete;
    AesGcm& operator=(const AesGcm&) = delete;

    // 就地加密 buf[0..len)，写出 16 字节标签。
    void encrypt(const uint8_t nonce[12], const uint8_t* aad, size_t aadLen,
                 uint8_t* buf, size_t len, uint8_t tag[16]);
    // 就地解密并验证标签；认证失败抛出 AuthFailed，且调用者必须丢弃 buf 的内容。
    void decrypt(const uint8_t nonce[12], const uint8_t* aad, size_t aadLen,
                 uint8_t* buf, size_t len, const uint8_t tag[16]);

private:
    void* key_ = nullptr;     // BCRYPT_KEY_HANDLE
    Bytes keyObject_;         // CNG 密钥对象内存，析构时清零
};

std::string toHex(const uint8_t* p, size_t n, bool spaced = false);

} // namespace fenc
