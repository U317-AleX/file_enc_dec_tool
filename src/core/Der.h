#pragma once

#include "core/Cng.h"

namespace fenc {

// RSA 公钥（大端无符号整数，去掉前导零）。
struct RsaPublicKey {
    Bytes modulus;
    Bytes exponent;
};

constexpr size_t kRsaBits = 3072;
constexpr size_t kRsaBytes = kRsaBits / 8;

// 公钥交换格式：DER 编码的 X.509 SubjectPublicKeyInfo，算法 rsaEncryption（参数 NULL）。
Bytes encodeSpki(const RsaPublicKey& key);

// 严格解析：要求 DER 最短长度编码、正确的算法标识、3072 位模数、奇数指数且无尾随数据。
// 失败时抛出 InvalidPublicKey。
RsaPublicKey decodeSpki(const uint8_t* p, size_t n);
inline RsaPublicKey decodeSpki(const Bytes& b) { return decodeSpki(b.data(), b.size()); }

// 指纹：SHA-256(DER SubjectPublicKeyInfo)。
std::array<uint8_t, 32> spkiFingerprint(const Bytes& spkiDer);

// 与 CNG BCRYPT_RSAPUBLIC_BLOB 互转。
Bytes toRsaPublicBlob(const RsaPublicKey& key);
RsaPublicKey fromRsaPublicBlob(const uint8_t* p, size_t n);

} // namespace fenc
