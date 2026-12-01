#include "core/Format.h"

#include "core/Errors.h"

#include <cstring>

namespace fenc {

namespace {

void put16(Bytes& b, uint16_t v)
{
    b.push_back(uint8_t(v >> 8));
    b.push_back(uint8_t(v));
}

void put32(Bytes& b, uint32_t v)
{
    for (int s = 24; s >= 0; s -= 8) b.push_back(uint8_t(v >> s));
}

void put64(Bytes& b, uint64_t v)
{
    for (int s = 56; s >= 0; s -= 8) b.push_back(uint8_t(v >> s));
}

uint16_t get16(const uint8_t* p) { return uint16_t((p[0] << 8) | p[1]); }

uint32_t get32(const uint8_t* p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3];
}

uint64_t get64(const uint8_t* p) { return (uint64_t(get32(p)) << 32) | get32(p + 4); }

size_t headerLenForMode(uint8_t mode)
{
    switch (mode) {
    case uint8_t(Mode::Password): return v1::kPasswordHeaderLen;
    case uint8_t(Mode::Recipient): return v1::kRsaHeaderLen;
    default: return 0;
    }
}

} // namespace

Bytes Header::serialize() const
{
    const size_t len = headerLenForMode(uint8_t(mode));
    if (!len) fail(ErrorCode::InvalidArgument, "未知模式");
    Bytes b;
    b.reserve(len);
    b.insert(b.end(), v1::kMagic, v1::kMagic + 8);
    put16(b, v1::kVersion);
    b.push_back(uint8_t(mode));
    b.push_back(0); // 保留
    put32(b, uint32_t(len));
    put64(b, originalLength);
    put32(b, chunkSize);
    b.insert(b.end(), noncePrefix.begin(), noncePrefix.end());
    if (mode == Mode::Password) {
        b.push_back(v1::kKdfPbkdf2Sha256);
        b.push_back(uint8_t(v1::kSaltLen));
        put32(b, iterations);
        b.insert(b.end(), salt.begin(), salt.end());
    } else {
        if (wrappedKey.size() != v1::kWrappedKeyLen)
            fail(ErrorCode::InvalidArgument, "封装密钥长度不符");
        b.push_back(v1::kWrapRsaOaepSha256);
        b.insert(b.end(), fingerprint.begin(), fingerprint.end());
        put16(b, uint16_t(wrappedKey.size()));
        b.insert(b.end(), wrappedKey.begin(), wrappedKey.end());
    }
    return b;
}

size_t parseHeaderLength(const uint8_t* p, size_t n)
{
    if (n < v1::kFixedHeaderLen) fail(ErrorCode::NotFencFile, "文件过短");
    if (std::memcmp(p, v1::kMagic, 8) != 0) fail(ErrorCode::NotFencFile);
    const uint16_t version = get16(p + 8);
    if (version != v1::kVersion)
        fail(ErrorCode::UnsupportedVersion, "文件版本 " + std::to_string(version));
    const size_t expect = headerLenForMode(p[10]);
    if (!expect) fail(ErrorCode::UnsupportedVersion, "未知加密模式");
    if (p[11] != 0) fail(ErrorCode::CorruptHeader);
    const uint32_t len = get32(p + 12);
    if (len != expect || len > v1::kMaxHeaderLen) fail(ErrorCode::CorruptHeader);
    return len;
}

Header parseHeader(const uint8_t* p, size_t n)
{
    const size_t len = parseHeaderLength(p, n);
    if (n != len) fail(ErrorCode::CorruptHeader);
    Header h;
    h.mode = Mode(p[10]);
    h.originalLength = get64(p + 16);
    h.chunkSize = get32(p + 24);
    if (h.chunkSize != v1::kChunkSize) fail(ErrorCode::UnsupportedVersion, "分块大小不受支持");
    std::memcpy(h.noncePrefix.data(), p + 28, v1::kNoncePrefixLen);
    // 先确认记录数可由 32 位序号表示，再进入后续流程
    recordCount(h.originalLength, h.chunkSize);

    const uint8_t* q = p + v1::kFixedHeaderLen;
    if (h.mode == Mode::Password) {
        if (q[0] != v1::kKdfPbkdf2Sha256 || q[1] != v1::kSaltLen)
            fail(ErrorCode::UnsupportedVersion, "口令派生参数不受支持");
        h.iterations = get32(q + 2);
        if (h.iterations != v1::kPbkdf2Iterations)
            fail(ErrorCode::UnsupportedVersion, "迭代次数不受支持");
        std::memcpy(h.salt.data(), q + 6, v1::kSaltLen);
    } else {
        if (q[0] != v1::kWrapRsaOaepSha256)
            fail(ErrorCode::UnsupportedVersion, "密钥封装算法不受支持");
        std::memcpy(h.fingerprint.data(), q + 1, v1::kFingerprintLen);
        const uint16_t wl = get16(q + 1 + v1::kFingerprintLen);
        if (wl != v1::kWrappedKeyLen) fail(ErrorCode::CorruptHeader);
        const uint8_t* w = q + 1 + v1::kFingerprintLen + 2;
        h.wrappedKey.assign(w, w + wl);
    }
    return h;
}

uint64_t recordCount(uint64_t originalLength, uint32_t chunkSize)
{
    if (chunkSize == 0) fail(ErrorCode::CorruptHeader);
    const uint64_t n = originalLength == 0 ? 1 : (originalLength - 1) / chunkSize + 1;
    if (n > v1::kMaxRecords) fail(ErrorCode::FileTooLarge);
    return n;
}

uint32_t recordPlainLength(uint64_t originalLength, uint32_t chunkSize, uint64_t index)
{
    const uint64_t n = recordCount(originalLength, chunkSize);
    if (index + 1 < n) return chunkSize;
    return uint32_t(originalLength - index * chunkSize);
}

uint64_t expectedCipherLength(size_t headerLen, uint64_t originalLength, uint32_t chunkSize)
{
    // 原始长度上限为 2^52 字节，加上标签开销不会溢出 64 位
    return headerLen + originalLength + recordCount(originalLength, chunkSize) * v1::kTagLen;
}

void makeNonce(const Header& h, uint32_t index, uint8_t out[12])
{
    std::memcpy(out, h.noncePrefix.data(), 8);
    out[8] = uint8_t(index >> 24);
    out[9] = uint8_t(index >> 16);
    out[10] = uint8_t(index >> 8);
    out[11] = uint8_t(index);
}

void makeAad(const Bytes& headerBytes, uint32_t index, uint32_t plainLen, bool last, Bytes& out)
{
    out.clear();
    out.insert(out.end(), headerBytes.begin(), headerBytes.end());
    put32(out, index);
    put32(out, plainLen);
    out.push_back(last ? 1 : 0);
}

} // namespace fenc
