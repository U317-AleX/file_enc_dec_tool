#pragma once

#include "core/Cng.h"

#include <array>
#include <cstdint>

namespace fenc {

// v1 密文格式（详见 READ.md「v1 密文格式」）。所有整数均为大端序。
namespace v1 {

constexpr uint8_t kMagic[8] = {'F', 'E', 'N', 'C', 0x0D, 0x0A, 0x1A, 0x0A};
constexpr uint16_t kVersion = 1;
constexpr uint32_t kChunkSize = 1u << 20;         // 1 MiB
constexpr size_t kFixedHeaderLen = 36;            // 公共部分长度
constexpr size_t kMaxHeaderLen = 1024;            // 读取时先校验，再分配内存
constexpr size_t kTagLen = 16;
constexpr size_t kNoncePrefixLen = 8;

constexpr uint8_t kKdfPbkdf2Sha256 = 1;
constexpr uint32_t kPbkdf2Iterations = 600000;
constexpr size_t kSaltLen = 16;
constexpr size_t kPasswordParamsLen = 1 + 1 + 4 + kSaltLen;           // 22
constexpr size_t kPasswordHeaderLen = kFixedHeaderLen + kPasswordParamsLen; // 58

constexpr uint8_t kWrapRsaOaepSha256 = 1;
constexpr size_t kFingerprintLen = 32;
constexpr size_t kWrappedKeyLen = 384;            // RSA-3072
constexpr size_t kRsaParamsLen = 1 + kFingerprintLen + 2 + kWrappedKeyLen; // 419
constexpr size_t kRsaHeaderLen = kFixedHeaderLen + kRsaParamsLen;           // 455

constexpr uint64_t kMaxRecords = uint64_t(1) << 32; // 块序号为 32 位

} // namespace v1

enum class Mode : uint8_t { Password = 1, Recipient = 2 };

struct Header {
    Mode mode = Mode::Password;
    uint64_t originalLength = 0;
    uint32_t chunkSize = v1::kChunkSize;
    std::array<uint8_t, v1::kNoncePrefixLen> noncePrefix{};

    // 口令模式
    uint32_t iterations = v1::kPbkdf2Iterations;
    std::array<uint8_t, v1::kSaltLen> salt{};

    // 收件人公钥模式
    std::array<uint8_t, v1::kFingerprintLen> fingerprint{};
    Bytes wrappedKey;

    Bytes serialize() const;
};

// 读取前 kFixedHeaderLen 字节后调用：校验魔数、版本、模式和头长度，返回完整头长度。
size_t parseHeaderLength(const uint8_t* p, size_t n);

// 解析并严格校验完整文件头（只接受 v1 规定的参数）。
Header parseHeader(const uint8_t* p, size_t n);

// 由原始长度推出记录数；空文件也有一条零长度记录。超出 32 位序号范围时抛出 FileTooLarge。
uint64_t recordCount(uint64_t originalLength, uint32_t chunkSize);

// 第 index 条记录的明文长度。
uint32_t recordPlainLength(uint64_t originalLength, uint32_t chunkSize, uint64_t index);

// 密文文件的应有总长度。
uint64_t expectedCipherLength(size_t headerLen, uint64_t originalLength, uint32_t chunkSize);

// nonce = 8 字节前缀 || 4 字节大端序号。
void makeNonce(const Header& h, uint32_t index, uint8_t out[12]);

// AAD = 完整序列化文件头 || 序号(u32) || 明文长度(u32) || 末块标志(u8)。
void makeAad(const Bytes& headerBytes, uint32_t index, uint32_t plainLen, bool last, Bytes& out);

} // namespace fenc
