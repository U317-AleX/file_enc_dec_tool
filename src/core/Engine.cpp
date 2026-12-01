#include "core/Engine.h"

#include "core/Der.h"
#include "core/Errors.h"
#include "core/FileIo.h"
#include "core/KeyStore.h"

#include <algorithm>
#include <cstring>

namespace fenc {

namespace {

void checkCancel(ProgressSink& p)
{
    if (p.cancelled()) fail(ErrorCode::Cancelled);
}

Header readHeader(InputFile& in, Bytes& raw)
{
    raw.assign(v1::kFixedHeaderLen, 0);
    if (!in.readExact(raw.data(), raw.size())) fail(ErrorCode::NotFencFile, "文件过短");
    // 先校验头长度，再按校验后的长度读取剩余部分
    const size_t len = parseHeaderLength(raw.data(), raw.size());
    raw.resize(len);
    if (!in.readExact(raw.data() + v1::kFixedHeaderLen, len - v1::kFixedHeaderLen))
        fail(ErrorCode::CorruptHeader);
    return parseHeader(raw.data(), raw.size());
}

} // namespace

CipherInfo inspect(const std::wstring& path)
{
    InputFile in(path);
    Bytes raw;
    CipherInfo info;
    info.header = readHeader(in, raw);
    info.cipherSize = in.size();
    info.lengthConsistent =
        in.size() == expectedCipherLength(raw.size(), info.header.originalLength,
                                          info.header.chunkSize);
    return info;
}

void encryptFile(const EncryptOptions& opt, ProgressSink& progress)
{
    progress.stage(Stage::Opening);
    if (opt.mode == Mode::Password && opt.password.empty())
        fail(ErrorCode::InvalidArgument, "口令不能为空");
    if (opt.mode == Mode::Recipient) decodeSpki(opt.recipientSpki);

    InputFile in(opt.input);
    const uint64_t total = in.size();
    const uint64_t records = recordCount(total, v1::kChunkSize);

    Header h;
    h.mode = opt.mode;
    h.originalLength = total;
    h.chunkSize = v1::kChunkSize;
    randomBytes(h.noncePrefix.data(), h.noncePrefix.size());

    const size_t headerLen =
        opt.mode == Mode::Password ? v1::kPasswordHeaderLen : v1::kRsaHeaderLen;
    AtomicOutput out(opt.output, opt.overwrite, in.identity(),
                     expectedCipherLength(headerLen, total, h.chunkSize));
    checkCancel(progress);

    SecureBuffer key;
    if (opt.mode == Mode::Password) {
        progress.stage(Stage::DerivingKey);
        randomBytes(h.salt.data(), h.salt.size());
        h.iterations = v1::kPbkdf2Iterations;
        key = pbkdf2Sha256(opt.password, h.salt.data(), h.salt.size(), h.iterations, 32);
    } else {
        progress.stage(Stage::GeneratingKey);
        key = SecureBuffer(32);
        randomBytes(key.data(), key.size());
        h.wrappedKey = rsaOaepWrap(opt.recipientSpki, key);
        h.fingerprint = spkiFingerprint(opt.recipientSpki);
    }
    checkCancel(progress);

    const Bytes headerBytes = h.serialize();
    AesGcm aes(key);
    key.clear();
    out.write(headerBytes.data(), headerBytes.size());

    progress.stage(Stage::Processing);
    progress.bytes(0, total);
    SecureBuffer buf(size_t(h.chunkSize) + v1::kTagLen);
    Bytes aad;
    uint8_t nonce[12];
    uint64_t done = 0;
    for (uint64_t i = 0; i < records; ++i) {
        checkCancel(progress);
        const uint32_t len = recordPlainLength(total, h.chunkSize, i);
        const bool last = i + 1 == records;
        if (!in.readExact(buf.data(), len)) fail(ErrorCode::InputChanged);
        makeNonce(h, uint32_t(i), nonce);
        makeAad(headerBytes, uint32_t(i), len, last, aad);
        aes.encrypt(nonce, aad.data(), aad.size(), buf.data(), len, buf.data() + len);
        out.write(buf.data(), len + v1::kTagLen);
        done += len;
        progress.bytes(done, total);
    }
    // 源文件不得在处理期间增长或被修改
    uint8_t extra;
    if (in.read(&extra, 1) != 0) fail(ErrorCode::InputChanged);
    in.verifyUnchanged();

    progress.stage(Stage::Committing);
    checkCancel(progress);
    out.commit();
    progress.stage(Stage::Done);
}

void decryptFile(const DecryptOptions& opt, ProgressSink& progress)
{
    progress.stage(Stage::Opening);
    InputFile in(opt.input);
    Bytes headerBytes;
    const Header h = readHeader(in, headerBytes);
    if (in.size() != expectedCipherLength(headerBytes.size(), h.originalLength, h.chunkSize))
        fail(ErrorCode::AuthFailed, "文件长度与文件头不符，可能被截断或追加了数据");

    if (h.mode == Mode::Password && opt.password.empty())
        fail(ErrorCode::InvalidArgument, "口令不能为空");
    if (h.mode == Mode::Recipient && opt.keyName.empty())
        fail(ErrorCode::InvalidArgument, "请选择私钥");

    AtomicOutput out(opt.output, opt.overwrite, in.identity(), h.originalLength);
    checkCancel(progress);

    SecureBuffer key;
    if (h.mode == Mode::Password) {
        progress.stage(Stage::DerivingKey);
        key = pbkdf2Sha256(opt.password, h.salt.data(), h.salt.size(), h.iterations, 32);
    } else {
        progress.stage(Stage::UnwrappingKey);
        const KeyInfo k = keystore::open(opt.keyName);
        if (k.fingerprint != h.fingerprint)
            fail(ErrorCode::AuthFailed, "所选私钥与文件的收件人指纹不一致");
        key = keystore::unwrap(opt.keyName, h.wrappedKey);
    }
    checkCancel(progress);

    AesGcm aes(key);
    key.clear();

    const uint64_t total = h.originalLength;
    const uint64_t records = recordCount(total, h.chunkSize);
    progress.stage(Stage::Processing);
    progress.bytes(0, total);
    SecureBuffer buf(size_t(h.chunkSize) + v1::kTagLen);
    Bytes aad;
    uint8_t nonce[12];
    uint64_t done = 0;
    for (uint64_t i = 0; i < records; ++i) {
        checkCancel(progress);
        const uint32_t len = recordPlainLength(total, h.chunkSize, i);
        const bool last = i + 1 == records;
        if (!in.readExact(buf.data(), len + v1::kTagLen)) fail(ErrorCode::AuthFailed);
        makeNonce(h, uint32_t(i), nonce);
        makeAad(headerBytes, uint32_t(i), len, last, aad);
        aes.decrypt(nonce, aad.data(), aad.size(), buf.data(), len, buf.data() + len);
        out.write(buf.data(), len);
        done += len;
        progress.bytes(done, total);
    }
    uint8_t extra;
    if (in.read(&extra, 1) != 0) fail(ErrorCode::AuthFailed, "存在尾随数据");
    in.verifyUnchanged();

    progress.stage(Stage::Committing);
    checkCancel(progress);
    out.commit();
    progress.stage(Stage::Done);
}

} // namespace fenc
