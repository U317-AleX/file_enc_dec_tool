#include "core/Der.h"

#include "core/Errors.h"

#include <windows.h>
#include <bcrypt.h>

#include <cstring>

namespace fenc {

namespace {

// rsaEncryption 1.2.840.113549.1.1.1
const uint8_t kRsaOid[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01};

[[noreturn]] void bad(const char* why) { fail(ErrorCode::InvalidPublicKey, why); }

void putLen(Bytes& out, size_t len)
{
    if (len < 0x80) {
        out.push_back((uint8_t)len);
        return;
    }
    uint8_t tmp[8];
    int n = 0;
    while (len) {
        tmp[n++] = (uint8_t)(len & 0xFF);
        len >>= 8;
    }
    out.push_back((uint8_t)(0x80 | n));
    while (n) out.push_back(tmp[--n]);
}

Bytes tlv(uint8_t tag, const Bytes& body)
{
    Bytes out;
    out.push_back(tag);
    putLen(out, body.size());
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

Bytes stripZeros(const Bytes& v)
{
    size_t i = 0;
    while (i < v.size() && v[i] == 0) ++i;
    return Bytes(v.begin() + i, v.end());
}

Bytes derInteger(const Bytes& unsignedBe)
{
    Bytes v = stripZeros(unsignedBe);
    if (v.empty()) v.push_back(0);
    if (v[0] & 0x80) v.insert(v.begin(), 0);
    return tlv(0x02, v);
}

struct Reader {
    const uint8_t* p;
    size_t n;
    size_t pos = 0;

    bool done() const { return pos == n; }

    // 读取一个 TLV，返回值区间；只接受最短长度编码。
    std::pair<const uint8_t*, size_t> take(uint8_t tag)
    {
        if (pos >= n || p[pos] != tag) bad("意外的 DER 标签");
        ++pos;
        if (pos >= n) bad("DER 长度缺失");
        size_t len = p[pos++];
        if (len & 0x80) {
            size_t cnt = len & 0x7F;
            if (cnt == 0 || cnt > 4) bad("不支持的 DER 长度");
            if (n - pos < cnt) bad("DER 长度截断");
            if (p[pos] == 0) bad("DER 长度非最短编码");
            len = 0;
            for (size_t i = 0; i < cnt; ++i) len = (len << 8) | p[pos++];
            if (len < 0x80) bad("DER 长度非最短编码");
        }
        if (n - pos < len) bad("DER 内容截断");
        auto r = std::make_pair(p + pos, len);
        pos += len;
        return r;
    }
};

Bytes readUnsignedInteger(Reader& r)
{
    auto [v, len] = r.take(0x02);
    if (len == 0) bad("空 INTEGER");
    if (v[0] & 0x80) bad("负数 INTEGER");
    if (len > 1 && v[0] == 0 && !(v[1] & 0x80)) bad("INTEGER 非最短编码");
    Bytes out(v, v + len);
    return stripZeros(out);
}

} // namespace

Bytes encodeSpki(const RsaPublicKey& key)
{
    Bytes oid(kRsaOid, kRsaOid + sizeof kRsaOid);
    Bytes alg = tlv(0x06, oid);
    alg.push_back(0x05);
    alg.push_back(0x00);
    Bytes algId = tlv(0x30, alg);

    Bytes ints = derInteger(key.modulus);
    Bytes e = derInteger(key.exponent);
    ints.insert(ints.end(), e.begin(), e.end());
    Bytes rsaKey = tlv(0x30, ints);

    Bytes bits;
    bits.push_back(0x00); // 未使用位数
    bits.insert(bits.end(), rsaKey.begin(), rsaKey.end());

    Bytes body = algId;
    Bytes bs = tlv(0x03, bits);
    body.insert(body.end(), bs.begin(), bs.end());
    return tlv(0x30, body);
}

RsaPublicKey decodeSpki(const uint8_t* p, size_t n)
{
    if (n == 0 || n > 4096) bad("长度不符");
    Reader top{p, n};
    auto [spki, spkiLen] = top.take(0x30);
    if (!top.done()) bad("存在尾随数据");

    Reader s{spki, spkiLen};
    auto [alg, algLen] = s.take(0x30);
    auto [bits, bitsLen] = s.take(0x03);
    if (!s.done()) bad("SubjectPublicKeyInfo 结构多余字段");

    Reader a{alg, algLen};
    auto [oid, oidLen] = a.take(0x06);
    if (oidLen != sizeof kRsaOid || std::memcmp(oid, kRsaOid, oidLen) != 0)
        bad("不是 RSA 公钥");
    auto [nul, nulLen] = a.take(0x05);
    (void)nul;
    if (nulLen != 0 || !a.done()) bad("RSA 算法参数必须为 NULL");

    if (bitsLen < 1 || bits[0] != 0) bad("BIT STRING 未使用位必须为 0");
    Reader b{bits + 1, bitsLen - 1};
    auto [rk, rkLen] = b.take(0x30);
    if (!b.done()) bad("BIT STRING 尾随数据");

    Reader k{rk, rkLen};
    RsaPublicKey key;
    key.modulus = readUnsignedInteger(k);
    key.exponent = readUnsignedInteger(k);
    if (!k.done()) bad("RSAPublicKey 多余字段");

    if (key.modulus.size() != kRsaBytes || !(key.modulus[0] & 0x80))
        bad("模数必须为 3072 位");
    if (!(key.modulus.back() & 1)) bad("模数必须为奇数");
    if (key.exponent.empty() || key.exponent.size() > 4 || !(key.exponent.back() & 1) ||
        (key.exponent.size() == 1 && key.exponent[0] < 3))
        bad("公钥指数无效");
    return key;
}

std::array<uint8_t, 32> spkiFingerprint(const Bytes& spkiDer) { return sha256(spkiDer); }

Bytes toRsaPublicBlob(const RsaPublicKey& key)
{
    BCRYPT_RSAKEY_BLOB hdr{};
    hdr.Magic = BCRYPT_RSAPUBLIC_MAGIC;
    hdr.BitLength = (ULONG)(key.modulus.size() * 8);
    hdr.cbPublicExp = (ULONG)key.exponent.size();
    hdr.cbModulus = (ULONG)key.modulus.size();
    Bytes out(sizeof hdr);
    std::memcpy(out.data(), &hdr, sizeof hdr);
    out.insert(out.end(), key.exponent.begin(), key.exponent.end());
    out.insert(out.end(), key.modulus.begin(), key.modulus.end());
    return out;
}

RsaPublicKey fromRsaPublicBlob(const uint8_t* p, size_t n)
{
    BCRYPT_RSAKEY_BLOB hdr;
    if (n < sizeof hdr) fail(ErrorCode::KeyStoreFailed, "公钥 blob 过短");
    std::memcpy(&hdr, p, sizeof hdr);
    if (hdr.Magic != BCRYPT_RSAPUBLIC_MAGIC ||
        (size_t)hdr.cbPublicExp + hdr.cbModulus != n - sizeof hdr)
        fail(ErrorCode::KeyStoreFailed, "公钥 blob 格式无效");
    RsaPublicKey key;
    const uint8_t* q = p + sizeof hdr;
    key.exponent = stripZeros(Bytes(q, q + hdr.cbPublicExp));
    key.modulus = stripZeros(Bytes(q + hdr.cbPublicExp, q + hdr.cbPublicExp + hdr.cbModulus));
    return key;
}

} // namespace fenc
