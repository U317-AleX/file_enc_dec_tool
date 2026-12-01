#include "TestUtil.h"

#include "core/Der.h"
#include "core/KeyStore.h"

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

using namespace fenc;

namespace {

// 生成临时（不持久化）RSA 密钥，返回 DER SPKI；同时用 crypt32 独立编码以交叉验证。
struct Ephemeral {
    Bytes ours;
    Bytes crypt32;
};

Ephemeral ephemeralRsa(ULONG bits)
{
    Ephemeral out;
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_RSA_ALGORITHM, nullptr, 0);
    BCRYPT_KEY_HANDLE key = nullptr;
    BCryptGenerateKeyPair(alg, &key, bits, 0);
    BCryptFinalizeKeyPair(key, 0);
    ULONG len = 0;
    BCryptExportKey(key, nullptr, BCRYPT_RSAPUBLIC_BLOB, nullptr, 0, &len, 0);
    Bytes blob(len);
    BCryptExportKey(key, nullptr, BCRYPT_RSAPUBLIC_BLOB, blob.data(), len, &len, 0);
    out.ours = encodeSpki(fromRsaPublicBlob(blob.data(), blob.size()));

    DWORD infoLen = 0;
    CryptExportPublicKeyInfoFromBCryptKeyHandle(key, X509_ASN_ENCODING, nullptr, 0, nullptr, nullptr, &infoLen);
    std::vector<uint8_t> info(infoLen);
    auto* pki = reinterpret_cast<CERT_PUBLIC_KEY_INFO*>(info.data());
    if (CryptExportPublicKeyInfoFromBCryptKeyHandle(key, X509_ASN_ENCODING, nullptr, 0, nullptr, pki, &infoLen)) {
        DWORD derLen = 0;
        CryptEncodeObject(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, pki, nullptr, &derLen);
        out.crypt32.resize(derLen);
        CryptEncodeObject(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, pki, out.crypt32.data(), &derLen);
        out.crypt32.resize(derLen);
    }
    BCryptDestroyKey(key);
    BCryptCloseAlgorithmProvider(alg, 0);
    return out;
}

} // namespace

class TestDer : public QObject {
    Q_OBJECT
private slots:
    void roundTripAndInterop()
    {
        const Ephemeral k = ephemeralRsa(3072);
        QVERIFY(!k.crypt32.empty());
        // 与 Windows crypt32 生成的 SubjectPublicKeyInfo 逐字节一致
        QVERIFY(k.ours == k.crypt32);
        RsaPublicKey pk = decodeSpki(k.ours);
        QCOMPARE(pk.modulus.size(), size_t(384));
        QVERIFY(encodeSpki(pk) == k.ours);
        auto fp = spkiFingerprint(k.ours);
        QVERIFY(fp == sha256(k.ours));
    }

    void rejectsWrongSize()
    {
        const Ephemeral k = ephemeralRsa(2048);
        QCOMPARE(testutil::codeOf([&] { decodeSpki(k.ours); }), ErrorCode::InvalidPublicKey);
    }

    void rejectsMalformed()
    {
        const Bytes good = ephemeralRsa(3072).ours;
        auto code = [](const Bytes& b) { return testutil::codeOf([&] { decodeSpki(b); }); };
        QCOMPARE(code({}), ErrorCode::InvalidPublicKey);
        Bytes b = good;
        b.push_back(0);
        QCOMPARE(code(b), ErrorCode::InvalidPublicKey); // 尾随数据
        b = good;
        b.pop_back();
        QCOMPARE(code(b), ErrorCode::InvalidPublicKey); // 截断
        b = good;
        b[14] ^= 1; // OID 最后一个字节
        QCOMPARE(code(b), ErrorCode::InvalidPublicKey);
        b = good;
        b[0] = 0x31; // SET 而非 SEQUENCE
        QCOMPARE(code(b), ErrorCode::InvalidPublicKey);
        // 非最短长度编码：把外层 82 xx xx 改写为 83 00 xx xx
        b = good;
        QCOMPARE(int(b[1]), 0x82);
        b.insert(b.begin() + 2, 0x00);
        b[1] = 0x83;
        QCOMPARE(code(b), ErrorCode::InvalidPublicKey);
        // 随机字节
        Bytes r(good.size());
        randomBytes(r.data(), r.size());
        QCOMPARE(code(r), ErrorCode::InvalidPublicKey);
    }

    void wrapRequiresValidKey()
    {
        SecureBuffer key(32);
        Bytes junk(10, 0x30);
        QCOMPARE(testutil::codeOf([&] { rsaOaepWrap(junk, key); }), ErrorCode::InvalidPublicKey);
        Bytes w = rsaOaepWrap(ephemeralRsa(3072).ours, key);
        QCOMPARE(w.size(), size_t(384));
    }
};

QTEST_APPLESS_MAIN(TestDer)
#include "test_der.moc"
