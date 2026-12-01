#include "TestUtil.h"

using namespace fenc;

class TestCrypto : public QObject {
    Q_OBJECT
private slots:
    void sha256Abc()
    {
        const uint8_t abc[] = {'a', 'b', 'c'};
        auto d = sha256(abc, 3);
        QCOMPARE(QString::fromStdString(toHex(d.data(), d.size())),
                 QStringLiteral("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"));
    }

    // RFC 7914 §11 PBKDF2-HMAC-SHA-256 测试向量
    void pbkdf2Vector()
    {
        SecureBuffer p = testutil::pw("passwd");
        const uint8_t salt[] = {'s', 'a', 'l', 't'};
        SecureBuffer k = pbkdf2Sha256(p, salt, 4, 1, 64);
        QCOMPARE(QString::fromStdString(toHex(k.data(), k.size())),
                 QStringLiteral("55AC046E56E3089FEC1691C22544B605F94185216DDE0465E68B9D57C20DACBC"
                                "49CA9CCCF179B645991664B39D77EF317C71B845B1E30BD509112041D3A19783"));
    }

    // GCM 规范测试用例 14：AES-256，零密钥、零 IV、16 字节零明文
    void aesGcmVector()
    {
        SecureBuffer key(32);
        AesGcm aes(key);
        uint8_t nonce[12] = {};
        uint8_t buf[16] = {};
        uint8_t tag[16];
        aes.encrypt(nonce, nullptr, 0, buf, 16, tag);
        QCOMPARE(QString::fromStdString(toHex(buf, 16)), QStringLiteral("CEA7403D4D606B6E074EC5D3BAF39D18"));
        QCOMPARE(QString::fromStdString(toHex(tag, 16)), QStringLiteral("D0D1C8A799996BF0265B98B5D48AB919"));
        aes.decrypt(nonce, nullptr, 0, buf, 16, tag);
        for (uint8_t b : buf) QCOMPARE(b, uint8_t(0));
    }

    void aesGcmRejectsTamper()
    {
        SecureBuffer key(32);
        randomBytes(key.data(), 32);
        AesGcm aes(key);
        uint8_t nonce[12] = {1};
        const uint8_t aad[] = {9, 9};
        uint8_t buf[5] = {1, 2, 3, 4, 5};
        uint8_t tag[16];
        aes.encrypt(nonce, aad, 2, buf, 5, tag);
        uint8_t copy[5];
        memcpy(copy, buf, 5);
        copy[2] ^= 1;
        QCOMPARE(testutil::codeOf([&] { aes.decrypt(nonce, aad, 2, copy, 5, tag); }), ErrorCode::AuthFailed);
        const uint8_t aad2[] = {9, 8};
        memcpy(copy, buf, 5);
        QCOMPARE(testutil::codeOf([&] { aes.decrypt(nonce, aad2, 2, copy, 5, tag); }), ErrorCode::AuthFailed);
        // 零长度记录也有标签
        uint8_t t0[16];
        aes.encrypt(nonce, aad, 2, nullptr, 0, t0);
        t0[0] ^= 1;
        QCOMPARE(testutil::codeOf([&] { aes.decrypt(nonce, aad, 2, nullptr, 0, t0); }), ErrorCode::AuthFailed);
    }

    void randomDiffers()
    {
        uint8_t a[32], b[32];
        randomBytes(a, 32);
        randomBytes(b, 32);
        QVERIFY(memcmp(a, b, 32) != 0);
    }

    void secureBufferMove()
    {
        SecureBuffer a(reinterpret_cast<const uint8_t*>("abc"), 3);
        SecureBuffer b(std::move(a));
        QVERIFY(a.empty());
        QCOMPARE(b.size(), size_t(3));
        b.clear();
        QVERIFY(b.empty());
    }
};

QTEST_APPLESS_MAIN(TestCrypto)
#include "test_crypto.moc"
