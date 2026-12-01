#include "TestUtil.h"

using namespace fenc;

namespace {

Header samplePassword()
{
    Header h;
    h.mode = Mode::Password;
    h.originalLength = 0x0102030405ull;
    for (int i = 0; i < 8; ++i) h.noncePrefix[i] = uint8_t(0xA0 + i);
    for (int i = 0; i < 16; ++i) h.salt[i] = uint8_t(i);
    return h;
}

Header sampleRsa()
{
    Header h;
    h.mode = Mode::Recipient;
    h.originalLength = 5;
    h.fingerprint.fill(0x5A);
    h.wrappedKey.assign(v1::kWrappedKeyLen, 0x33);
    return h;
}

} // namespace

class TestFormat : public QObject {
    Q_OBJECT
private slots:
    void passwordLayout()
    {
        const Bytes b = samplePassword().serialize();
        QCOMPARE(b.size(), v1::kPasswordHeaderLen);
        // 魔数、版本、模式、保留、头长度、原始长度、分块大小（大端）
        const char* expect = "46454E430D0A1A0A" "0001" "01" "00" "0000003A"
                             "0000000102030405" "00100000" "A0A1A2A3A4A5A6A7"
                             "01" "10" "000927C0" "000102030405060708090A0B0C0D0E0F";
        QCOMPARE(QString::fromStdString(toHex(b.data(), b.size())), QString::fromLatin1(expect));
        Header p = parseHeader(b.data(), b.size());
        QCOMPARE(p.originalLength, 0x0102030405ull);
        QVERIFY(p.salt == samplePassword().salt);
        QVERIFY(p.noncePrefix == samplePassword().noncePrefix);
        QCOMPARE(p.iterations, v1::kPbkdf2Iterations);
    }

    void rsaLayout()
    {
        const Bytes b = sampleRsa().serialize();
        QCOMPARE(b.size(), v1::kRsaHeaderLen);
        Header p = parseHeader(b.data(), b.size());
        QVERIFY(p.mode == Mode::Recipient);
        QVERIFY(p.fingerprint == sampleRsa().fingerprint);
        QVERIFY(p.wrappedKey == sampleRsa().wrappedKey);
    }

    void rejects()
    {
        const Bytes good = samplePassword().serialize();
        auto parse = [](Bytes b) { return testutil::codeOf([&] { parseHeader(b.data(), b.size()); }); };
        Bytes b = good;
        b[0] = 'X';
        QCOMPARE(parse(b), ErrorCode::NotFencFile);
        b = good;
        b[9] = 2;
        QCOMPARE(parse(b), ErrorCode::UnsupportedVersion);
        b = good;
        b[10] = 7;
        QCOMPARE(parse(b), ErrorCode::UnsupportedVersion);
        b = good;
        b[11] = 1;
        QCOMPARE(parse(b), ErrorCode::CorruptHeader);
        b = good;
        b[15] = 0xFF; // 头长度
        QCOMPARE(parse(b), ErrorCode::CorruptHeader);
        b = good;
        b[26] = 0x20; // 分块大小不是 1 MiB
        QCOMPARE(parse(b), ErrorCode::UnsupportedVersion);
        b = good;
        b[36] = 2; // KDF
        QCOMPARE(parse(b), ErrorCode::UnsupportedVersion);
        b = good;
        b[41] = 0xC1; // 迭代次数
        QCOMPARE(parse(b), ErrorCode::UnsupportedVersion);
        b = good;
        b.push_back(0);
        QCOMPARE(parse(b), ErrorCode::CorruptHeader);
        b = good;
        b.resize(20);
        QCOMPARE(parse(b), ErrorCode::NotFencFile);
        // 原始长度超出 2^32 个分块
        b = good;
        b[16] = 0x00; b[17] = 0x10; b[18] = 0x00; b[19] = 0x00; b[20] = 0; b[21] = 0; b[22] = 0; b[23] = 1;
        QCOMPARE(parse(b), ErrorCode::FileTooLarge);

        Bytes r = sampleRsa().serialize();
        r[36] = 9;
        QCOMPARE(parse(r), ErrorCode::UnsupportedVersion);
        r = sampleRsa().serialize();
        r[36 + 1 + 32 + 1] = 0x7F; // 封装密钥长度
        QCOMPARE(parse(r), ErrorCode::CorruptHeader);
    }

    void recordMath()
    {
        const uint32_t C = v1::kChunkSize;
        QCOMPARE(recordCount(0, C), uint64_t(1));
        QCOMPARE(recordPlainLength(0, C, 0), uint32_t(0));
        QCOMPARE(recordCount(1, C), uint64_t(1));
        QCOMPARE(recordCount(C, C), uint64_t(1));
        QCOMPARE(recordPlainLength(C, C, 0), C);
        QCOMPARE(recordCount(C + 1, C), uint64_t(2));
        QCOMPARE(recordPlainLength(C + 1, C, 1), uint32_t(1));
        const uint64_t big = 5ull * 1024 * 1024 * 1024 + 7; // > 4 GiB
        QCOMPARE(recordCount(big, C), uint64_t(5 * 1024 + 1));
        QCOMPARE(recordPlainLength(big, C, 5 * 1024), uint32_t(7));
        QCOMPARE(expectedCipherLength(58, big, C), uint64_t(58 + big + 16 * (5 * 1024 + 1)));
        const uint64_t maxLen = v1::kMaxRecords * C;
        QCOMPARE(recordCount(maxLen, C), v1::kMaxRecords);
        QCOMPARE(testutil::codeOf([&] { recordCount(maxLen + 1, C); }), ErrorCode::FileTooLarge);
    }

    void nonceAndAad()
    {
        Header h = samplePassword();
        uint8_t n[12];
        makeNonce(h, 0x01020304, n);
        QCOMPARE(QString::fromStdString(toHex(n, 12)), QStringLiteral("A0A1A2A3A4A5A6A701020304"));
        const Bytes hb = h.serialize();
        Bytes aad;
        makeAad(hb, 7, 100, true, aad);
        QCOMPARE(aad.size(), hb.size() + 9);
        QVERIFY(std::equal(hb.begin(), hb.end(), aad.begin()));
        QCOMPARE(QString::fromStdString(toHex(aad.data() + hb.size(), 9)), QStringLiteral("000000070000006401"));
    }
};

QTEST_APPLESS_MAIN(TestFormat)
#include "test_format.moc"
