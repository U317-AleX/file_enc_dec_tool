#include "TestUtil.h"

#include "core/KeyStore.h"

#include <QTemporaryDir>

using namespace fenc;
using namespace testutil;

// 篡改、错误凭据与截断：均应解密失败，且已存在的目标文件内容保持完整、无临时文件残留。
class TestTamper : public QObject {
    Q_OBJECT
    QTemporaryDir tmp_;
    QByteArray plain_;
    QByteArray pwCipher_;
    QByteArray rsaCipher_;
    KeyInfo key_;
    KeyInfo other_;
    const QByteArray original_ = "原有目标文件内容，必须保持不变";

    QString p(const QString& n) const { return tmp_.filePath(n); }

    // 把 cipher 写入文件，对已存在的目标以“确认替换”方式解密，返回错误码并检查目标完整。
    ErrorCode tryDecrypt(const QByteArray& cipher, const char* pass, const std::wstring& keyName = {})
    {
        const QString in = p(QStringLiteral("tampered.fenc"));
        const QString out = p(QStringLiteral("目标.bin"));
        writeAll(in, cipher);
        writeAll(out, original_);
        DecryptOptions d;
        d.input = ws(in);
        d.output = ws(out);
        d.overwrite = true;
        if (pass) d.password = pw(pass);
        d.keyName = keyName;
        Sink s;
        const ErrorCode c = codeOf([&] { decryptFile(d, s); });
        if (c != ErrorCode::Ok) {
            if (readAll(out) != original_) qWarning("目标文件被修改");
            if (!tempFiles(tmp_.path()).isEmpty()) qWarning("存在临时文件残留");
            return readAll(out) == original_ && tempFiles(tmp_.path()).isEmpty() ? c : ErrorCode::Ok;
        }
        return c;
    }

    static int recordOffset(int headerLen, int index) { return headerLen + index * int(v1::kChunkSize + 16); }

private slots:
    void initTestCase()
    {
        QVERIFY(tmp_.isValid());
        // 三块：1 MiB + 1 MiB + 100 字节
        plain_ = pattern(2 * v1::kChunkSize + 100, 7);
        writeAll(p(QStringLiteral("plain.bin")), plain_);
        encryptPw(p(QStringLiteral("plain.bin")), p(QStringLiteral("pw.fenc")), "correct");
        pwCipher_ = readAll(p(QStringLiteral("pw.fenc")));

        key_ = keystore::generate();
        other_ = keystore::generate();
        EncryptOptions e;
        e.input = ws(p(QStringLiteral("plain.bin")));
        e.output = ws(p(QStringLiteral("rsa.fenc")));
        e.mode = Mode::Recipient;
        e.recipientSpki = key_.spki;
        Sink s;
        encryptFile(e, s);
        rsaCipher_ = readAll(p(QStringLiteral("rsa.fenc")));
    }

    void cleanupTestCase()
    {
        keystore::remove(key_.keyName);
        keystore::remove(other_.keyName);
    }

    void sanity()
    {
        QCOMPARE(tryDecrypt(pwCipher_, "correct"), ErrorCode::Ok);
        QVERIFY(readAll(p(QStringLiteral("目标.bin"))) == plain_);
        QCOMPARE(tryDecrypt(rsaCipher_, nullptr, key_.keyName), ErrorCode::Ok);
    }

    void wrongPassword() { QCOMPARE(tryDecrypt(pwCipher_, "Correct"), ErrorCode::AuthFailed); }

    void unrelatedPrivateKey()
    {
        // 指纹不符
        QCOMPARE(tryDecrypt(rsaCipher_, nullptr, other_.keyName), ErrorCode::AuthFailed);
        // 把头中的指纹改成无关密钥的指纹：OAEP 解封失败
        QByteArray c = rsaCipher_;
        c.replace(37, 32, QByteArray(reinterpret_cast<const char*>(other_.fingerprint.data()), 32));
        QCOMPARE(tryDecrypt(c, nullptr, other_.keyName), ErrorCode::AuthFailed);
    }

    void modifiedHeader_data()
    {
        QTest::addColumn<int>("offset");
        QTest::newRow("模式保留字节") << 11;
        QTest::newRow("原始长度") << 23;
        QTest::newRow("nonce 前缀") << 30;
        QTest::newRow("盐") << 50;
        QTest::newRow("版本") << 9;
        QTest::newRow("魔数") << 2;
    }

    void modifiedHeader()
    {
        QFETCH(int, offset);
        QByteArray c = pwCipher_;
        c[offset] = char(c[offset] ^ 0x01);
        const ErrorCode code = tryDecrypt(c, "correct");
        QVERIFY2(code != ErrorCode::Ok, "篡改文件头后不应解密成功");
        if (offset >= 23) QCOMPARE(code, ErrorCode::AuthFailed);
    }

    void modifiedRsaWrappedKey()
    {
        QByteArray c = rsaCipher_;
        c[200] = char(c[200] ^ 0x80);
        QCOMPARE(tryDecrypt(c, nullptr, key_.keyName), ErrorCode::AuthFailed);
    }

    void modifiedTagAndBody()
    {
        const int H = int(v1::kPasswordHeaderLen);
        QByteArray c = pwCipher_;
        const int tagPos = recordOffset(H, 0) + int(v1::kChunkSize); // 第 0 块标签
        c[tagPos] = char(c[tagPos] ^ 1);
        QCOMPARE(tryDecrypt(c, "correct"), ErrorCode::AuthFailed);
        c = pwCipher_;
        c[c.size() - 1] = char(c[c.size() - 1] ^ 1); // 末块标签
        QCOMPARE(tryDecrypt(c, "correct"), ErrorCode::AuthFailed);
        c = pwCipher_;
        const int body = recordOffset(H, 1) + 12345;
        c[body] = char(c[body] ^ 1);
        QCOMPARE(tryDecrypt(c, "correct"), ErrorCode::AuthFailed);
    }

    void swappedAndDuplicatedBlocks()
    {
        const int H = int(v1::kPasswordHeaderLen);
        const int R = int(v1::kChunkSize + 16);
        const QByteArray r0 = pwCipher_.mid(recordOffset(H, 0), R);
        const QByteArray r1 = pwCipher_.mid(recordOffset(H, 1), R);
        QByteArray c = pwCipher_;
        c.replace(recordOffset(H, 0), R, r1);
        c.replace(recordOffset(H, 1), R, r0);
        QCOMPARE(tryDecrypt(c, "correct"), ErrorCode::AuthFailed);
        c = pwCipher_;
        c.replace(recordOffset(H, 1), R, r0); // 重复第 0 块
        QCOMPARE(tryDecrypt(c, "correct"), ErrorCode::AuthFailed);
    }

    void truncatedAndAppended()
    {
        const int H = int(v1::kPasswordHeaderLen);
        QCOMPARE(tryDecrypt(pwCipher_.left(pwCipher_.size() - 1), "correct"), ErrorCode::AuthFailed);
        QCOMPARE(tryDecrypt(pwCipher_.left(recordOffset(H, 2)), "correct"), ErrorCode::AuthFailed); // 缺末块
        QCOMPARE(tryDecrypt(pwCipher_ + QByteArray(1, 'x'), "correct"), ErrorCode::AuthFailed);
        QCOMPARE(tryDecrypt(pwCipher_ + pwCipher_.right(116), "correct"), ErrorCode::AuthFailed);
        // 修改原始长度使其与追加的数据“匹配”：头被 AAD 保护，仍失败
        QByteArray c = pwCipher_ + QByteArray(17, 'y');
        c[23] = char(c[23] + 1);
        QCOMPARE(tryDecrypt(c, "correct"), ErrorCode::AuthFailed);
        QCOMPARE(tryDecrypt(pwCipher_.left(H), "correct"), ErrorCode::AuthFailed);
        QCOMPARE(tryDecrypt(pwCipher_.left(20), "correct"), ErrorCode::NotFencFile);
    }

    void emptyFileTamper()
    {
        writeAll(p(QStringLiteral("empty.bin")), QByteArray());
        encryptPw(p(QStringLiteral("empty.bin")), p(QStringLiteral("empty.fenc")), "e");
        const QByteArray c = readAll(p(QStringLiteral("empty.fenc")));
        QCOMPARE(c.size(), int(v1::kPasswordHeaderLen + 16)); // 一条零长度末块
        QCOMPARE(tryDecrypt(c.left(c.size() - 16), "e"), ErrorCode::AuthFailed);
        QByteArray t = c;
        t[t.size() - 3] = char(t[t.size() - 3] ^ 4);
        QCOMPARE(tryDecrypt(t, "e"), ErrorCode::AuthFailed);
        QCOMPARE(tryDecrypt(c, "e"), ErrorCode::Ok);
        QCOMPARE(readAll(p(QStringLiteral("目标.bin"))).size(), 0);
    }

    void notCiphertext()
    {
        QCOMPARE(tryDecrypt(QByteArray("plain text, not encrypted at all, long enough"), "x"),
                 ErrorCode::NotFencFile);
    }
};

QTEST_GUILESS_MAIN(TestTamper)
#include "test_tamper.moc"
