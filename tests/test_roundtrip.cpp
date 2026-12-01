#include "TestUtil.h"

#include "core/KeyStore.h"

#include <QCryptographicHash>
#include <QTemporaryDir>

using namespace fenc;
using namespace testutil;

class TestRoundTrip : public QObject {
    Q_OBJECT
    QTemporaryDir tmp_;
    QString dir_;
    KeyInfo key_;

    QString path(const QString& name) const { return dir_ + QLatin1Char('/') + name; }

private slots:
    void initTestCase()
    {
        QVERIFY(tmp_.isValid());
        // 中文和空格路径
        dir_ = tmp_.path() + QStringLiteral("/中文 目录 测试");
        QVERIFY(QDir().mkpath(dir_));
        key_ = keystore::generate();
    }

    void cleanupTestCase() { keystore::remove(key_.keyName); }

    void roundTrip_data()
    {
        QTest::addColumn<qint64>("size");
        QTest::addColumn<bool>("zeros");
        const qint64 C = v1::kChunkSize;
        QTest::newRow("空文件") << qint64(0) << false;
        QTest::newRow("1 字节") << qint64(1) << false;
        QTest::newRow("1 字节零") << qint64(1) << true;
        QTest::newRow("块减一") << C - 1 << false;
        QTest::newRow("恰好一块") << C << false;
        QTest::newRow("块加一") << C + 1 << false;
        QTest::newRow("跨三块") << 2 * C + 12345 << false;
        QTest::newRow("恰好两块全零") << 2 * C << true;
    }

    void roundTrip()
    {
        QFETCH(qint64, size);
        QFETCH(bool, zeros);
        const QByteArray data = zeros ? QByteArray(size, '\0') : pattern(size, uint32_t(size));
        const QString src = path(QStringLiteral("原始 文件 %1.bin").arg(QString::fromUtf8(QTest::currentDataTag())));
        QVERIFY(writeAll(src, data));
        const QByteArray hash = QCryptographicHash::hash(data, QCryptographicHash::Sha256);

        // 口令模式（口令包含空格和中文）
        const char* pass = "正确 的 口令 horse battery";
        encryptPw(src, src + QStringLiteral(".fenc"), pass);
        const CipherInfo info = inspect(ws(src + QStringLiteral(".fenc")));
        QVERIFY(info.header.mode == Mode::Password);
        QCOMPARE(info.header.originalLength, uint64_t(size));
        QVERIFY(info.lengthConsistent);
        decryptPw(src + QStringLiteral(".fenc"), src + QStringLiteral(".pw.out"), pass);
        const QByteArray out = readAll(src + QStringLiteral(".pw.out"));
        QCOMPARE(out.size(), data.size());
        QCOMPARE(QCryptographicHash::hash(out, QCryptographicHash::Sha256), hash);
        QVERIFY(out == data);

        // 收件人公钥模式
        EncryptOptions e;
        e.input = ws(src);
        e.output = ws(src + QStringLiteral(".rsa.fenc"));
        e.mode = Mode::Recipient;
        e.recipientSpki = key_.spki;
        Sink s;
        encryptFile(e, s);
        const CipherInfo ri = inspect(e.output);
        QVERIFY(ri.header.mode == Mode::Recipient);
        QVERIFY(ri.header.fingerprint == key_.fingerprint);
        DecryptOptions d;
        d.input = e.output;
        d.output = ws(src + QStringLiteral(".rsa.out"));
        d.keyName = key_.keyName;
        decryptFile(d, s);
        QVERIFY(readAll(src + QStringLiteral(".rsa.out")) == data);

        // 源文件保持不变，且没有遗留临时文件
        QVERIFY(readAll(src) == data);
        QVERIFY(tempFiles(dir_).isEmpty());
    }

    void sameInputDifferentCiphertext()
    {
        const QString src = path(QStringLiteral("两次.txt"));
        QVERIFY(writeAll(src, "同一个文件，同一个口令"));
        encryptPw(src, path(QStringLiteral("a.fenc")), "pw");
        encryptPw(src, path(QStringLiteral("b.fenc")), "pw");
        const QByteArray a = readAll(path(QStringLiteral("a.fenc")));
        const QByteArray b = readAll(path(QStringLiteral("b.fenc")));
        QCOMPARE(a.size(), b.size());
        QVERIFY(a != b);
        // 盐与 nonce 前缀均不同
        QVERIFY(a.mid(28, 8) != b.mid(28, 8));
        QVERIFY(a.mid(42, 16) != b.mid(42, 16));
    }

    void passwordIsExactBytes()
    {
        const QString src = path(QStringLiteral("空格.txt"));
        QVERIFY(writeAll(src, "x"));
        encryptPw(src, src + QStringLiteral(".fenc"), " 口令 ");
        QCOMPARE(codeOf([&] { decryptPw(src + QStringLiteral(".fenc"), src + QStringLiteral(".o1"), "口令"); }),
                 ErrorCode::AuthFailed);
        decryptPw(src + QStringLiteral(".fenc"), src + QStringLiteral(".o2"), " 口令 ");
        QCOMPARE(readAll(src + QStringLiteral(".o2")), QByteArray("x"));
        QCOMPARE(codeOf([&] { encryptPw(src, src + QStringLiteral(".e.fenc"), ""); }), ErrorCode::InvalidArgument);
        QCOMPARE(codeOf([&] { decryptPw(src + QStringLiteral(".fenc"), src + QStringLiteral(".o3"), ""); }),
                 ErrorCode::InvalidArgument);
    }

    void progressReported()
    {
        const QString src = path(QStringLiteral("进度.bin"));
        QVERIFY(writeAll(src, pattern(3 * v1::kChunkSize + 5)));
        EncryptOptions e;
        e.input = ws(src);
        e.output = ws(src + QStringLiteral(".fenc"));
        e.password = pw("p");
        Sink s;
        uint64_t last = 0, calls = 0;
        s.onBytes = [&](uint64_t d, uint64_t t) {
            QVERIFY(d >= last);
            QCOMPARE(t, uint64_t(3 * v1::kChunkSize + 5));
            last = d;
            ++calls;
        };
        encryptFile(e, s);
        QCOMPARE(last, uint64_t(3 * v1::kChunkSize + 5));
        QCOMPARE(calls, uint64_t(5));
        QVERIFY(s.stages.front() == Stage::Opening);
        QVERIFY(s.stages.back() == Stage::Done);
    }
};

QTEST_GUILESS_MAIN(TestRoundTrip)
#include "test_roundtrip.moc"
