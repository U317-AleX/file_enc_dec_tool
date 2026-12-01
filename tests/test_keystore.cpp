#include "TestUtil.h"

#include "app/KeyRegistry.h"
#include "core/Der.h"
#include "core/KeyStore.h"

#include <QTemporaryDir>

using namespace fenc;

class TestKeyStore : public QObject {
    Q_OBJECT
    std::vector<std::wstring> created_;

    KeyInfo gen()
    {
        KeyInfo k = keystore::generate();
        created_.push_back(k.keyName);
        return k;
    }

private slots:
    void cleanupTestCase()
    {
        for (const auto& n : created_) keystore::remove(n);
    }

    void generateReopenAndUnwrap()
    {
        const KeyInfo k = gen();
        QVERIFY(k.keyName.rfind(keystore::kKeyNamePrefix, 0) == 0);
        QCOMPARE(decodeSpki(k.spki).modulus.size(), size_t(384));
        QVERIFY(k.fingerprint == sha256(k.spki));

        // 以新句柄重新打开（相当于重启后按设置中的标识查找）
        const KeyInfo again = keystore::open(k.keyName);
        QVERIFY(again.spki == k.spki);
        QVERIFY(again.fingerprint == k.fingerprint);
        const auto names = keystore::list();
        QVERIFY(std::find(names.begin(), names.end(), k.keyName) != names.end());

        SecureBuffer fileKey(32);
        randomBytes(fileKey.data(), 32);
        const Bytes wrapped = rsaOaepWrap(again.spki, fileKey);
        // 同一密钥两次封装结果不同（OAEP 随机填充）
        QVERIFY(wrapped != rsaOaepWrap(again.spki, fileKey));
        SecureBuffer out = keystore::unwrap(k.keyName, wrapped);
        QCOMPARE(out.size(), size_t(32));
        QVERIFY(memcmp(out.data(), fileKey.data(), 32) == 0);
    }

    void privateKeyNotExportable()
    {
        const KeyInfo k = gen();
        QVERIFY(!keystore::privateKeyExportable(k.keyName));
    }

    void unrelatedKeyFails()
    {
        const KeyInfo a = gen();
        const KeyInfo b = gen();
        QVERIFY(a.fingerprint != b.fingerprint);
        SecureBuffer fileKey(32);
        randomBytes(fileKey.data(), 32);
        const Bytes wrapped = rsaOaepWrap(a.spki, fileKey);
        QCOMPARE(testutil::codeOf([&] { keystore::unwrap(b.keyName, wrapped); }), ErrorCode::AuthFailed);
        Bytes bad = wrapped;
        bad[100] ^= 1;
        QCOMPARE(testutil::codeOf([&] { keystore::unwrap(a.keyName, bad); }), ErrorCode::AuthFailed);
    }

    void removeKey()
    {
        const KeyInfo k = keystore::generate();
        keystore::remove(k.keyName);
        QCOMPARE(testutil::codeOf([&] { keystore::open(k.keyName); }), ErrorCode::KeyNotFound);
        keystore::remove(k.keyName); // 幂等
        QCOMPARE(testutil::codeOf([&] { keystore::open(L"NotOurs-123"); }), ErrorCode::KeyNotFound);
    }

    // 设置只记录别名、指纹与密钥标识；重启后可重新加载
    void registryPersistence()
    {
        QTemporaryDir dir;
        const KeyInfo k = gen();
        const KeyInfo other = gen();
        const QByteArray fp(reinterpret_cast<const char*>(k.fingerprint.data()), 32);
        const QByteArray otherSpki(reinterpret_cast<const char*>(other.spki.data()), int(other.spki.size()));
        {
            ui::KeyRegistry reg(dir.path());
            reg.addOwnKey({QStringLiteral("我的 密钥"), QString::fromStdWString(k.keyName), fp});
            reg.addRecipient(QStringLiteral("张三"), otherSpki);
            QCOMPARE(testutil::codeOf([&] { reg.addRecipient(QStringLiteral("坏"), QByteArray("junk")); }),
                     ErrorCode::InvalidPublicKey);
        }
        ui::KeyRegistry reg(dir.path());
        QCOMPARE(reg.ownKeys().size(), 1);
        QCOMPARE(reg.ownKeys()[0].alias, QStringLiteral("我的 密钥"));
        QCOMPARE(reg.ownKeys()[0].fingerprint, fp);
        QCOMPARE(reg.recipients().size(), 1);
        QCOMPARE(reg.recipients()[0].spki, otherSpki);

        // 设置文件中不含公钥/私钥材料
        const QByteArray ini = testutil::readAll(dir.filePath(QStringLiteral("settings.ini")));
        QVERIFY(!ini.isEmpty());
        QVERIFY(!ini.contains(otherSpki.toHex()));
        QVERIFY(!ini.contains(otherSpki.toBase64()));

        // 篡改收件人公钥文件后不会被加载
        const QString f = dir.filePath(QStringLiteral("recipients/") +
                                       QString::fromLatin1(reg.recipients()[0].fingerprint.toHex()) +
                                       QStringLiteral(".der"));
        const QByteArray swapped(reinterpret_cast<const char*>(k.spki.data()), int(k.spki.size()));
        QVERIFY(testutil::writeAll(f, swapped));
        ui::KeyRegistry reg2(dir.path());
        QCOMPARE(reg2.recipients().size(), 0);

        reg.removeRecipient(reg.recipients()[0].fingerprint);
        QVERIFY(!QFile::exists(f));
    }
};

QTEST_GUILESS_MAIN(TestKeyStore)
#include "test_keystore.moc"
