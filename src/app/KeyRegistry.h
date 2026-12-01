#pragma once

#include <QByteArray>
#include <QList>
#include <QString>

class QSettings;

namespace fenc::ui {

// 本机持有的密钥对。设置中只记录别名、指纹与密钥标识，私钥留在 Windows 密钥存储中。
struct OwnKey {
    QString alias;
    QString keyName;
    QByteArray fingerprint; // 32 字节
};

// 已导入的收件人公钥。设置中记录别名与指纹，公钥本身以 DER 文件保存在数据目录。
struct Recipient {
    QString alias;
    QByteArray fingerprint;
    QByteArray spki;
};

class KeyRegistry {
public:
    // dataDir 为空时使用 %APPDATA%/FileEncDec。
    explicit KeyRegistry(const QString& dataDir = {});
    ~KeyRegistry();

    QList<OwnKey> ownKeys() const { return own_; }
    QList<Recipient> recipients() const { return recipients_; }

    void addOwnKey(const OwnKey& k);
    void removeOwnKey(const QString& keyName);
    // 把密钥存储中存在、但设置里缺失的本工具密钥补回列表（例如设置文件被删除）。
    void recoverFromKeyStore();

    // 导入 DER SubjectPublicKeyInfo；格式无效时抛出 FencError。返回指纹。
    QByteArray addRecipient(const QString& alias, const QByteArray& spkiDer);
    void removeRecipient(const QByteArray& fingerprint);

    const QString& dataDir() const { return dir_; }

private:
    void load();
    void save();
    QString recipientFile(const QByteArray& fingerprint) const;

    QString dir_;
    QSettings* settings_ = nullptr;
    QList<OwnKey> own_;
    QList<Recipient> recipients_;
};

} // namespace fenc::ui
