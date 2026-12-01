#include "app/KeyRegistry.h"

#include "core/Der.h"
#include "core/Errors.h"
#include "core/KeyStore.h"

#include <QDir>
#include <QFile>
#include <QSaveFile>
#include <QSettings>
#include <QStandardPaths>

namespace fenc::ui {

KeyRegistry::KeyRegistry(const QString& dataDir)
{
    dir_ = dataDir;
    if (dir_.isEmpty())
        dir_ = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation) +
               QStringLiteral("/FileEncDec");
    QDir().mkpath(dir_ + QStringLiteral("/recipients"));
    settings_ = new QSettings(dir_ + QStringLiteral("/settings.ini"), QSettings::IniFormat);
    load();
}

KeyRegistry::~KeyRegistry() { delete settings_; }

void KeyRegistry::load()
{
    own_.clear();
    recipients_.clear();
    int n = settings_->beginReadArray(QStringLiteral("ownKeys"));
    for (int i = 0; i < n; ++i) {
        settings_->setArrayIndex(i);
        OwnKey k;
        k.alias = settings_->value(QStringLiteral("alias")).toString();
        k.keyName = settings_->value(QStringLiteral("keyName")).toString();
        k.fingerprint = QByteArray::fromHex(settings_->value(QStringLiteral("fingerprint")).toByteArray());
        if (!k.keyName.isEmpty() && k.fingerprint.size() == 32) own_.append(k);
    }
    settings_->endArray();

    n = settings_->beginReadArray(QStringLiteral("recipients"));
    for (int i = 0; i < n; ++i) {
        settings_->setArrayIndex(i);
        Recipient r;
        r.alias = settings_->value(QStringLiteral("alias")).toString();
        r.fingerprint = QByteArray::fromHex(settings_->value(QStringLiteral("fingerprint")).toByteArray());
        QFile f(recipientFile(r.fingerprint));
        if (r.fingerprint.size() != 32 || !f.open(QIODevice::ReadOnly)) continue;
        r.spki = f.readAll();
        // 重新校验公钥文件，确认未被替换
        const Bytes der(r.spki.begin(), r.spki.end());
        try {
            decodeSpki(der);
        } catch (const FencError&) {
            continue;
        }
        const auto fp = spkiFingerprint(der);
        if (QByteArray(reinterpret_cast<const char*>(fp.data()), 32) != r.fingerprint) continue;
        recipients_.append(r);
    }
    settings_->endArray();
}

void KeyRegistry::save()
{
    settings_->remove(QStringLiteral("ownKeys"));
    settings_->beginWriteArray(QStringLiteral("ownKeys"), int(own_.size()));
    for (int i = 0; i < own_.size(); ++i) {
        settings_->setArrayIndex(i);
        settings_->setValue(QStringLiteral("alias"), own_[i].alias);
        settings_->setValue(QStringLiteral("keyName"), own_[i].keyName);
        settings_->setValue(QStringLiteral("fingerprint"), own_[i].fingerprint.toHex());
    }
    settings_->endArray();

    settings_->remove(QStringLiteral("recipients"));
    settings_->beginWriteArray(QStringLiteral("recipients"), int(recipients_.size()));
    for (int i = 0; i < recipients_.size(); ++i) {
        settings_->setArrayIndex(i);
        settings_->setValue(QStringLiteral("alias"), recipients_[i].alias);
        settings_->setValue(QStringLiteral("fingerprint"), recipients_[i].fingerprint.toHex());
    }
    settings_->endArray();
    settings_->sync();
}

QString KeyRegistry::recipientFile(const QByteArray& fingerprint) const
{
    return dir_ + QStringLiteral("/recipients/") + QString::fromLatin1(fingerprint.toHex()) +
           QStringLiteral(".der");
}

void KeyRegistry::addOwnKey(const OwnKey& k)
{
    removeOwnKey(k.keyName);
    own_.append(k);
    save();
}

void KeyRegistry::removeOwnKey(const QString& keyName)
{
    for (int i = 0; i < own_.size(); ++i) {
        if (own_[i].keyName == keyName) {
            own_.removeAt(i);
            save();
            return;
        }
    }
}

void KeyRegistry::recoverFromKeyStore()
{
    bool changed = false;
    for (const std::wstring& name : keystore::list()) {
        const QString qn = QString::fromStdWString(name);
        bool known = false;
        for (const OwnKey& k : own_) known = known || k.keyName == qn;
        if (known) continue;
        try {
            const KeyInfo info = keystore::open(name);
            OwnKey k;
            k.alias = QStringLiteral("恢复的密钥 %1").arg(qn.right(8));
            k.keyName = qn;
            k.fingerprint = QByteArray(reinterpret_cast<const char*>(info.fingerprint.data()), 32);
            own_.append(k);
            changed = true;
        } catch (const FencError&) {
        }
    }
    if (changed) save();
}

QByteArray KeyRegistry::addRecipient(const QString& alias, const QByteArray& spkiDer)
{
    const Bytes der(spkiDer.begin(), spkiDer.end());
    decodeSpki(der); // 校验类型、长度与 DER 格式
    const auto fp = spkiFingerprint(der);
    const QByteArray fingerprint(reinterpret_cast<const char*>(fp.data()), 32);

    QSaveFile f(recipientFile(fingerprint));
    if (!f.open(QIODevice::WriteOnly) || f.write(spkiDer) != spkiDer.size() || !f.commit())
        fail(ErrorCode::OutputWriteFailed, "无法保存收件人公钥");

    for (int i = int(recipients_.size()) - 1; i >= 0; --i)
        if (recipients_[i].fingerprint == fingerprint) recipients_.removeAt(i);
    recipients_.append({alias, fingerprint, spkiDer});
    save();
    return fingerprint;
}

void KeyRegistry::removeRecipient(const QByteArray& fingerprint)
{
    for (int i = 0; i < recipients_.size(); ++i) {
        if (recipients_[i].fingerprint == fingerprint) {
            recipients_.removeAt(i);
            save();
            QFile::remove(recipientFile(fingerprint));
            return;
        }
    }
}

} // namespace fenc::ui
