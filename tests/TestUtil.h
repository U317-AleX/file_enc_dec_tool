#pragma once

#include "core/Cng.h"
#include "core/Engine.h"
#include "core/Errors.h"
#include "core/FileIo.h"
#include "core/Format.h"

#include <QByteArray>
#include <QDir>
#include <QFile>
#include <QString>
#include <QTest>

#include <functional>

namespace testutil {

inline QByteArray readAll(const QString& path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return {};
    return f.readAll();
}

inline bool writeAll(const QString& path, const QByteArray& data)
{
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) return false;
    return f.write(data) == data.size();
}

// 确定性伪随机数据（含零字节），便于复现。
inline QByteArray pattern(qint64 n, uint32_t seed = 1)
{
    QByteArray b(n, Qt::Uninitialized);
    uint32_t x = seed * 2654435761u + 1;
    for (qint64 i = 0; i < n; ++i) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        b[i] = char((i % 97 == 0) ? 0 : (x & 0xFF));
    }
    return b;
}

inline QStringList tempFiles(const QString& dir)
{
    return QDir(dir).entryList({QString::fromWCharArray(fenc::kTempPrefix) + QStringLiteral("*")},
                               QDir::Files | QDir::Hidden | QDir::System);
}

inline std::wstring ws(const QString& s) { return QDir::toNativeSeparators(s).toStdWString(); }

inline fenc::SecureBuffer pw(const char* utf8)
{
    return fenc::SecureBuffer(reinterpret_cast<const uint8_t*>(utf8), strlen(utf8));
}

// 可在每个进度回调中执行动作并按条件取消。
class Sink : public fenc::ProgressSink {
public:
    std::function<void(uint64_t, uint64_t)> onBytes;
    std::function<bool()> shouldCancel;
    std::vector<fenc::Stage> stages;
    void stage(fenc::Stage s) override { stages.push_back(s); }
    void bytes(uint64_t d, uint64_t t) override
    {
        if (onBytes) onBytes(d, t);
    }
    bool cancelled() override { return shouldCancel && shouldCancel(); }
};

inline fenc::ErrorCode codeOf(const std::function<void()>& f)
{
    try {
        f();
    } catch (const fenc::FencError& e) {
        return e.code();
    }
    return fenc::ErrorCode::Ok;
}

inline void encryptPw(const QString& in, const QString& out, const char* pass, bool overwrite = false)
{
    fenc::EncryptOptions o;
    o.input = ws(in);
    o.output = ws(out);
    o.overwrite = overwrite;
    o.mode = fenc::Mode::Password;
    o.password = pw(pass);
    Sink s;
    fenc::encryptFile(o, s);
}

inline void decryptPw(const QString& in, const QString& out, const char* pass, bool overwrite = false)
{
    fenc::DecryptOptions o;
    o.input = ws(in);
    o.output = ws(out);
    o.overwrite = overwrite;
    o.password = pw(pass);
    Sink s;
    fenc::decryptFile(o, s);
}

} // namespace testutil

namespace QTest {
template <>
inline char* toString(const fenc::ErrorCode& c)
{
    return qstrdup(fenc::defaultMessage(c));
}
} // namespace QTest
