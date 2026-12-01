#include "app/UiText.h"

#include <QLocale>

namespace fenc::ui {

QString humanSize(quint64 bytes)
{
    static const char* units[] = {"KiB", "MiB", "GiB", "TiB"};
    const QString exact = QLocale(QLocale::English).toString(bytes) + QStringLiteral(" 字节");
    if (bytes < 1024) return exact;
    double v = double(bytes);
    int u = -1;
    while (v >= 1024.0 && u < 3) {
        v /= 1024.0;
        ++u;
    }
    return QStringLiteral("%1 %2（%3）").arg(v, 0, 'f', 2).arg(QLatin1String(units[u]), exact);
}

QString fingerprintText(const uint8_t* p, size_t n)
{
    return QString::fromStdString(toHex(p, n, true));
}

QString stageText(Stage s)
{
    switch (s) {
    case Stage::Opening: return QStringLiteral("正在检查文件");
    case Stage::GeneratingKey: return QStringLiteral("正在生成并封装文件密钥");
    case Stage::DerivingKey: return QStringLiteral("正在由口令派生密钥");
    case Stage::UnwrappingKey: return QStringLiteral("正在用私钥解封文件密钥");
    case Stage::Processing: return QStringLiteral("正在分块处理");
    case Stage::Committing: return QStringLiteral("正在写入并提交输出文件");
    case Stage::Done: return QStringLiteral("已完成");
    }
    return {};
}

QString modeText(Mode m)
{
    return m == Mode::Password ? QStringLiteral("口令（PBKDF2-HMAC-SHA-256 + AES-256-GCM）")
                               : QStringLiteral("收件人公钥（RSA-3072 OAEP-SHA-256 + AES-256-GCM）");
}

QString errorTitle(ErrorCode c)
{
    switch (c) {
    case ErrorCode::Cancelled: return QStringLiteral("已取消");
    case ErrorCode::AuthFailed:
    case ErrorCode::CorruptHeader: return QStringLiteral("解密失败");
    case ErrorCode::TargetExists:
    case ErrorCode::TargetChanged:
    case ErrorCode::SameFile: return QStringLiteral("输出位置冲突");
    default: return QStringLiteral("操作失败");
    }
}

} // namespace fenc::ui
