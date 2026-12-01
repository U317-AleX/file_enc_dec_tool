// 文档截图：驱动真实主窗口完成加密、解密和错误口令场景，把窗口渲染为 PNG。
// 用法：fenc_shots <输出目录>
#include "app/MainWindow.h"

#include <QApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QLibraryInfo>
#include <QLineEdit>
#include <QPushButton>
#include <QSignalSpy>
#include <QTabWidget>
#include <QTemporaryDir>
#include <QTranslator>

namespace {

void grab(QWidget& w, const QString& path)
{
    QApplication::processEvents();
    w.grab().save(path);
    printf("saved %s\n", qPrintable(QDir::toNativeSeparators(path)));
}

template <typename T> T* child(QWidget& w, const char* name) { return w.findChild<T*>(QLatin1String(name)); }

} // namespace

int main(int argc, char* argv[])
{
    QApplication app(argc, argv);
    QTranslator tr;
    if (tr.load(QStringLiteral("qt_zh_CN"), QLibraryInfo::path(QLibraryInfo::TranslationsPath)))
        QApplication::installTranslator(&tr);
    const QString outDir = argc > 1 ? QString::fromLocal8Bit(argv[1]) : QStringLiteral("docs/img");
    QDir().mkpath(outDir);

    QTemporaryDir tmp;
    const QString work = tmp.path() + QStringLiteral("/演示 文件夹");
    QDir().mkpath(work);
    const QString src = work + QStringLiteral("/季度报告.pdf");
    {
        QFile f(src);
        f.open(QIODevice::WriteOnly);
        QByteArray chunk(1 << 20, Qt::Uninitialized);
        for (int i = 0; i < 48; ++i) {
            for (int j = 0; j < chunk.size(); ++j) chunk[j] = char((i * 131 + j * 7) & 0xFF);
            f.write(chunk);
        }
    }

    fenc::ui::MainWindow w(tmp.path() + QStringLiteral("/cfg"));
    w.setConfirmDialogsEnabled(false);
    w.resize(860, 700);
    w.show();
    auto* tabs = child<QTabWidget>(w, "tabs");

    // 1. 加密页：已选文件和口令
    w.setEncryptInput(src);
    child<QLineEdit>(w, "encPass1")->setText(QStringLiteral("演示 口令 2026"));
    child<QLineEdit>(w, "encPass2")->setText(QStringLiteral("演示 口令 2026"));
    grab(w, outDir + QStringLiteral("/01-encrypt-ready.png"));

    // 2. 加密进行中：在处理到约一半时截图
    QSignalSpy done(&w.runner(), &fenc::ui::TaskRunner::finished);
    bool shot = false;
    QObject::connect(&w.runner(), &fenc::ui::TaskRunner::progress, &w, [&](qint64 d, qint64 t) {
        if (!shot && d * 2 >= t) {
            shot = true;
            grab(w, outDir + QStringLiteral("/02-encrypt-progress.png"));
        }
    });
    child<QPushButton>(w, "encStart")->click();
    done.wait(120000);
    grab(w, outDir + QStringLiteral("/03-encrypt-done.png"));

    // 3. 解密页：识别出口令模式，输入错误口令
    tabs->setCurrentIndex(1);
    w.setDecryptInput(src + QStringLiteral(".fenc"));
    child<QLineEdit>(w, "decOutput")->setText(QDir::toNativeSeparators(work + QStringLiteral("/季度报告-恢复.pdf")));
    child<QLineEdit>(w, "decPass")->setText(QStringLiteral("错误的口令"));
    child<QPushButton>(w, "decStart")->click();
    done.wait(120000);
    grab(w, outDir + QStringLiteral("/04-decrypt-wrong-password.png"));

    // 4. 正确口令
    child<QLineEdit>(w, "decPass")->setText(QStringLiteral("演示 口令 2026"));
    grab(w, outDir + QStringLiteral("/05-decrypt-ready.png"));
    child<QPushButton>(w, "decStart")->click();
    done.wait(120000);
    grab(w, outDir + QStringLiteral("/06-decrypt-done.png"));

    auto hash = [](const QString& p) {
        QFile f(p);
        f.open(QIODevice::ReadOnly);
        QCryptographicHash h(QCryptographicHash::Sha256);
        h.addData(&f);
        return h.result().toHex().toUpper();
    };
    printf("src=%s\nout=%s\n", hash(src).constData(), hash(work + QStringLiteral("/季度报告-恢复.pdf")).constData());

    // 5. 密钥管理页（生成一个演示密钥后删除）
    tabs->setCurrentIndex(2);
    grab(w, outDir + QStringLiteral("/07-keys.png"));
    return 0;
}
