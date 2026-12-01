#include "app/MainWindow.h"

#include <QApplication>
#include <QDir>
#include <QLibraryInfo>
#include <QLocale>
#include <QTranslator>

int main(int argc, char* argv[])
{
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("FileEncDec"));
    QApplication::setApplicationDisplayName(QStringLiteral("文件加密解密工具"));

    // 发布目录：translations/qt_zh_CN.qm（由 windeployqt --translations zh_CN 收集）；
    // 开发环境下退回 Qt 安装目录中的翻译。
    QTranslator qtTranslator;
    const QString deployed = QDir(QApplication::applicationDirPath()).filePath(QStringLiteral("translations"));
    if (qtTranslator.load(QStringLiteral("qt_zh_CN"), deployed) ||
        qtTranslator.load(QStringLiteral("qt_zh_CN"), QLibraryInfo::path(QLibraryInfo::TranslationsPath)))
        QApplication::installTranslator(&qtTranslator);
    QLocale::setDefault(QLocale(QLocale::Chinese, QLocale::China));

    fenc::ui::MainWindow w;
    w.show();
    return app.exec();
}
