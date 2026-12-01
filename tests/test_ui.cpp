#include "TestUtil.h"

#include "app/MainWindow.h"

#include <QApplication>
#include <QComboBox>
#include <QLabel>
#include <QLineEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QRadioButton>
#include <QSignalSpy>
#include <QTemporaryDir>

using namespace fenc;
using namespace testutil;

// 驱动主窗口：后台线程执行、进度显示、防重复启动、取消与关闭。
class TestUi : public QObject {
    Q_OBJECT
    QTemporaryDir tmp_;

    template <typename T> T* find(ui::MainWindow& w, const char* name)
    {
        T* c = w.findChild<T*>(QLatin1String(name));
        if (!c) qFatal("缺少控件 %s", name);
        return c;
    }

private slots:
    void initTestCase() { QVERIFY(tmp_.isValid()); }

    void encryptDecryptThroughUi()
    {
        ui::MainWindow w(tmp_.filePath(QStringLiteral("cfg")));
        w.setConfirmDialogsEnabled(false);
        const QString src = tmp_.filePath(QStringLiteral("界面 测试.bin"));
        const QByteArray data = pattern(3 * v1::kChunkSize + 77, 3);
        QVERIFY(writeAll(src, data));

        w.setEncryptInput(src);
        QVERIFY(find<QLabel>(w, "encSummary")->text().contains(QStringLiteral("3,145,805 字节")));
        QVERIFY(find<QLineEdit>(w, "encOutput")->text().endsWith(QStringLiteral("界面 测试.bin.fenc")));
        QVERIFY(find<QLineEdit>(w, "encPass1")->echoMode() == QLineEdit::Password);
        find<QLineEdit>(w, "encPass1")->setText(QStringLiteral("口令"));
        find<QLineEdit>(w, "encPass2")->setText(QStringLiteral("口令"));

        QSignalSpy done(&w.runner(), &ui::TaskRunner::finished);
        auto* start = find<QPushButton>(w, "encStart");
        start->click();
        QVERIFY(w.runner().busy());
        QVERIFY(!start->isEnabled());                       // 防止重复启动
        QVERIFY(find<QPushButton>(w, "cancelButton")->isEnabled());
        start->click();                                     // 再次点击不会启动第二个任务
        QVERIFY(done.wait(60000));
        QCOMPARE(done.count(), 1);
        QCOMPARE(done[0][0].toBool(), true);
        QVERIFY(start->isEnabled());
        QCOMPARE(find<QProgressBar>(w, "progressBar")->value(), 1000);
        QVERIFY(find<QLabel>(w, "bytesLabel")->text().contains(QStringLiteral("3,145,805 字节")));
        QVERIFY(find<QLineEdit>(w, "encPass1")->text().isEmpty()); // 成功后清除口令

        // 解密：自动识别口令模式
        w.setDecryptInput(src + QStringLiteral(".fenc"));
        QVERIFY(find<QLabel>(w, "decDetected")->text().contains(QStringLiteral("口令模式")));
        QCOMPARE(find<QLineEdit>(w, "decOutput")->text(), QDir::toNativeSeparators(src));
        // 默认输出与原文件同名：目标已存在，自动化下 resolveTarget 不替换 → 引擎报告 TargetExists
        find<QLineEdit>(w, "decPass")->setText(QStringLiteral("错误"));
        find<QPushButton>(w, "decStart")->click();
        QVERIFY(done.wait(60000));
        QCOMPARE(ErrorCode(done[1][1].toInt()), ErrorCode::TargetExists);

        const QString out = tmp_.filePath(QStringLiteral("恢复.bin"));
        find<QLineEdit>(w, "decOutput")->setText(QDir::toNativeSeparators(out));
        find<QPushButton>(w, "decStart")->click();
        QVERIFY(done.wait(60000));
        QCOMPARE(ErrorCode(done[2][1].toInt()), ErrorCode::AuthFailed);
        QVERIFY(find<QLabel>(w, "stageLabel")->text().contains(QStringLiteral("凭据不匹配或文件损坏")));
        QVERIFY(!QFile::exists(out));

        find<QLineEdit>(w, "decPass")->setText(QStringLiteral("口令"));
        find<QPushButton>(w, "decStart")->click();
        QVERIFY(done.wait(60000));
        QCOMPARE(done[3][0].toBool(), true);
        QVERIFY(readAll(out) == data);
    }

    void cancelFromUi()
    {
        ui::MainWindow w(tmp_.filePath(QStringLiteral("cfg")));
        w.setConfirmDialogsEnabled(false);
        const QString src = tmp_.filePath(QStringLiteral("big.bin"));
        QVERIFY(writeAll(src, pattern(64 * v1::kChunkSize, 9)));
        w.setEncryptInput(src);
        find<QLineEdit>(w, "encPass1")->setText(QStringLiteral("p"));
        find<QLineEdit>(w, "encPass2")->setText(QStringLiteral("p"));
        QSignalSpy done(&w.runner(), &ui::TaskRunner::finished);
        find<QPushButton>(w, "encStart")->click();
        find<QPushButton>(w, "cancelButton")->click();
        QVERIFY(done.wait(60000));
        QCOMPARE(ErrorCode(done[0][1].toInt()), ErrorCode::Cancelled);
        QVERIFY(find<QLabel>(w, "stageLabel")->text().contains(QStringLiteral("已取消")));
        QVERIFY(!QFile::exists(src + QStringLiteral(".fenc")));
        QVERIFY(tempFiles(tmp_.path()).isEmpty());
    }

    void closeWhileBusyCancels()
    {
        auto* w = new ui::MainWindow(tmp_.filePath(QStringLiteral("cfg")));
        w->setConfirmDialogsEnabled(false);
        w->setAttribute(Qt::WA_DeleteOnClose, false);
        const QString src = tmp_.filePath(QStringLiteral("big2.bin"));
        QVERIFY(writeAll(src, pattern(64 * v1::kChunkSize, 11)));
        w->setEncryptInput(src);
        find<QLineEdit>(*w, "encPass1")->setText(QStringLiteral("p"));
        find<QLineEdit>(*w, "encPass2")->setText(QStringLiteral("p"));
        w->show();
        QSignalSpy done(&w->runner(), &ui::TaskRunner::finished);
        find<QPushButton>(*w, "encStart")->click();
        QVERIFY(!w->close());               // 首次关闭：请求取消，窗口保持
        QVERIFY(w->isVisible());
        QVERIFY(done.wait(60000));
        QTRY_VERIFY(!w->isVisible());       // 取消完成后自动关闭
        QVERIFY(!QFile::exists(src + QStringLiteral(".fenc")));
        QVERIFY(tempFiles(tmp_.path()).isEmpty());
        delete w;
    }

    void detectsRecipientModeAndBadFile()
    {
        ui::MainWindow w(tmp_.filePath(QStringLiteral("cfg")));
        w.setConfirmDialogsEnabled(false);
        const QString junk = tmp_.filePath(QStringLiteral("junk.fenc"));
        QVERIFY(writeAll(junk, QByteArray(100, 'z')));
        w.setDecryptInput(junk);
        QVERIFY(find<QLabel>(w, "decDetected")->text().contains(QStringLiteral("不是本工具生成的加密文件")));
        find<QRadioButton>(w, "encModeRecipient")->setChecked(true);
        QVERIFY(find<QLabel>(w, "encSummary")->text().contains(QStringLiteral("收件人公钥")));
    }
};

QTEST_MAIN(TestUi)
#include "test_ui.moc"
