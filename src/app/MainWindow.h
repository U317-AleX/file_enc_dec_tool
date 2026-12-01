#pragma once

#include "app/KeyRegistry.h"
#include "app/TaskRunner.h"
#include "core/Engine.h"

#include <QMainWindow>

#include <functional>
#include <optional>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QProgressBar;
class QPushButton;
class QRadioButton;
class QStackedWidget;
class QTabWidget;
class QTableWidget;

namespace fenc::ui {

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(const QString& dataDir = {}, QWidget* parent = nullptr);
    ~MainWindow() override;

    // 以下接口供截图工具和测试驱动界面。
    void setEncryptInput(const QString& path);
    void setDecryptInput(const QString& path);
    TaskRunner& runner() { return runner_; }
    KeyRegistry& registry() { return registry_; }
    // 关闭确认对话框（自动化时为 false）。
    void setConfirmDialogsEnabled(bool on) { confirmDialogs_ = on; }

protected:
    void closeEvent(QCloseEvent* e) override;

private:
    QWidget* buildEncryptTab();
    QWidget* buildDecryptTab();
    QWidget* buildKeysTab();
    QWidget* buildProgressBox();

    void chooseEncryptInput();
    void chooseEncryptOutput();
    void chooseDecryptInput();
    void chooseDecryptOutput();
    void updateEncryptSummary();
    void updateDecryptSummary();
    void refreshKeyViews();
    void startEncrypt();
    void startDecrypt();
    void generateKey();
    void exportPublicKey();
    void importPublicKey();
    void deleteOwnKey();
    void deleteRecipient();
    void copyFingerprint(QTableWidget* table);

    // 目标已存在时询问用户：返回最终输出路径与是否替换；用户取消时返回空。
    std::optional<std::pair<QString, bool>> resolveTarget(QString path, const QString& filter);
    bool confirmStart(const QString& title, const QString& summary);
    void runJob(const QString& label, TaskRunner::Job job, std::function<void()> onSuccess);
    void onFinished(bool ok, int code, const QString& message);
    void setBusy(bool busy);
    void showStage(int stage);
    void showProgress(qint64 done, qint64 total);

    KeyRegistry registry_;
    TaskRunner runner_;
    bool confirmDialogs_ = true;
    bool closePending_ = false;
    std::function<void()> onSuccess_;
    QString jobLabel_;

    // 解密时识别出的文件头
    std::optional<CipherInfo> decInfo_;

    QTabWidget* tabs_ = nullptr;

    QLineEdit* encInput_ = nullptr;
    QLineEdit* encOutput_ = nullptr;
    QRadioButton* encModePassword_ = nullptr;
    QRadioButton* encModeRecipient_ = nullptr;
    QStackedWidget* encCred_ = nullptr;
    QLineEdit* encPass1_ = nullptr;
    QLineEdit* encPass2_ = nullptr;
    QCheckBox* encShowPass_ = nullptr;
    QComboBox* encRecipient_ = nullptr;
    QLabel* encRecipientFp_ = nullptr;
    QLabel* encSummary_ = nullptr;
    QPushButton* encStart_ = nullptr;

    QLineEdit* decInput_ = nullptr;
    QLabel* decDetected_ = nullptr;
    QLineEdit* decOutput_ = nullptr;
    QStackedWidget* decCred_ = nullptr;
    QLineEdit* decPass_ = nullptr;
    QCheckBox* decShowPass_ = nullptr;
    QComboBox* decKey_ = nullptr;
    QLabel* decKeyHint_ = nullptr;
    QLabel* decSummary_ = nullptr;
    QPushButton* decStart_ = nullptr;

    QTableWidget* ownTable_ = nullptr;
    QTableWidget* recipTable_ = nullptr;
    QList<QPushButton*> keyButtons_;

    QLabel* stageLabel_ = nullptr;
    QLabel* bytesLabel_ = nullptr;
    QProgressBar* progressBar_ = nullptr;
    QPushButton* cancelButton_ = nullptr;
};

} // namespace fenc::ui
