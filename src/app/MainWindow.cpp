#include "app/MainWindow.h"

#include "app/UiText.h"
#include "core/Der.h"
#include "core/Errors.h"
#include "core/KeyStore.h"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QCloseEvent>
#include <QComboBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QProgressBar>
#include <QPushButton>
#include <QRadioButton>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStackedWidget>
#include <QTabWidget>
#include <QTableWidget>
#include <QVBoxLayout>

#include <memory>

namespace fenc::ui {

namespace {

const QString kCipherFilter = QStringLiteral("加密文件 (*.fenc);;所有文件 (*)");
const QString kAnyFilter = QStringLiteral("所有文件 (*)");

std::wstring ws(const QString& s) { return s.toStdWString(); }

QString fpText(const QByteArray& fp)
{
    return fingerprintText(reinterpret_cast<const uint8_t*>(fp.constData()), size_t(fp.size()));
}

QByteArray fpBytes(const std::array<uint8_t, 32>& fp)
{
    return QByteArray(reinterpret_cast<const char*>(fp.data()), 32);
}

// 读取口令为 UTF-8 字节，并清零中间副本。
SecureBuffer passwordFrom(QLineEdit* edit)
{
    QByteArray u = edit->text().toUtf8();
    SecureBuffer b(reinterpret_cast<const uint8_t*>(u.constData()), size_t(u.size()));
    u.fill('\0');
    return b;
}

QPushButton* button(const QString& text, const char* name)
{
    auto* b = new QPushButton(text);
    b->setObjectName(QLatin1String(name));
    return b;
}

QLineEdit* pathEdit(const char* name)
{
    auto* e = new QLineEdit;
    e->setReadOnly(true);
    e->setObjectName(QLatin1String(name));
    return e;
}

QLineEdit* passwordEdit(const char* name)
{
    auto* e = new QLineEdit;
    e->setEchoMode(QLineEdit::Password);
    e->setObjectName(QLatin1String(name));
    e->setInputMethodHints(Qt::ImhSensitiveData | Qt::ImhNoPredictiveText);
    return e;
}

QWidget* row(QWidget* a, QWidget* b)
{
    auto* w = new QWidget;
    auto* l = new QHBoxLayout(w);
    l->setContentsMargins(0, 0, 0, 0);
    l->addWidget(a, 1);
    l->addWidget(b);
    return w;
}

QLabel* summaryLabel(const char* name)
{
    auto* l = new QLabel;
    l->setObjectName(QLatin1String(name));
    l->setWordWrap(true);
    l->setTextInteractionFlags(Qt::TextSelectableByMouse);
    l->setFrameShape(QFrame::StyledPanel);
    l->setMargin(8);
    l->setMinimumHeight(96);
    l->setAlignment(Qt::AlignTop | Qt::AlignLeft);
    return l;
}

QString summaryText(const QString& input, const QString& output, const QString& mode)
{
    QString size = QStringLiteral("—");
    QFileInfo fi(input);
    if (!input.isEmpty() && fi.isFile()) size = humanSize(quint64(fi.size()));
    auto orDash = [](const QString& s) { return s.isEmpty() ? QStringLiteral("—") : QDir::toNativeSeparators(s); };
    return QStringLiteral("源文件：%1\n文件大小：%2\n输出文件：%3\n模式：%4")
        .arg(orDash(input), size, orDash(output), mode.isEmpty() ? QStringLiteral("—") : mode);
}

QTableWidget* keyTable(const QStringList& headers, const char* name)
{
    auto* t = new QTableWidget(0, int(headers.size()));
    t->setObjectName(QLatin1String(name));
    t->setHorizontalHeaderLabels(headers);
    t->setSelectionBehavior(QAbstractItemView::SelectRows);
    t->setSelectionMode(QAbstractItemView::SingleSelection);
    t->setEditTriggers(QAbstractItemView::NoEditTriggers);
    t->verticalHeader()->hide();
    t->horizontalHeader()->setStretchLastSection(true);
    t->setWordWrap(false);
    return t;
}

} // namespace

MainWindow::MainWindow(const QString& dataDir, QWidget* parent)
    : QMainWindow(parent), registry_(dataDir)
{
    setWindowTitle(QStringLiteral("文件加密解密工具"));
    try {
        registry_.recoverFromKeyStore();
    } catch (const FencError&) {
        // 密钥存储不可用时仍可使用口令模式
    }

    auto* central = new QWidget;
    auto* layout = new QVBoxLayout(central);
    tabs_ = new QTabWidget;
    tabs_->setObjectName(QStringLiteral("tabs"));
    tabs_->addTab(buildEncryptTab(), QStringLiteral("加密"));
    tabs_->addTab(buildDecryptTab(), QStringLiteral("解密"));
    tabs_->addTab(buildKeysTab(), QStringLiteral("密钥管理"));
    layout->addWidget(tabs_, 1);
    layout->addWidget(buildProgressBox());
    setCentralWidget(central);
    resize(860, 680);

    connect(&runner_, &TaskRunner::stageChanged, this, &MainWindow::showStage);
    connect(&runner_, &TaskRunner::progress, this, &MainWindow::showProgress);
    connect(&runner_, &TaskRunner::finished, this, &MainWindow::onFinished);

    refreshKeyViews();
    updateEncryptSummary();
    updateDecryptSummary();
    setBusy(false);
}

MainWindow::~MainWindow()
{
    runner_.cancel();
    runner_.wait();
}

// ------------------------------------------------------------------ 布局

QWidget* MainWindow::buildEncryptTab()
{
    auto* page = new QWidget;
    auto* form = new QFormLayout(page);

    encInput_ = pathEdit("encInput");
    auto* browseIn = button(QStringLiteral("选择文件…"), "encBrowseInput");
    form->addRow(QStringLiteral("源文件："), row(encInput_, browseIn));

    encOutput_ = pathEdit("encOutput");
    auto* browseOut = button(QStringLiteral("另存为…"), "encBrowseOutput");
    form->addRow(QStringLiteral("输出文件："), row(encOutput_, browseOut));

    encModePassword_ = new QRadioButton(QStringLiteral("口令"));
    encModePassword_->setObjectName(QStringLiteral("encModePassword"));
    encModeRecipient_ = new QRadioButton(QStringLiteral("收件人公钥"));
    encModeRecipient_->setObjectName(QStringLiteral("encModeRecipient"));
    encModePassword_->setChecked(true);
    auto* modes = new QWidget;
    auto* ml = new QHBoxLayout(modes);
    ml->setContentsMargins(0, 0, 0, 0);
    ml->addWidget(encModePassword_);
    ml->addWidget(encModeRecipient_);
    ml->addStretch();
    form->addRow(QStringLiteral("加密方式："), modes);

    encCred_ = new QStackedWidget;
    // 口令页
    auto* pwPage = new QWidget;
    auto* pwForm = new QFormLayout(pwPage);
    pwForm->setContentsMargins(0, 0, 0, 0);
    encPass1_ = passwordEdit("encPass1");
    encPass2_ = passwordEdit("encPass2");
    encShowPass_ = new QCheckBox(QStringLiteral("显示口令"));
    encShowPass_->setObjectName(QStringLiteral("encShowPass"));
    pwForm->addRow(QStringLiteral("口令："), encPass1_);
    pwForm->addRow(QStringLiteral("确认口令："), encPass2_);
    pwForm->addRow(QString(), encShowPass_);
    auto* pwHint = new QLabel(QStringLiteral(
        "口令按输入原样使用（包括空格和中文），不能为空。忘记口令将无法恢复文件。"));
    pwHint->setWordWrap(true);
    pwForm->addRow(QString(), pwHint);
    encCred_->addWidget(pwPage);
    // 收件人页
    auto* rcPage = new QWidget;
    auto* rcForm = new QFormLayout(rcPage);
    rcForm->setContentsMargins(0, 0, 0, 0);
    encRecipient_ = new QComboBox;
    encRecipient_->setObjectName(QStringLiteral("encRecipient"));
    auto* importBtn = button(QStringLiteral("导入公钥…"), "encImport");
    rcForm->addRow(QStringLiteral("收件人："), row(encRecipient_, importBtn));
    encRecipientFp_ = new QLabel;
    encRecipientFp_->setObjectName(QStringLiteral("encRecipientFp"));
    encRecipientFp_->setWordWrap(true);
    encRecipientFp_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    rcForm->addRow(QStringLiteral("公钥指纹："), encRecipientFp_);
    encCred_->addWidget(rcPage);
    form->addRow(encCred_);

    encSummary_ = summaryLabel("encSummary");
    form->addRow(QStringLiteral("操作概要："), encSummary_);

    encStart_ = button(QStringLiteral("开始加密"), "encStart");
    encStart_->setDefault(true);
    form->addRow(QString(), encStart_);

    connect(browseIn, &QPushButton::clicked, this, &MainWindow::chooseEncryptInput);
    connect(browseOut, &QPushButton::clicked, this, &MainWindow::chooseEncryptOutput);
    connect(importBtn, &QPushButton::clicked, this, &MainWindow::importPublicKey);
    connect(encModePassword_, &QRadioButton::toggled, this, [this](bool pw) {
        encCred_->setCurrentIndex(pw ? 0 : 1);
        updateEncryptSummary();
    });
    connect(encShowPass_, &QCheckBox::toggled, this, [this](bool on) {
        const auto mode = on ? QLineEdit::Normal : QLineEdit::Password;
        encPass1_->setEchoMode(mode);
        encPass2_->setEchoMode(mode);
    });
    connect(encRecipient_, &QComboBox::currentIndexChanged, this, [this] {
        encRecipientFp_->setText(encRecipient_->currentData(Qt::UserRole + 1).toString());
        updateEncryptSummary();
    });
    connect(encStart_, &QPushButton::clicked, this, &MainWindow::startEncrypt);
    return page;
}

QWidget* MainWindow::buildDecryptTab()
{
    auto* page = new QWidget;
    auto* form = new QFormLayout(page);

    decInput_ = pathEdit("decInput");
    auto* browseIn = button(QStringLiteral("选择文件…"), "decBrowseInput");
    form->addRow(QStringLiteral("加密文件："), row(decInput_, browseIn));

    decDetected_ = new QLabel(QStringLiteral("请选择 .fenc 文件，程序会自动识别加密方式。"));
    decDetected_->setObjectName(QStringLiteral("decDetected"));
    decDetected_->setWordWrap(true);
    decDetected_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    form->addRow(QStringLiteral("识别结果："), decDetected_);

    decOutput_ = pathEdit("decOutput");
    auto* browseOut = button(QStringLiteral("另存为…"), "decBrowseOutput");
    form->addRow(QStringLiteral("输出文件："), row(decOutput_, browseOut));

    decCred_ = new QStackedWidget;
    auto* none = new QLabel(QStringLiteral("选择文件后在此输入所需凭据。"));
    decCred_->addWidget(none);
    auto* pwPage = new QWidget;
    auto* pwForm = new QFormLayout(pwPage);
    pwForm->setContentsMargins(0, 0, 0, 0);
    decPass_ = passwordEdit("decPass");
    decShowPass_ = new QCheckBox(QStringLiteral("显示口令"));
    decShowPass_->setObjectName(QStringLiteral("decShowPass"));
    pwForm->addRow(QStringLiteral("口令："), decPass_);
    pwForm->addRow(QString(), decShowPass_);
    decCred_->addWidget(pwPage);
    auto* keyPage = new QWidget;
    auto* keyForm = new QFormLayout(keyPage);
    keyForm->setContentsMargins(0, 0, 0, 0);
    decKey_ = new QComboBox;
    decKey_->setObjectName(QStringLiteral("decKey"));
    keyForm->addRow(QStringLiteral("私钥："), decKey_);
    decKeyHint_ = new QLabel;
    decKeyHint_->setObjectName(QStringLiteral("decKeyHint"));
    decKeyHint_->setWordWrap(true);
    keyForm->addRow(QString(), decKeyHint_);
    decCred_->addWidget(keyPage);
    form->addRow(QStringLiteral("凭据："), decCred_);

    decSummary_ = summaryLabel("decSummary");
    form->addRow(QStringLiteral("操作概要："), decSummary_);

    decStart_ = button(QStringLiteral("开始解密"), "decStart");
    form->addRow(QString(), decStart_);

    connect(browseIn, &QPushButton::clicked, this, &MainWindow::chooseDecryptInput);
    connect(browseOut, &QPushButton::clicked, this, &MainWindow::chooseDecryptOutput);
    connect(decShowPass_, &QCheckBox::toggled, this, [this](bool on) {
        decPass_->setEchoMode(on ? QLineEdit::Normal : QLineEdit::Password);
    });
    connect(decKey_, &QComboBox::currentIndexChanged, this, &MainWindow::updateDecryptSummary);
    connect(decStart_, &QPushButton::clicked, this, &MainWindow::startDecrypt);
    return page;
}

QWidget* MainWindow::buildKeysTab()
{
    auto* page = new QWidget;
    auto* layout = new QVBoxLayout(page);

    auto* info = new QLabel(QStringLiteral(
        "私钥保存在当前 Windows 账户的密钥存储（Microsoft Software Key Storage Provider）中，"
        "设置为不可导出，只能由本机当前账户使用。删除私钥或丢失本机账户后，"
        "用对应公钥加密的文件将无法解开。\n"
        "把“导出公钥”得到的 .der 文件发给要给你发送文件的人，并通过电话等其他渠道核对指纹。"));
    info->setWordWrap(true);
    layout->addWidget(info);

    auto* ownBox = new QGroupBox(QStringLiteral("我的密钥对（可用于解密）"));
    auto* ownLayout = new QVBoxLayout(ownBox);
    ownTable_ = keyTable({QStringLiteral("别名"), QStringLiteral("公钥指纹（SHA-256）"),
                          QStringLiteral("密钥标识")},
                         "ownTable");
    ownLayout->addWidget(ownTable_);
    auto* ownButtons = new QHBoxLayout;
    auto* gen = button(QStringLiteral("生成密钥对…"), "keyGenerate");
    auto* exp = button(QStringLiteral("导出公钥…"), "keyExport");
    auto* copyOwn = button(QStringLiteral("复制指纹"), "keyCopyOwn");
    auto* delOwn = button(QStringLiteral("删除…"), "keyDeleteOwn");
    for (auto* b : {gen, exp, copyOwn, delOwn}) ownButtons->addWidget(b);
    ownButtons->addStretch();
    ownLayout->addLayout(ownButtons);
    layout->addWidget(ownBox, 1);

    auto* rcBox = new QGroupBox(QStringLiteral("收件人公钥（可用于加密）"));
    auto* rcLayout = new QVBoxLayout(rcBox);
    recipTable_ = keyTable({QStringLiteral("别名"), QStringLiteral("公钥指纹（SHA-256）")},
                           "recipTable");
    rcLayout->addWidget(recipTable_);
    auto* rcButtons = new QHBoxLayout;
    auto* imp = button(QStringLiteral("导入公钥…"), "keyImport");
    auto* copyRc = button(QStringLiteral("复制指纹"), "keyCopyRecipient");
    auto* delRc = button(QStringLiteral("删除…"), "keyDeleteRecipient");
    for (auto* b : {imp, copyRc, delRc}) rcButtons->addWidget(b);
    rcButtons->addStretch();
    rcLayout->addLayout(rcButtons);
    layout->addWidget(rcBox, 1);

    keyButtons_ = {gen, exp, delOwn, imp, delRc};

    connect(gen, &QPushButton::clicked, this, &MainWindow::generateKey);
    connect(exp, &QPushButton::clicked, this, &MainWindow::exportPublicKey);
    connect(copyOwn, &QPushButton::clicked, this, [this] { copyFingerprint(ownTable_); });
    connect(delOwn, &QPushButton::clicked, this, &MainWindow::deleteOwnKey);
    connect(imp, &QPushButton::clicked, this, &MainWindow::importPublicKey);
    connect(copyRc, &QPushButton::clicked, this, [this] { copyFingerprint(recipTable_); });
    connect(delRc, &QPushButton::clicked, this, &MainWindow::deleteRecipient);
    return page;
}

QWidget* MainWindow::buildProgressBox()
{
    auto* box = new QGroupBox(QStringLiteral("进度"));
    auto* l = new QGridLayout(box);
    stageLabel_ = new QLabel(QStringLiteral("就绪"));
    stageLabel_->setObjectName(QStringLiteral("stageLabel"));
    stageLabel_->setWordWrap(true);
    bytesLabel_ = new QLabel;
    bytesLabel_->setObjectName(QStringLiteral("bytesLabel"));
    progressBar_ = new QProgressBar;
    progressBar_->setObjectName(QStringLiteral("progressBar"));
    progressBar_->setRange(0, 1000);
    progressBar_->setValue(0);
    progressBar_->setFormat(QStringLiteral("%p%"));
    cancelButton_ = button(QStringLiteral("取消"), "cancelButton");
    l->addWidget(stageLabel_, 0, 0, 1, 2);
    l->addWidget(bytesLabel_, 1, 0, 1, 2);
    l->addWidget(progressBar_, 2, 0);
    l->addWidget(cancelButton_, 2, 1);
    connect(cancelButton_, &QPushButton::clicked, this, [this] {
        runner_.cancel();
        stageLabel_->setText(QStringLiteral("正在取消…"));
        cancelButton_->setEnabled(false);
    });
    return box;
}

// ------------------------------------------------------------- 文件选择

void MainWindow::setEncryptInput(const QString& path)
{
    encInput_->setText(QDir::toNativeSeparators(path));
    encOutput_->setText(QDir::toNativeSeparators(path + QStringLiteral(".fenc")));
    updateEncryptSummary();
}

void MainWindow::chooseEncryptInput()
{
    const QString p = QFileDialog::getOpenFileName(this, QStringLiteral("选择要加密的文件"),
                                                   encInput_->text(), kAnyFilter);
    if (!p.isEmpty()) setEncryptInput(p);
}

void MainWindow::chooseEncryptOutput()
{
    const QString start = encOutput_->text().isEmpty() ? encInput_->text() : encOutput_->text();
    const QString p = QFileDialog::getSaveFileName(this, QStringLiteral("加密文件另存为"), start,
                                                   kCipherFilter, nullptr,
                                                   QFileDialog::DontConfirmOverwrite);
    if (!p.isEmpty()) {
        encOutput_->setText(QDir::toNativeSeparators(p));
        updateEncryptSummary();
    }
}

void MainWindow::setDecryptInput(const QString& path)
{
    decInput_->setText(QDir::toNativeSeparators(path));
    QString out = path;
    if (out.endsWith(QStringLiteral(".fenc"), Qt::CaseInsensitive))
        out.chop(5);
    else
        out += QStringLiteral(".dec");
    decOutput_->setText(QDir::toNativeSeparators(out));

    decInfo_.reset();
    decPass_->clear();
    try {
        decInfo_ = inspect(ws(path));
    } catch (const FencError& e) {
        decDetected_->setText(QStringLiteral("<span style='color:#b00020'>%1</span>")
                                  .arg(QString::fromUtf8(e.what()).toHtmlEscaped()));
        decCred_->setCurrentIndex(0);
        updateDecryptSummary();
        return;
    }
    const Header& h = decInfo_->header;
    QString text = QStringLiteral("v1 格式 · %1\n原始大小：%2")
                       .arg(h.mode == Mode::Password ? QStringLiteral("口令模式，请输入加密时设置的口令")
                                                     : QStringLiteral("收件人公钥模式，需要对应的私钥"),
                            humanSize(h.originalLength));
    if (h.mode == Mode::Recipient)
        text += QStringLiteral("\n收件人指纹：%1").arg(fpText(fpBytes(h.fingerprint)));
    if (!decInfo_->lengthConsistent)
        text += QStringLiteral("\n警告：文件长度与文件头不符，文件可能被截断或追加了数据。");
    decDetected_->setText(text);
    decCred_->setCurrentIndex(h.mode == Mode::Password ? 1 : 2);
    refreshKeyViews();
    updateDecryptSummary();
}

void MainWindow::chooseDecryptInput()
{
    const QString p = QFileDialog::getOpenFileName(this, QStringLiteral("选择要解密的文件"),
                                                   decInput_->text(), kCipherFilter);
    if (!p.isEmpty()) setDecryptInput(p);
}

void MainWindow::chooseDecryptOutput()
{
    const QString start = decOutput_->text().isEmpty() ? decInput_->text() : decOutput_->text();
    const QString p = QFileDialog::getSaveFileName(this, QStringLiteral("解密结果另存为"), start,
                                                   kAnyFilter, nullptr,
                                                   QFileDialog::DontConfirmOverwrite);
    if (!p.isEmpty()) {
        decOutput_->setText(QDir::toNativeSeparators(p));
        updateDecryptSummary();
    }
}

void MainWindow::updateEncryptSummary()
{
    QString mode;
    if (encModePassword_->isChecked()) {
        mode = modeText(Mode::Password);
    } else {
        mode = modeText(Mode::Recipient);
        if (encRecipient_->currentIndex() >= 0)
            mode += QStringLiteral("，收件人：") + encRecipient_->currentText();
    }
    encSummary_->setText(summaryText(encInput_->text(), encOutput_->text(), mode));
}

void MainWindow::updateDecryptSummary()
{
    QString mode;
    if (decInfo_) {
        mode = modeText(decInfo_->header.mode);
        if (decInfo_->header.mode == Mode::Recipient && decKey_->currentIndex() >= 0)
            mode += QStringLiteral("，私钥：") + decKey_->currentText();
    }
    decSummary_->setText(summaryText(decInput_->text(), decOutput_->text(), mode));
}

void MainWindow::refreshKeyViews()
{
    const QList<OwnKey> own = registry_.ownKeys();
    const QList<Recipient> rcs = registry_.recipients();

    ownTable_->setRowCount(int(own.size()));
    for (int i = 0; i < own.size(); ++i) {
        ownTable_->setItem(i, 0, new QTableWidgetItem(own[i].alias));
        ownTable_->setItem(i, 1, new QTableWidgetItem(fpText(own[i].fingerprint)));
        ownTable_->setItem(i, 2, new QTableWidgetItem(own[i].keyName));
        ownTable_->item(i, 0)->setData(Qt::UserRole, own[i].keyName);
    }
    ownTable_->resizeColumnsToContents();
    recipTable_->setRowCount(int(rcs.size()));
    for (int i = 0; i < rcs.size(); ++i) {
        recipTable_->setItem(i, 0, new QTableWidgetItem(rcs[i].alias));
        recipTable_->setItem(i, 1, new QTableWidgetItem(fpText(rcs[i].fingerprint)));
        recipTable_->item(i, 0)->setData(Qt::UserRole, rcs[i].fingerprint);
    }
    recipTable_->resizeColumnsToContents();

    // 加密收件人：导入的公钥以及本机密钥对（加密给自己）
    const QString prev = encRecipient_->currentData().toString();
    encRecipient_->blockSignals(true);
    encRecipient_->clear();
    for (const Recipient& r : rcs)
        encRecipient_->addItem(r.alias, QStringLiteral("rcp:") + QString::fromLatin1(r.fingerprint.toHex()));
    for (const OwnKey& k : own)
        encRecipient_->addItem(QStringLiteral("%1（本机密钥）").arg(k.alias), QStringLiteral("own:") + k.keyName);
    for (int i = 0; i < encRecipient_->count(); ++i) {
        const QString d = encRecipient_->itemData(i).toString();
        QByteArray fp;
        if (d.startsWith(QStringLiteral("rcp:"))) fp = QByteArray::fromHex(d.mid(4).toLatin1());
        for (const OwnKey& k : own)
            if (d == QStringLiteral("own:") + k.keyName) fp = k.fingerprint;
        encRecipient_->setItemData(i, fpText(fp), Qt::UserRole + 1);
    }
    const int idx = encRecipient_->findData(prev);
    encRecipient_->setCurrentIndex(idx >= 0 ? idx : (encRecipient_->count() ? 0 : -1));
    encRecipient_->blockSignals(false);
    encRecipientFp_->setText(encRecipient_->count()
                                 ? encRecipient_->currentData(Qt::UserRole + 1).toString()
                                 : QStringLiteral("尚无收件人。请先在“密钥管理”中导入对方的公钥。"));

    // 解密私钥：自动选中与文件收件人指纹一致的密钥
    decKey_->blockSignals(true);
    decKey_->clear();
    int match = -1;
    for (const OwnKey& k : own) {
        decKey_->addItem(k.alias, k.keyName);
        if (decInfo_ && decInfo_->header.mode == Mode::Recipient &&
            k.fingerprint == fpBytes(decInfo_->header.fingerprint))
            match = decKey_->count() - 1;
    }
    decKey_->setCurrentIndex(match >= 0 ? match : (decKey_->count() ? 0 : -1));
    decKey_->blockSignals(false);
    if (decInfo_ && decInfo_->header.mode == Mode::Recipient) {
        decKeyHint_->setText(match >= 0
                                 ? QStringLiteral("已自动选择与文件收件人指纹一致的私钥。")
                                 : QStringLiteral("本机没有与该文件收件人指纹一致的私钥，无法解密。"
                                                  "请确认文件是用你的公钥加密的。"));
    } else {
        decKeyHint_->clear();
    }
    updateEncryptSummary();
    updateDecryptSummary();
}

// ------------------------------------------------------------- 加解密

std::optional<std::pair<QString, bool>> MainWindow::resolveTarget(QString path, const QString& filter)
{
    for (;;) {
        if (!QFileInfo::exists(path) || !confirmDialogs_) return std::make_pair(path, false);
        QMessageBox box(QMessageBox::Warning, QStringLiteral("目标文件已存在"),
                        QStringLiteral("目标文件已存在：\n%1\n\n替换后原文件内容将被覆盖。")
                            .arg(QDir::toNativeSeparators(path)),
                        QMessageBox::NoButton, this);
        auto* replace = box.addButton(QStringLiteral("替换"), QMessageBox::DestructiveRole);
        auto* saveAs = box.addButton(QStringLiteral("另存为…"), QMessageBox::AcceptRole);
        box.addButton(QStringLiteral("取消"), QMessageBox::RejectRole);
        box.setDefaultButton(saveAs);
        box.exec();
        if (box.clickedButton() == replace) return std::make_pair(path, true);
        if (box.clickedButton() != saveAs) return std::nullopt;
        const QString p = QFileDialog::getSaveFileName(this, QStringLiteral("另存为"), path, filter,
                                                       nullptr, QFileDialog::DontConfirmOverwrite);
        if (p.isEmpty()) return std::nullopt;
        path = QDir::toNativeSeparators(p);
    }
}

bool MainWindow::confirmStart(const QString& title, const QString& summary)
{
    if (!confirmDialogs_) return true;
    return QMessageBox::question(this, title, summary + QStringLiteral("\n\n确认开始？"),
                                 QMessageBox::Ok | QMessageBox::Cancel) == QMessageBox::Ok;
}

void MainWindow::startEncrypt()
{
    if (runner_.busy()) return;
    const QString input = encInput_->text();
    if (input.isEmpty()) {
        QMessageBox::information(this, QStringLiteral("加密"), QStringLiteral("请先选择要加密的文件。"));
        return;
    }
    EncryptOptions opt;
    opt.input = ws(input);
    std::wstring keyName;
    if (encModePassword_->isChecked()) {
        opt.mode = Mode::Password;
        if (encPass1_->text().isEmpty()) {
            QMessageBox::warning(this, QStringLiteral("加密"), QStringLiteral("口令不能为空。"));
            return;
        }
        if (encPass1_->text() != encPass2_->text()) {
            QMessageBox::warning(this, QStringLiteral("加密"), QStringLiteral("两次输入的口令不一致。"));
            return;
        }
    } else {
        opt.mode = Mode::Recipient;
        const QString d = encRecipient_->currentData().toString();
        if (d.startsWith(QStringLiteral("own:"))) {
            keyName = ws(d.mid(4));
        } else if (d.startsWith(QStringLiteral("rcp:"))) {
            const QByteArray fp = QByteArray::fromHex(d.mid(4).toLatin1());
            for (const Recipient& r : registry_.recipients())
                if (r.fingerprint == fp) opt.recipientSpki.assign(r.spki.begin(), r.spki.end());
        }
        if (keyName.empty() && opt.recipientSpki.empty()) {
            QMessageBox::warning(this, QStringLiteral("加密"), QStringLiteral("请选择收件人公钥。"));
            return;
        }
    }

    const auto target = resolveTarget(encOutput_->text(), kCipherFilter);
    if (!target) return;
    encOutput_->setText(target->first);
    updateEncryptSummary();
    opt.output = ws(target->first);
    opt.overwrite = target->second;
    if (!confirmStart(QStringLiteral("确认加密"), encSummary_->text())) return;

    if (opt.mode == Mode::Password) opt.password = passwordFrom(encPass1_);
    auto shared = std::make_shared<EncryptOptions>(std::move(opt));
    const QString output = target->first;
    runJob(QStringLiteral("加密"),
           [shared, keyName](ProgressSink& sink) {
               if (!keyName.empty()) shared->recipientSpki = keystore::open(keyName).spki;
               encryptFile(*shared, sink);
               shared->password.clear();
           },
           [this, output] {
               encPass1_->clear();
               encPass2_->clear();
               if (confirmDialogs_)
                   QMessageBox::information(this, QStringLiteral("加密完成"),
                                            QStringLiteral("已生成加密文件：\n%1\n\n源文件保持不变。")
                                                .arg(output));
           });
}

void MainWindow::startDecrypt()
{
    if (runner_.busy()) return;
    const QString input = decInput_->text();
    if (input.isEmpty()) {
        QMessageBox::information(this, QStringLiteral("解密"), QStringLiteral("请先选择要解密的文件。"));
        return;
    }
    if (!decInfo_) {
        // 重新识别一次，给出具体原因
        setDecryptInput(input);
        if (!decInfo_) {
            QMessageBox::warning(this, QStringLiteral("解密"), decDetected_->text().remove(QRegularExpression(QStringLiteral("<[^>]*>"))));
            return;
        }
    }
    DecryptOptions opt;
    opt.input = ws(input);
    if (decInfo_->header.mode == Mode::Password) {
        if (decPass_->text().isEmpty()) {
            QMessageBox::warning(this, QStringLiteral("解密"), QStringLiteral("请输入口令。"));
            return;
        }
    } else {
        if (decKey_->currentIndex() < 0) {
            QMessageBox::warning(this, QStringLiteral("解密"),
                                 QStringLiteral("本机没有可用的私钥。该文件需要收件人的私钥才能解密。"));
            return;
        }
        opt.keyName = ws(decKey_->currentData().toString());
    }

    const auto target = resolveTarget(decOutput_->text(), kAnyFilter);
    if (!target) return;
    decOutput_->setText(target->first);
    updateDecryptSummary();
    opt.output = ws(target->first);
    opt.overwrite = target->second;
    if (!confirmStart(QStringLiteral("确认解密"), decSummary_->text())) return;

    if (decInfo_->header.mode == Mode::Password) opt.password = passwordFrom(decPass_);
    auto shared = std::make_shared<DecryptOptions>(std::move(opt));
    const QString output = target->first;
    runJob(QStringLiteral("解密"),
           [shared](ProgressSink& sink) {
               decryptFile(*shared, sink);
               shared->password.clear();
           },
           [this, output] {
               decPass_->clear();
               if (confirmDialogs_)
                   QMessageBox::information(this, QStringLiteral("解密完成"),
                                            QStringLiteral("已恢复文件：\n%1").arg(output));
           });
}

void MainWindow::runJob(const QString& label, TaskRunner::Job job, std::function<void()> onSuccess)
{
    jobLabel_ = label;
    onSuccess_ = std::move(onSuccess);
    progressBar_->setValue(0);
    bytesLabel_->clear();
    stageLabel_->setStyleSheet(QString());
    stageLabel_->setText(label + QStringLiteral("：准备中…"));
    setBusy(true);
    runner_.start(std::move(job));
}

void MainWindow::onFinished(bool ok, int code, const QString& message)
{
    setBusy(false);
    auto onSuccess = std::move(onSuccess_);
    onSuccess_ = nullptr;
    if (ok) {
        progressBar_->setValue(1000);
        stageLabel_->setStyleSheet(QStringLiteral("color:#1b5e20"));
        stageLabel_->setText(jobLabel_ + QStringLiteral("：已完成"));
        if (onSuccess) onSuccess();
    } else if (ErrorCode(code) == ErrorCode::Cancelled) {
        progressBar_->setValue(0);
        stageLabel_->setStyleSheet(QString());
        stageLabel_->setText(jobLabel_ + QStringLiteral("：已取消，未生成输出文件，原有文件保持不变"));
    } else {
        stageLabel_->setStyleSheet(QStringLiteral("color:#b00020"));
        stageLabel_->setText(jobLabel_ + QStringLiteral("失败：") + message);
        if (confirmDialogs_ && !closePending_)
            QMessageBox::critical(this, errorTitle(ErrorCode(code)),
                                  message + QStringLiteral("\n\n未生成输出文件，原有文件保持不变。"));
    }
    if (closePending_) close();
}

void MainWindow::setBusy(bool busy)
{
    encStart_->setEnabled(!busy);
    decStart_->setEnabled(!busy);
    for (auto* b : keyButtons_) b->setEnabled(!busy);
    cancelButton_->setEnabled(busy);
}

void MainWindow::showStage(int stage)
{
    stageLabel_->setText(jobLabel_ + QStringLiteral("：") + stageText(Stage(stage)));
}

void MainWindow::showProgress(qint64 done, qint64 total)
{
    progressBar_->setValue(total > 0 ? int(double(done) * 1000.0 / double(total)) : 1000);
    bytesLabel_->setText(QStringLiteral("已处理 %1 / 共 %2")
                             .arg(humanSize(quint64(done)), humanSize(quint64(total))));
}

void MainWindow::closeEvent(QCloseEvent* e)
{
    if (!runner_.busy()) {
        e->accept();
        return;
    }
    if (!closePending_) {
        if (confirmDialogs_ &&
            QMessageBox::question(this, QStringLiteral("正在处理"),
                                  QStringLiteral("文件仍在处理中。取消本次操作并退出？\n已写入的临时文件会被删除，原有文件保持不变。"),
                                  QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) {
            e->ignore();
            return;
        }
        closePending_ = true;
        runner_.cancel();
        stageLabel_->setText(QStringLiteral("正在取消并退出…"));
        cancelButton_->setEnabled(false);
    }
    e->ignore();
}

// ------------------------------------------------------------- 密钥管理

void MainWindow::generateKey()
{
    if (runner_.busy()) return;
    bool ok = false;
    const QString alias = QInputDialog::getText(
        this, QStringLiteral("生成密钥对"),
        QStringLiteral("为新的 RSA-3072 密钥对命名（例如“我的工作电脑”）：\n"
                       "私钥将保存在本机当前 Windows 账户中且不可导出。"),
        QLineEdit::Normal, QStringLiteral("我的密钥"), &ok).trimmed();
    if (!ok || alias.isEmpty()) return;
    auto result = std::make_shared<KeyInfo>();
    runJob(QStringLiteral("生成 RSA-3072 密钥对"),
           [result](ProgressSink&) { *result = keystore::generate(); },
           [this, result, alias] {
               OwnKey k{alias, QString::fromStdWString(result->keyName), fpBytes(result->fingerprint)};
               registry_.addOwnKey(k);
               refreshKeyViews();
               if (confirmDialogs_)
                   QMessageBox::information(this, QStringLiteral("密钥对已生成"),
                                            QStringLiteral("别名：%1\n指纹：%2\n\n可点击“导出公钥…”发给对方。")
                                                .arg(alias, fpText(k.fingerprint)));
           });
}

void MainWindow::exportPublicKey()
{
    const int r = ownTable_->currentRow();
    if (r < 0) {
        QMessageBox::information(this, QStringLiteral("导出公钥"), QStringLiteral("请先选择一个密钥对。"));
        return;
    }
    const QString keyName = ownTable_->item(r, 0)->data(Qt::UserRole).toString();
    const QString alias = ownTable_->item(r, 0)->text();
    KeyInfo info;
    try {
        info = keystore::open(ws(keyName));
    } catch (const FencError& e) {
        QMessageBox::critical(this, QStringLiteral("导出公钥"), QString::fromUtf8(e.what()));
        return;
    }
    const QString p = QFileDialog::getSaveFileName(
        this, QStringLiteral("导出公钥"), QDir::home().filePath(alias + QStringLiteral(".pub.der")),
        QStringLiteral("DER 公钥 (*.der)"));
    if (p.isEmpty()) return;
    QSaveFile f(p);
    const QByteArray der(reinterpret_cast<const char*>(info.spki.data()), int(info.spki.size()));
    if (!f.open(QIODevice::WriteOnly) || f.write(der) != der.size() || !f.commit()) {
        QMessageBox::critical(this, QStringLiteral("导出公钥"), QStringLiteral("写入文件失败：") + f.errorString());
        return;
    }
    QMessageBox::information(this, QStringLiteral("导出公钥"),
                             QStringLiteral("已导出 DER SubjectPublicKeyInfo 公钥：\n%1\n\n指纹：%2\n请通过其他渠道与对方核对指纹。")
                                 .arg(QDir::toNativeSeparators(p), fpText(fpBytes(info.fingerprint))));
}

void MainWindow::importPublicKey()
{
    const QString p = QFileDialog::getOpenFileName(this, QStringLiteral("导入收件人公钥"), QString(),
                                                   QStringLiteral("DER 公钥 (*.der);;所有文件 (*)"));
    if (p.isEmpty()) return;
    QFile f(p);
    if (!f.open(QIODevice::ReadOnly) || f.size() > 8192) {
        QMessageBox::critical(this, QStringLiteral("导入公钥"), QStringLiteral("无法读取文件，或文件过大，不是公钥。"));
        return;
    }
    const QByteArray der = f.readAll();
    QByteArray fp;
    try {
        const Bytes b(der.begin(), der.end());
        decodeSpki(b);
        fp = fpBytes(spkiFingerprint(b));
    } catch (const FencError& e) {
        QMessageBox::critical(this, QStringLiteral("导入公钥"), QString::fromUtf8(e.what()));
        return;
    }
    QString base = QFileInfo(p).completeBaseName();
    if (base.endsWith(QStringLiteral(".pub"))) base.chop(4);
    bool ok = false;
    const QString alias = QInputDialog::getText(
        this, QStringLiteral("导入公钥"),
        QStringLiteral("请与对方核对公钥指纹：\n%1\n\n确认无误后为该收件人命名：").arg(fpText(fp)),
        QLineEdit::Normal, base, &ok).trimmed();
    if (!ok || alias.isEmpty()) return;
    try {
        registry_.addRecipient(alias, der);
    } catch (const FencError& e) {
        QMessageBox::critical(this, QStringLiteral("导入公钥"), QString::fromUtf8(e.what()));
        return;
    }
    refreshKeyViews();
    const int idx = encRecipient_->findData(QStringLiteral("rcp:") + QString::fromLatin1(fp.toHex()));
    if (idx >= 0) encRecipient_->setCurrentIndex(idx);
}

void MainWindow::deleteOwnKey()
{
    const int r = ownTable_->currentRow();
    if (r < 0) return;
    const QString keyName = ownTable_->item(r, 0)->data(Qt::UserRole).toString();
    const QString alias = ownTable_->item(r, 0)->text();
    if (QMessageBox::warning(this, QStringLiteral("删除私钥"),
                             QStringLiteral("确定从本机删除密钥对“%1”？\n\n删除后，用该公钥加密的所有文件都将永远无法解密，且无法撤销。")
                                 .arg(alias),
                             QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
        return;
    try {
        keystore::remove(ws(keyName));
    } catch (const FencError& e) {
        QMessageBox::critical(this, QStringLiteral("删除私钥"), QString::fromUtf8(e.what()));
        return;
    }
    registry_.removeOwnKey(keyName);
    refreshKeyViews();
}

void MainWindow::deleteRecipient()
{
    const int r = recipTable_->currentRow();
    if (r < 0) return;
    const QByteArray fp = recipTable_->item(r, 0)->data(Qt::UserRole).toByteArray();
    if (QMessageBox::question(this, QStringLiteral("删除收件人"),
                              QStringLiteral("确定删除收件人“%1”的公钥？").arg(recipTable_->item(r, 0)->text()))
        != QMessageBox::Yes)
        return;
    registry_.removeRecipient(fp);
    refreshKeyViews();
}

void MainWindow::copyFingerprint(QTableWidget* table)
{
    const int r = table->currentRow();
    if (r >= 0) QApplication::clipboard()->setText(table->item(r, 1)->text());
}

} // namespace fenc::ui
