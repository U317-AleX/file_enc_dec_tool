#pragma once

#include "core/Engine.h"

#include <QObject>
#include <QString>

#include <atomic>
#include <functional>

class QThread;

namespace fenc::ui {

// 在工作线程中执行一项任务（加解密、密钥生成），把阶段与进度经排队信号送回界面线程。
// 同一时间只运行一项任务。
class TaskRunner : public QObject {
    Q_OBJECT
public:
    using Job = std::function<void(ProgressSink&)>;

    explicit TaskRunner(QObject* parent = nullptr);
    ~TaskRunner() override;

    bool busy() const { return thread_ != nullptr; }
    bool start(Job job);
    void cancel();
    bool cancelRequested() const { return cancel_.load(); }
    // 阻塞等待当前任务结束（仅用于退出与测试）。
    void wait();
    // 等待结束并立即派发 finished 信号（测试与截图工具使用）。
    void waitAndDispatch();

signals:
    void stageChanged(int stage);
    void progress(qint64 done, qint64 total);
    // ok=false 时 code 为 ErrorCode，message 为面向用户的中文提示。
    void finished(bool ok, int code, const QString& message);

private:
    QThread* thread_ = nullptr;
    std::atomic<bool> cancel_{false};
    // 仅由工作线程写入，线程结束后在界面线程读取
    bool ok_ = false;
    int code_ = 0;
    QString message_;
};

} // namespace fenc::ui
