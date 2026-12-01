#include "app/TaskRunner.h"

#include "core/Errors.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QThread>

#include <new>

namespace fenc::ui {

namespace {

class Sink : public ProgressSink {
public:
    Sink(TaskRunner* r, const std::atomic<bool>& cancel) : r_(r), cancel_(cancel) { timer_.start(); }

    void stage(Stage s) override { emit r_->stageChanged(int(s)); }

    void bytes(uint64_t done, uint64_t total) override
    {
        // 限制信号频率，避免大量小文件块淹没事件循环
        if (done == 0 || done == total || timer_.elapsed() >= 40) {
            timer_.restart();
            emit r_->progress(qint64(done), qint64(total));
        }
    }

    bool cancelled() override { return cancel_.load(); }

private:
    TaskRunner* r_;
    const std::atomic<bool>& cancel_;
    QElapsedTimer timer_;
};

} // namespace

TaskRunner::TaskRunner(QObject* parent) : QObject(parent) {}

TaskRunner::~TaskRunner()
{
    cancel();
    wait();
}

bool TaskRunner::start(Job job)
{
    if (thread_) return false;
    cancel_ = false;
    ok_ = false;
    code_ = int(ErrorCode::Ok);
    message_.clear();
    thread_ = QThread::create([this, job = std::move(job)] {
        Sink sink(this, cancel_);
        try {
            job(sink);
            ok_ = true;
        } catch (const FencError& e) {
            code_ = int(e.code());
            message_ = QString::fromUtf8(e.what());
        } catch (const std::bad_alloc&) {
            code_ = int(ErrorCode::CryptoFailed);
            message_ = QStringLiteral("内存不足");
        } catch (const std::exception& e) {
            code_ = int(ErrorCode::CryptoFailed);
            message_ = QString::fromUtf8(e.what());
        }
    });
    // 线程结束后在界面线程清理并发出 finished，此时 busy() 已为 false
    connect(thread_, &QThread::finished, this, [this] {
        thread_->deleteLater();
        thread_ = nullptr;
        emit finished(ok_, code_, message_);
    });
    thread_->start();
    return true;
}

void TaskRunner::cancel() { cancel_ = true; }

void TaskRunner::wait()
{
    if (thread_) thread_->wait();
}

void TaskRunner::waitAndDispatch()
{
    if (!thread_) return;
    thread_->wait();
    QCoreApplication::sendPostedEvents(this);
}

} // namespace fenc::ui
