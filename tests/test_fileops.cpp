#include "TestUtil.h"

#include <QTemporaryDir>

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

using namespace fenc;
using namespace testutil;

namespace {

std::wstring currentUserSid()
{
    HANDLE tok = nullptr;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok);
    DWORD len = 0;
    GetTokenInformation(tok, TokenUser, nullptr, 0, &len);
    std::vector<uint8_t> buf(len);
    GetTokenInformation(tok, TokenUser, buf.data(), len, &len);
    CloseHandle(tok);
    LPWSTR s = nullptr;
    ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buf.data())->User.Sid, &s);
    std::wstring out(s);
    LocalFree(s);
    return out;
}

bool setDirSddl(const QString& dir, const std::wstring& sddl)
{
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr))
        return false;
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = nullptr;
    GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted);
    const std::wstring p = ws(dir);
    DWORD r = SetNamedSecurityInfoW(const_cast<LPWSTR>(p.c_str()), SE_FILE_OBJECT,
                                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                    nullptr, nullptr, dacl, nullptr);
    LocalFree(sd);
    return r == ERROR_SUCCESS;
}

} // namespace

class TestFileOps : public QObject {
    Q_OBJECT
    QTemporaryDir tmp_;
    QString p(const QString& n) const { return tmp_.filePath(n); }

    EncryptOptions opts(const QString& in, const QString& out, bool overwrite = false)
    {
        EncryptOptions o;
        o.input = ws(in);
        o.output = ws(out);
        o.overwrite = overwrite;
        o.password = pw("pw");
        return o;
    }

private slots:
    void initTestCase()
    {
        QVERIFY(tmp_.isValid());
        QVERIFY(writeAll(p(QStringLiteral("src.bin")), pattern(3 * v1::kChunkSize + 9)));
    }

    void cleanup() { QVERIFY2(tempFiles(tmp_.path()).isEmpty(), "存在临时文件残留"); }

    void existingTargetRequiresConfirmation()
    {
        const QString out = p(QStringLiteral("exists.fenc"));
        QVERIFY(writeAll(out, "keep me"));
        Sink s;
        QCOMPARE(codeOf([&] { encryptFile(opts(p(QStringLiteral("src.bin")), out), s); }), ErrorCode::TargetExists);
        QCOMPARE(readAll(out), QByteArray("keep me"));
        // 确认替换
        encryptFile(opts(p(QStringLiteral("src.bin")), out, true), s);
        QVERIFY(readAll(out).startsWith("FENC"));
    }

    void sameFileDetection()
    {
        const QString src = p(QStringLiteral("same.bin"));
        QVERIFY(writeAll(src, "same file content"));
        Sink s;
        auto run = [&](const QString& out) {
            return codeOf([&] { encryptFile(opts(src, out, true), s); });
        };
        QCOMPARE(run(src), ErrorCode::SameFile);
        QCOMPARE(run(src.toUpper()), ErrorCode::SameFile);              // 大小写不同
        QCOMPARE(run(tmp_.path() + QStringLiteral("/./sub/../same.bin")), ErrorCode::SameFile); // 路径别名
        // 硬链接
        const QString link = p(QStringLiteral("hardlink.bin"));
        QVERIFY(CreateHardLinkW(ws(link).c_str(), ws(src).c_str(), nullptr));
        QCOMPARE(run(link), ErrorCode::SameFile);
        // 8.3 短文件名（卷未启用短文件名时跳过）
        wchar_t shortPath[MAX_PATH];
        const std::wstring longP = ws(p(QStringLiteral("长文件名 with spaces.bin")));
        writeAll(QString::fromStdWString(longP), "x");
        if (GetShortPathNameW(longP.c_str(), shortPath, MAX_PATH) && longP != shortPath) {
            EncryptOptions o = opts(QString::fromStdWString(longP), QString::fromStdWString(shortPath), true);
            QCOMPARE(codeOf([&] { encryptFile(o, s); }), ErrorCode::SameFile);
        }
        QCOMPARE(readAll(src), QByteArray("same file content"));
        // 解密同样检查
        encryptPw(src, p(QStringLiteral("same.fenc")), "pw");
        QCOMPARE(codeOf([&] { decryptPw(p(QStringLiteral("same.fenc")), p(QStringLiteral("same.fenc")), "pw", true); }),
                 ErrorCode::SameFile);
    }

    void cancelKeepsTarget()
    {
        const QString out = p(QStringLiteral("cancel.fenc"));
        QVERIFY(writeAll(out, "old"));
        EncryptOptions o = opts(p(QStringLiteral("src.bin")), out, true);
        Sink s;
        uint64_t seen = 0;
        s.onBytes = [&](uint64_t d, uint64_t) { seen = d; };
        s.shouldCancel = [&] { return seen >= 2 * v1::kChunkSize; };
        QCOMPARE(codeOf([&] { encryptFile(o, s); }), ErrorCode::Cancelled);
        QCOMPARE(readAll(out), QByteArray("old"));

        // 解密中途取消
        encryptPw(p(QStringLiteral("src.bin")), p(QStringLiteral("c.fenc")), "pw");
        DecryptOptions d;
        d.input = ws(p(QStringLiteral("c.fenc")));
        d.output = ws(p(QStringLiteral("c.out")));
        d.password = pw("pw");
        seen = 0;
        QCOMPARE(codeOf([&] { decryptFile(d, s); }), ErrorCode::Cancelled);
        QVERIFY(!QFile::exists(p(QStringLiteral("c.out"))));
    }

    void tempFileIsPrivate()
    {
        EncryptOptions o = opts(p(QStringLiteral("src.bin")), p(QStringLiteral("acl.fenc")));
        Sink s;
        bool checked = false;
        const std::wstring me = currentUserSid();
        s.onBytes = [&](uint64_t d, uint64_t) {
            if (checked || d == 0) return;
            const QStringList t = tempFiles(tmp_.path());
            QCOMPARE(t.size(), 1);
            const std::wstring path = ws(p(t[0]));
            PSECURITY_DESCRIPTOR sd = nullptr;
            PACL dacl = nullptr;
            QCOMPARE(GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr,
                                           nullptr, &dacl, nullptr, &sd),
                     DWORD(ERROR_SUCCESS));
            SECURITY_DESCRIPTOR_CONTROL ctl = 0;
            DWORD rev = 0;
            GetSecurityDescriptorControl(sd, &ctl, &rev);
            QVERIFY(ctl & SE_DACL_PROTECTED); // 不继承父目录权限
            QCOMPARE(int(dacl->AceCount), 1);
            ACCESS_ALLOWED_ACE* ace = nullptr;
            GetAce(dacl, 0, reinterpret_cast<void**>(&ace));
            QCOMPARE(int(ace->Header.AceType), int(ACCESS_ALLOWED_ACE_TYPE));
            LPWSTR sid = nullptr;
            ConvertSidToStringSidW(reinterpret_cast<PSID>(&ace->SidStart), &sid);
            QCOMPARE(QString::fromWCharArray(sid), QString::fromStdWString(me));
            LocalFree(sid);
            LocalFree(sd);
            checked = true;
        };
        encryptFile(o, s);
        QVERIFY(checked);
        // 提交后恢复为继承目录权限
        PSECURITY_DESCRIPTOR sd = nullptr;
        PACL dacl = nullptr;
        GetNamedSecurityInfoW(ws(p(QStringLiteral("acl.fenc"))).c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                              nullptr, nullptr, &dacl, nullptr, &sd);
        SECURITY_DESCRIPTOR_CONTROL ctl = 0;
        DWORD rev = 0;
        GetSecurityDescriptorControl(sd, &ctl, &rev);
        QVERIFY(!(ctl & SE_DACL_PROTECTED));
        LocalFree(sd);
    }

    void targetCreatedDuringProcessing()
    {
        const QString out = p(QStringLiteral("race-new.fenc"));
        EncryptOptions o = opts(p(QStringLiteral("src.bin")), out);
        Sink s;
        s.onBytes = [&](uint64_t d, uint64_t) {
            if (d == v1::kChunkSize) writeAll(out, "created by another process");
        };
        QCOMPARE(codeOf([&] { encryptFile(o, s); }), ErrorCode::TargetExists);
        QCOMPARE(readAll(out), QByteArray("created by another process"));
    }

    void targetModifiedAfterConfirmation()
    {
        const QString out = p(QStringLiteral("race-mod.fenc"));
        QVERIFY(writeAll(out, "version 1"));
        EncryptOptions o = opts(p(QStringLiteral("src.bin")), out, true);
        Sink s;
        s.onBytes = [&](uint64_t d, uint64_t) {
            if (d == v1::kChunkSize) {
                Sleep(20); // 保证修改时间变化
                writeAll(out, "version 2 written by another process");
            }
        };
        QCOMPARE(codeOf([&] { encryptFile(o, s); }), ErrorCode::TargetChanged);
        QCOMPARE(readAll(out), QByteArray("version 2 written by another process"));
    }

    void inputIsLockedDuringProcessing()
    {
        const QString src = p(QStringLiteral("src.bin"));
        EncryptOptions o = opts(src, p(QStringLiteral("lock.fenc")));
        Sink s;
        DWORD err = 0;
        s.onBytes = [&](uint64_t d, uint64_t) {
            if (d != v1::kChunkSize) return;
            HANDLE h = CreateFileW(ws(src).c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                   OPEN_EXISTING, 0, nullptr);
            err = h == INVALID_HANDLE_VALUE ? GetLastError() : 0;
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        };
        encryptFile(o, s);
        QCOMPARE(err, DWORD(ERROR_SHARING_VIOLATION));
    }

    void inputChangedWhileUnlocked()
    {
        // 另一个程序已以写方式打开源文件：无法锁定，退而检测变化
        const QString src = p(QStringLiteral("busy.bin"));
        QVERIFY(writeAll(src, pattern(3 * v1::kChunkSize)));
        HANDLE w = CreateFileW(ws(src).c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, OPEN_EXISTING, 0, nullptr);
        QVERIFY(w != INVALID_HANDLE_VALUE);
        EncryptOptions o = opts(src, p(QStringLiteral("busy.fenc")));
        Sink s;
        s.onBytes = [&](uint64_t d, uint64_t) {
            if (d != v1::kChunkSize) return;
            Sleep(20);
            DWORD n = 0;
            SetFilePointer(w, 0, nullptr, FILE_BEGIN);
            WriteFile(w, "CHANGED", 7, &n, nullptr);
        };
        QCOMPARE(codeOf([&] { encryptFile(o, s); }), ErrorCode::InputChanged);
        CloseHandle(w);
        QVERIFY(!QFile::exists(p(QStringLiteral("busy.fenc"))));
    }

    void noWritePermission()
    {
        const QString dir = p(QStringLiteral("只读目录"));
        QVERIFY(QDir().mkpath(dir));
        // 当前用户只能读取和遍历，不能在目录中创建文件
        const std::wstring sid = currentUserSid();
        QVERIFY(setDirSddl(dir, L"D:P(A;OICI;FRFX;;;" + sid + L")"));
        Sink s;
        const ErrorCode c = codeOf([&] { encryptFile(opts(p(QStringLiteral("src.bin")), dir + QStringLiteral("/x.fenc")), s); });
        QVERIFY(setDirSddl(dir, L"D:P(A;OICI;FA;;;" + sid + L")"));
        QCOMPARE(c, ErrorCode::OutputAccessDenied);
        QVERIFY(QDir(dir).entryList(QDir::Files | QDir::Hidden).isEmpty());
    }

    void diskFull()
    {
        // 预分配比剩余空间多 1 GiB 的输出，触发真实的 ERROR_DISK_FULL
        ULARGE_INTEGER freeBytes{};
        QVERIFY(GetDiskFreeSpaceExW(ws(tmp_.path()).c_str(), &freeBytes, nullptr, nullptr));
        const uint64_t want = freeBytes.QuadPart + (1ull << 30);
        InputFile in(ws(p(QStringLiteral("src.bin"))));
        QCOMPARE(codeOf([&] { AtomicOutput out(ws(p(QStringLiteral("huge.fenc"))), false, in.identity(), want); }),
                 ErrorCode::DiskFull);
        QVERIFY(!QFile::exists(p(QStringLiteral("huge.fenc"))));
    }

    void abortRemovesTemp()
    {
        InputFile in(ws(p(QStringLiteral("src.bin"))));
        QString temp;
        {
            AtomicOutput out(ws(p(QStringLiteral("abort.bin"))), false, in.identity(), 10);
            out.write(reinterpret_cast<const uint8_t*>("secret"), 6);
            temp = QString::fromStdWString(out.tempPath());
            QVERIFY(QFile::exists(temp));
        }
        QVERIFY(!QFile::exists(temp));
        QVERIFY(!QFile::exists(p(QStringLiteral("abort.bin"))));
    }

    void inputErrors()
    {
        Sink s;
        QCOMPARE(codeOf([&] { encryptFile(opts(tmp_.path(), p(QStringLiteral("d.fenc"))), s); }),
                 ErrorCode::InvalidArgument);
        QCOMPARE(codeOf([&] { encryptFile(opts(p(QStringLiteral("missing.bin")), p(QStringLiteral("m.fenc"))), s); }),
                 ErrorCode::InputOpenFailed);
        QCOMPARE(codeOf([&] { encryptFile(opts(p(QStringLiteral("src.bin")), p(QStringLiteral("no/such/dir/x.fenc"))), s); }),
                 ErrorCode::OutputWriteFailed);
        QVERIFY(QDir().mkpath(p(QStringLiteral("adir"))));
        QCOMPARE(codeOf([&] { encryptFile(opts(p(QStringLiteral("src.bin")), p(QStringLiteral("adir"))), s); }),
                 ErrorCode::InvalidArgument);
    }
};

QTEST_GUILESS_MAIN(TestFileOps)
#include "test_fileops.moc"
