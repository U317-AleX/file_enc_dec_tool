// 性能测量：生成指定大小的随机文件，分别用两种模式往返并记录耗时、吞吐量和峰值内存。
// 用法：fenc_bench <工作目录> <MiB> [password|recipient|both]
#include "core/Engine.h"
#include "core/Errors.h"
#include "core/KeyStore.h"

#include <windows.h>
#include <psapi.h>

#include <chrono>
#include <cstdio>
#include <string>
#include <vector>

using namespace fenc;
using Clock = std::chrono::steady_clock;

namespace {

double peakMiB()
{
    PROCESS_MEMORY_COUNTERS pmc{};
    GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof pmc);
    return double(pmc.PeakWorkingSetSize) / (1024.0 * 1024.0);
}

double privateMiB()
{
    PROCESS_MEMORY_COUNTERS_EX pmc{};
    GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc), sizeof pmc);
    return double(pmc.PrivateUsage) / (1024.0 * 1024.0);
}

// 采样私有内存峰值（工作集包含文件缓存映射以外的页，私有内存更能反映缓冲区占用）
struct Sampler : ProgressSink {
    double peakPrivate = 0;
    void bytes(uint64_t, uint64_t) override
    {
        double p = privateMiB();
        if (p > peakPrivate) peakPrivate = p;
    }
};

bool compareFiles(const std::wstring& a, const std::wstring& b)
{
    HANDLE ha = CreateFileW(a.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    HANDLE hb = CreateFileW(b.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    bool same = ha != INVALID_HANDLE_VALUE && hb != INVALID_HANDLE_VALUE;
    std::vector<uint8_t> ba(1 << 20), bb(1 << 20);
    while (same) {
        DWORD na = 0, nb = 0;
        ReadFile(ha, ba.data(), DWORD(ba.size()), &na, nullptr);
        ReadFile(hb, bb.data(), DWORD(bb.size()), &nb, nullptr);
        if (na != nb || memcmp(ba.data(), bb.data(), na) != 0) same = false;
        if (na == 0) break;
    }
    if (ha != INVALID_HANDLE_VALUE) CloseHandle(ha);
    if (hb != INVALID_HANDLE_VALUE) CloseHandle(hb);
    return same;
}

void makeFile(const std::wstring& path, uint64_t mib)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    std::vector<uint8_t> buf(8 << 20);
    for (uint64_t done = 0; done < mib; done += 8) {
        const uint64_t n = std::min<uint64_t>(8, mib - done) << 20;
        randomBytes(buf.data(), size_t(n));
        DWORD w = 0;
        WriteFile(h, buf.data(), DWORD(n), &w, nullptr);
    }
    CloseHandle(h);
}

} // namespace

int wmain(int argc, wchar_t** argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: fenc_bench <dir> <MiB> [password|recipient|both]\n");
        return 2;
    }
    const std::wstring dir = argv[1];
    const uint64_t mib = std::stoull(argv[2]);
    const std::wstring which = argc > 3 ? argv[3] : L"both";
    const std::wstring src = dir + L"\\bench-src.bin";
    const std::wstring enc = dir + L"\\bench.fenc";
    const std::wstring dec = dir + L"\\bench-out.bin";

    try {
        printf("size_mib=%llu\n", (unsigned long long)mib);
        auto t0 = Clock::now();
        makeFile(src, mib);
        printf("generate_s=%.2f\n", std::chrono::duration<double>(Clock::now() - t0).count());

        KeyInfo key;
        const bool doPw = which == L"both" || which == L"password";
        const bool doRsa = which == L"both" || which == L"recipient";
        if (doRsa) key = keystore::generate();

        for (int m = 0; m < 2; ++m) {
            if ((m == 0 && !doPw) || (m == 1 && !doRsa)) continue;
            DeleteFileW(enc.c_str());
            DeleteFileW(dec.c_str());
            const char* name = m == 0 ? "password" : "recipient";
            Sampler s;
            EncryptOptions e;
            e.input = src;
            e.output = enc;
            if (m == 0) {
                e.mode = Mode::Password;
                e.password = SecureBuffer(reinterpret_cast<const uint8_t*>("bench pass"), 10);
            } else {
                e.mode = Mode::Recipient;
                e.recipientSpki = key.spki;
            }
            auto a = Clock::now();
            encryptFile(e, s);
            const double te = std::chrono::duration<double>(Clock::now() - a).count();

            DecryptOptions d;
            d.input = enc;
            d.output = dec;
            if (m == 0) d.password = SecureBuffer(reinterpret_cast<const uint8_t*>("bench pass"), 10);
            else d.keyName = key.keyName;
            a = Clock::now();
            decryptFile(d, s);
            const double td = std::chrono::duration<double>(Clock::now() - a).count();
            const bool same = compareFiles(src, dec);
            printf("%s encrypt_s=%.2f encrypt_MiBps=%.1f decrypt_s=%.2f decrypt_MiBps=%.1f identical=%s\n", name,
                   te, mib / te, td, mib / td, same ? "yes" : "NO");
            printf("%s peak_private_MiB=%.1f\n", name, s.peakPrivate);
        }
        printf("peak_working_set_MiB=%.1f\n", peakMiB());
        if (doRsa) keystore::remove(key.keyName);
    } catch (const FencError& e) {
        fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
    DeleteFileW(src.c_str());
    DeleteFileW(enc.c_str());
    DeleteFileW(dec.c_str());
    return 0;
}
