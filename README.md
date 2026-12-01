# 文件加密解密工具

C++17 + Qt 6 Widgets 编写的中文 Windows 桌面工具。可以用口令加密单个文件，也可以用收件人的 RSA-3072 公钥加密，由持有对应私钥的人解密。解密成功后，恢复文件与原件逐字节一致。密码操作全部调用 Windows 自带的 CNG（`bcrypt` / `ncrypt`）。

| 仓库信息 | 配置 |
| --- | --- |
| 本地工作树根目录 | `C:\Users\Alex\dev\cpp\U317-AleX\file_enc_dec_tool` |
| 本地分支及上游 | `main` 跟踪 `origin/main` |
| 远程仓库 | `origin`：`git@github.com:U317-AleX/file_enc_dec_tool.git`（拉取与推送） |

核对命令：`git rev-parse --show-toplevel`、`git branch -vv`、`git remote -v`。

## 1. 架构

```mermaid
flowchart TB
    subgraph UI["界面层 fenc_ui（Qt Widgets）"]
        MW["MainWindow<br/>加密 / 解密 / 密钥管理三个选项卡"]
        KR["KeyRegistry<br/>别名、指纹、密钥标识（settings.ini）"]
        TR["TaskRunner<br/>工作线程、进度信号、取消标志"]
    end
    subgraph CORE["核心层 fenc_core（不依赖 Qt）"]
        EN["Engine<br/>encryptFile / decryptFile / inspect"]
        FM["Format<br/>v1 文件头、nonce、AAD、记录数"]
        FI["FileIo<br/>InputFile 锁定读取<br/>AtomicOutput 临时文件与原子提交"]
        CN["Cng<br/>BCryptGenRandom、PBKDF2、AES-GCM、SHA-256"]
        KS["KeyStore<br/>NCrypt 持久化私钥、RSA-OAEP"]
        DR["Der<br/>SubjectPublicKeyInfo 编解码"]
    end
    MW -->|"start(Job)"| TR
    TR -->|"在工作线程调用"| EN
    EN -.->|"ProgressSink：阶段、字节数、是否取消"| TR
    TR -.->|"排队信号"| MW
    MW --> KR
    KR --> KS
    MW -->|"生成 / 删除 / 导出公钥"| KS
    EN --> FM
    EN --> FI
    EN --> CN
    EN --> KS
    KS --> DR
    KS --> CN
```

| 模块 | 源文件 | 职责 |
| --- | --- | --- |
| 界面 | `src/app/MainWindow.*` | 文件对话框、开始前的操作概要（源路径、大小、输出路径、模式）、覆盖确认、口令遮蔽、进度区、关闭时安全取消 |
| 后台任务 | `src/app/TaskRunner.*` | 在 `QThread` 中运行加解密和密钥生成；把阶段与进度经排队信号送回界面线程；同一时间只允许一项任务 |
| 设置 | `src/app/KeyRegistry.*` | 在 `%APPDATA%\FileEncDec\settings.ini` 中只记录别名、指纹和密钥标识；导入的收件人公钥以 DER 文件存放，加载时重新校验指纹 |
| 加解密流程 | `src/core/Engine.*` | 组合以下模块，按 1 MiB 分块顺序读、认证加密/解密、写出，最后提交 |
| 格式 | `src/core/Format.*` | v1 文件头的序列化与严格解析，记录数和每块长度的推导，nonce 与 AAD 构造 |
| 文件读写 | `src/core/FileIo.*` | 拒绝其他进程写入地打开源文件，或在无法锁定时检测变化；按卷序列号 + 128 位文件 ID 识别同一文件；在目标目录创建仅当前用户可读写的临时文件，成功后以不替换或校验后替换的方式原子重命名 |
| 密码操作 | `src/core/Cng.*` | CNG 句柄封装；`SecureBuffer` 在释放前清零 |
| 密钥管理 | `src/core/KeyStore.*`、`Der.*` | 在 Microsoft Software Key Storage Provider 中创建不可导出的 RSA-3072 私钥；公钥以 DER SubjectPublicKeyInfo 交换，指纹为其 SHA-256 |

界面层只通过 `Engine`、`KeyStore` 的函数接口调用核心层，核心层可以脱离界面单独测试（见第 5 节）。

## 2. 解密流程

```mermaid
flowchart TD
    A["选择 .fenc 文件"] --> B["inspect：读取 36 字节公共头<br/>校验魔数、版本、模式、头长度"]
    B -->|"不符"| X1["提示：不是本工具的文件 / 版本不支持"]
    B --> C["按头长度读取剩余部分，严格校验参数<br/>界面显示模式；RSA 模式自动选中指纹一致的私钥"]
    C --> D["用户输入口令或确认私钥，选择输出位置"]
    D --> E{"目标已存在？"}
    E -->|"是"| E1["替换 / 另存为 / 取消"]
    E1 -->|"取消"| Z["结束，不写任何文件"]
    E1 --> F
    E -->|"否"| F["确认操作概要后启动工作线程"]
    F --> G["以拒绝写入的方式打开输入<br/>检查密文总长度 = 头长 + 原始长度 + 记录数 × 16"]
    G -->|"不符"| FAIL
    G --> H["在目标目录创建临时文件 ~fenc-xxxx.tmp<br/>DACL 只授予当前用户；关闭即删除"]
    H --> I{"模式"}
    I -->|"口令"| J["PBKDF2-HMAC-SHA-256<br/>600,000 次、16 字节盐 → 32 字节密钥"]
    I -->|"公钥"| K["NCrypt 私钥 RSA-OAEP-SHA-256 解封文件密钥"]
    J --> L
    K --> L["逐块：nonce = 前缀‖序号；AAD = 头‖序号‖长度‖末块标志<br/>AES-256-GCM 验证标签后解密，写入临时文件"]
    L -->|"标签不符"| FAIL["凭据不匹配或文件损坏"]
    L -->|"用户取消"| CANCEL["已取消"]
    L --> M["确认无尾随数据、源文件未变化"]
    M --> N["FlushFileBuffers，恢复继承权限<br/>原子重命名为目标（替换前确认目标未被他人修改）"]
    N --> OK["显示完成"]
    FAIL --> CLEAN["截断并删除临时文件<br/>原有目标保持不变"]
    CANCEL --> CLEAN
```

明文只会写入临时文件。最后一块认证通过之前，目标路径不会出现任何内容。临时文件在创建时就设置了“关闭即删除”，因此即使进程被强制结束，系统也会删除它。

## 3. 从发布目录运行

发布目录 `dist\` 包含 `FileEncDec.exe`、Qt 6.11.3 运行库（Core、Gui、Widgets 等）、MinGW 13.1.0 运行库（`libgcc_s_seh-1.dll`、`libstdc++-6.dll`、`libwinpthread-1.dll`）、`platforms\qwindows.dll` 和 `translations\qt_zh_CN.qm`，约 37 MiB。

1. 把整个 `dist` 文件夹复制到 Windows 10（1809 及以上）或 Windows 11 x64 电脑，不需要安装 Qt。
2. 双击 `FileEncDec.exe`。
3. 程序设置保存在 `%APPDATA%\FileEncDec\`，私钥保存在当前 Windows 账户的密钥存储中。

### 示例一：口令模式

以 `D:\资料 备份\季度报告.pdf` 为例：

1. 在“加密”选项卡点击 **选择文件…**，选中 `季度报告.pdf`。输出文件自动填为 `D:\资料 备份\季度报告.pdf.fenc`。
2. “加密方式”选 **口令**，在“口令”和“确认口令”中输入相同口令，例如 `演示 口令 2026`。口令中的空格和中文按原样使用。
3. 核对“操作概要”，点击 **开始加密**，在确认框中点击 **OK**。进度区显示阶段、已处理字节和百分比，可随时点击 **取消**。
4. 完成后把 `.fenc` 文件发给对方，口令通过其他渠道告知。
5. 对方在“解密”选项卡点击 **选择文件…**，选中 `.fenc` 文件。“识别结果”显示“口令模式”。
6. 输出文件默认为去掉 `.fenc` 的原名。若与已有文件重名，可点击 **另存为…**，例如改为 `季度报告-恢复.pdf`。
7. 输入口令后点击 **开始解密**。
8. 在 PowerShell 中比较原件与恢复文件：

```powershell
Get-FileHash 'D:\资料 备份\季度报告.pdf', 'D:\资料 备份\季度报告-恢复.pdf' -Algorithm SHA256 |
  Format-Table Hash, Path -AutoSize
```

两行 `Hash` 相同即说明恢复成功。如果输入了错误口令，进度区会以红字显示“解密失败：凭据不匹配或文件损坏”，并弹出相同提示，不会生成输出文件。

### 示例二：收件人公钥模式

收件人为小王，发件人为小李：

1. **小王生成密钥对**：打开“密钥管理”选项卡，点击 **生成密钥对…**，输入别名，例如 `小王的笔记本`。
2. **小王导出公钥**：选中该密钥，点击 **导出公钥…**，保存为 `小王的笔记本.pub.der`，发给小李；同时点击 **复制指纹**，通过电话或聊天把指纹告诉小李。
3. **小李导入公钥**：在“密钥管理”点击 **导入公钥…**，选择 `小王的笔记本.pub.der`。对话框显示指纹，与小王核对一致后命名为 `小王`。
4. **小李加密**：在“加密”选项卡选择文件，“加密方式”选 **收件人公钥**，“收件人”选 `小王`，核对指纹后点击 **开始加密**。
5. **小王解密**：在“解密”选项卡选择收到的 `.fenc` 文件。“识别结果”显示“收件人公钥模式”和收件人指纹，“私钥”下拉框自动选中指纹一致的 `小王的笔记本`。选择输出位置后点击 **开始解密**。
6. 用 `Get-FileHash` 比较小李的原件与小王恢复的文件，方法同示例一。

私钥不可导出，只能在生成它的电脑和 Windows 账户中使用。在“密钥管理”中删除私钥，或者重装系统、删除账户之后，用对应公钥加密的文件将再也无法解开。

## 4. 从源码构建、测试和打包

| 项目 | 配置 |
| --- | --- |
| 系统 | Windows 11 25H2 x64 |
| 编译器 | Qt 官方 MinGW-w64 GCC 13.1.0（`%LOCALAPPDATA%\QtSdk-6.11.3\Tools\mingw1310_64`） |
| Qt | 6.11.3 Qt Base，前缀 `%LOCALAPPDATA%\QtSdk-6.11.3` |
| 构建工具 | `C:\mingw64\bin` 中的 CMake 4.4.2、Ninja 1.13.2、CTest |

在项目根目录打开 PowerShell：

```powershell
$qt = Join-Path $env:LOCALAPPDATA 'QtSdk-6.11.3'
$gccBin = Join-Path $qt 'Tools\mingw1310_64\bin'
$env:Path = "$gccBin;$qt\bin;$env:Path"

cmake -S . -B build-mingw13 -G Ninja -DCMAKE_BUILD_TYPE=Release `
  "-DCMAKE_CXX_COMPILER=$gccBin\g++.exe" "-DCMAKE_PREFIX_PATH=$qt"
cmake --build build-mingw13
ctest --test-dir build-mingw13 --output-on-failure
& ".\build-mingw13\FileEncDec.exe"
```

切换编译器时请使用新的构建目录，避免 CMake 复用缓存中的旧编译器。

打包：

```powershell
New-Item -ItemType Directory -Path dist
Copy-Item .\build-mingw13\FileEncDec.exe .\dist\
& "$qt\bin\windeployqt.exe" --release --no-opengl-sw --translations zh_CN .\dist\FileEncDec.exe
```

构建还会生成两个辅助工具，它们不放入发布目录：

- `fenc_bench.exe <目录> <MiB> [password|recipient|both]`：生成随机文件，测量往返耗时、吞吐量和峰值内存。
- `fenc_shots.exe <目录>`：驱动真实主窗口，生成 `docs\img\` 中的截图。

## 5. 测试

`ctest` 运行 8 个 Qt Test 套件，当前全部通过。

| 套件 | 内容 |
| --- | --- |
| `test_crypto` | SHA-256、PBKDF2-HMAC-SHA-256（RFC 7914 向量）、AES-256-GCM（GCM 规范用例 14）、篡改与零长度标签 |
| `test_format` | 文件头逐字节布局、所有字段的拒绝条件、记录数与末块长度（含 > 4 GiB 和 2³² 块边界）、nonce 与 AAD |
| `test_der` | 与 Windows crypt32 生成的 SubjectPublicKeyInfo 逐字节一致；拒绝 2048 位、尾随数据、截断、非最短长度、错误 OID |
| `test_keystore` | 生成后以新句柄重新打开、私钥不可导出、无关私钥解封失败、删除、设置中不含密钥材料、篡改的公钥文件不被加载 |
| `test_roundtrip` | 两种模式下空文件、1 字节、块长 −1 / 恰好一块 / +1、跨三块、全零数据，路径含中文和空格；同一口令加密两次密文不同；口令按字节精确匹配 |
| `test_tamper` | 错误口令、无关私钥、修改文件头各字段、修改封装密钥、修改标签和密文、交换块、重复块、截断、追加数据、缺末块；每次都检查已有目标未被修改、无临时文件 |
| `test_fileops` | 覆盖确认、同文件（大小写、`.`/`..` 别名、硬链接、8.3 短名）、加解密取消、临时文件 DACL、处理期间目标被创建或修改、源文件被锁定、源文件被修改、无写权限、磁盘空间不足、析构清理 |
| `test_ui` | 通过主窗口完成加解密、防重复启动、进度显示、错误口令提示、取消、处理中关闭窗口 |

以下项目需要手工验证：

- **跨账户使用公钥**：在账户 A 生成密钥并导出公钥；在账户 B 导入该公钥并加密；回到账户 A 解密成功；在账户 B 用自己的密钥解密，得到“所选私钥与文件的收件人指纹不一致”。
- **重启后使用密钥**：生成密钥后关闭程序，重启电脑，再次打开程序，确认密钥仍在列表中且可以解密。

## 6. 性能

测试环境：AMD Ryzen 7 6800HS，14.7 GiB 内存，KIOXIA KBG50ZNT512G NVMe SSD，Windows 11 25H2，Release 构建。测量方法为 `fenc_bench`，源文件、密文和输出都在同一块 SSD 上。峰值私有内存在每次进度回调时采样。

| 文件大小 | 模式 | 加密耗时 | 加密吞吐量 | 解密耗时 | 解密吞吐量 | 峰值私有内存 | 逐字节一致 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 100 MiB | 口令 | 0.31 s | 322 MiB/s | 0.31 s | 322 MiB/s | 2.4 MiB | 是 |
| 100 MiB | 公钥 | 0.12 s | 837 MiB/s | 0.13 s | 750 MiB/s | 2.4 MiB | 是 |
| 4.5 GiB | 口令 | 8.01 s | 575 MiB/s | 15.15 s | 304 MiB/s | 2.3 MiB | 是 |
| 4.5 GiB | 公钥 | 14.27 s | 323 MiB/s | 10.59 s | 435 MiB/s | 2.4 MiB | 是 |

整个进程的峰值工作集为 13.3–13.8 MiB，两种文件大小下基本相同，说明内存占用不随文件大小增长。口令模式每次需要约 0.2 s 做 PBKDF2，这部分时间在 100 MiB 时占比较大。4.5 GiB 时吞吐量的波动主要来自 SSD 写缓存和系统文件缓存。处理大文件期间，界面线程只接收约 25 次/秒的进度信号，可以正常移动窗口、查看进度和取消。

## 7. v1 密文格式

所有整数均为**大端序**。文件由文件头和若干条记录组成，没有其他内容。

### 7.1 公共头（36 字节）

| 偏移 | 长度 | 字段 | v1 取值 |
| --- | --- | --- | --- |
| 0 | 8 | 魔数 | `46 45 4E 43 0D 0A 1A 0A`（`FENC\r\n\x1A\n`） |
| 8 | 2 | 版本 | `0x0001` |
| 10 | 1 | 模式 | `1` 口令，`2` 收件人公钥 |
| 11 | 1 | 保留 | `0` |
| 12 | 4 | 文件头总长度 | 口令 58，公钥 455 |
| 16 | 8 | 原始文件长度 | 字节数 |
| 24 | 4 | 分块大小 | `0x00100000`（1 MiB） |
| 28 | 8 | nonce 前缀 | 每次加密由 `BCryptGenRandom` 新生成 |

### 7.2 口令模式参数（偏移 36 起，22 字节）

| 偏移 | 长度 | 字段 | v1 取值 |
| --- | --- | --- | --- |
| 36 | 1 | KDF | `1` = PBKDF2-HMAC-SHA-256 |
| 37 | 1 | 盐长度 | `16` |
| 38 | 4 | 迭代次数 | `600000`（`0x000927C0`） |
| 42 | 16 | 盐 | 每个文件新生成 |

密钥 = PBKDF2-HMAC-SHA-256(口令的 UTF-8 字节, 盐, 600000, 32 字节)。

### 7.3 收件人公钥模式参数（偏移 36 起，419 字节）

| 偏移 | 长度 | 字段 | v1 取值 |
| --- | --- | --- | --- |
| 36 | 1 | 封装算法 | `1` = RSA-OAEP，哈希与 MGF1 均为 SHA-256，标签为空 |
| 37 | 32 | 收件人指纹 | SHA-256(收件人 DER SubjectPublicKeyInfo) |
| 69 | 2 | 封装密钥长度 | `384` |
| 71 | 384 | 封装密钥 | RSA-3072 OAEP 加密的 32 字节随机文件密钥 |

公钥交换格式为 DER 编码的 X.509 SubjectPublicKeyInfo，算法为 `rsaEncryption`（OID 1.2.840.113549.1.1.1，参数 NULL），模数必须恰好 3072 位。

### 7.4 记录

设原始长度为 L、分块大小为 C，则记录数 N = max(1, ⌈L / C⌉)，N 不得超过 2³²。也就是说原始长度上限为 2³² × 1 MiB = 4 PiB。第 i 条记录（i 从 0 开始）的格式为：

```
密文(Pᵢ 字节) ‖ GCM 标签(16 字节)
```

除最后一条外 Pᵢ = C，最后一条 Pᵢ = L − (N−1)·C。空文件只有一条 P = 0 的记录，也就是只有 16 字节标签。

- 密钥：AES-256-GCM，使用 7.2 或 7.3 得到的 32 字节密钥
- nonce（96 位）：`nonce 前缀(8) ‖ uint32 大端 i`
- AAD：`完整序列化文件头 ‖ uint32 i ‖ uint32 Pᵢ ‖ uint8 末块标志(最后一条为 1，否则为 0)`

密文总长度必须等于 `文件头长度 + L + 16·N`。

### 7.5 解析与拒绝规则

1. 先读取 36 字节公共头，校验魔数、版本、模式、保留字节，并确认头长度与模式规定的值完全相等，之后才读取剩余部分。
2. 只接受 v1 规定的分块大小、KDF、盐长度、迭代次数、封装算法和封装密钥长度。其他值按“不支持的版本或参数”处理。
3. 根据原始长度算出 N，超过 2³² 则拒绝。密文总长度与公式不符时直接报告“凭据不匹配或文件损坏”。
4. 每块独立验证标签。文件头已全部纳入 AAD，所以修改头部任何字段都会导致第 0 块认证失败。序号、长度和末块标志也在 AAD 中，所以缺块、重排、重复以及截断在块边界处都会失败。
5. 最后一块之后若还有数据，按损坏处理。

## 8. 安全说明

- 随机盐、文件密钥和 nonce 前缀都由 `BCryptGenRandom` 生成，每次加密重新生成。同一密钥下每条记录的 nonce 互不相同，标签为完整的 16 字节。
- 口令输入框默认遮蔽，开启了 `ImhSensitiveData`。口令转为 UTF-8 后放入 `SecureBuffer`，中间副本立即清零，派生完成后清零。文件密钥和 CNG 密钥对象内存在释放前同样清零，CNG 句柄由 RAII 释放。
- 错误信息、日志和设置中都不包含口令、私钥或明文文件密钥。
- 密文中不保存原文件名或路径，输出目录完全由用户选择。
- 临时文件只授予当前用户访问权限，提交时改为继承目标目录的权限，与普通新建文件一致。

## 9. 目录结构

```
CMakeLists.txt            顶层工程：fenc_core、fenc_ui、FileEncDec、工具、测试
src/core/                 核心库（不依赖 Qt）
src/app/                  Qt 界面与 main.cpp
tests/                    Qt Test 套件，由 CTest 运行
tools/                    fenc_bench（性能）、fenc_shots（截图）
docs/img/                 界面截图
```
