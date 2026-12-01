"""生成文档用图：架构图、类图、解密流程图。用法：python docs/scripts/diagrams.py"""
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

plt.rcParams["font.family"] = ["Microsoft YaHei", "SimHei"]
OUT = Path(__file__).resolve().parents[1] / "img"
OUT.mkdir(parents=True, exist_ok=True)

INK = "#1f2937"
UI_FILL, UI_EDGE = "#e8f0fe", "#3b6fd8"
CORE_FILL, CORE_EDGE = "#e7f6ec", "#2e8b57"
SYS_FILL, SYS_EDGE = "#f3f4f6", "#6b7280"
BAD_FILL, BAD_EDGE = "#fdecea", "#c62828"


def box(ax, x, y, w, h, title, body="", fill=UI_FILL, edge=UI_EDGE, size=11, shape="round"):
    style = "round,pad=0.02,rounding_size=0.12" if shape == "round" else "square,pad=0.02"
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle=style, fc=fill, ec=edge, lw=1.6))
    if body:
        ax.text(x + w / 2, y + h - 0.28, title, ha="center", va="top", fontsize=size, weight="bold", color=INK)
        ax.text(x + w / 2, y + h - 0.68, body, ha="center", va="top", fontsize=size - 2.5, color=INK, linespacing=1.45)
    else:
        ax.text(x + w / 2, y + h / 2, title, ha="center", va="center", fontsize=size, color=INK, linespacing=1.4)


def arrow(ax, p, q, text="", dashed=False, color=INK, rad=0.0, tpos=0.5, toff=(0, 0.18), fs=8.5):
    ax.add_patch(FancyArrowPatch(p, q, arrowstyle="-|>", mutation_scale=13, lw=1.3, color=color,
                                 linestyle="--" if dashed else "-", connectionstyle=f"arc3,rad={rad}",
                                 shrinkA=2, shrinkB=2))
    if text:
        mx = p[0] + (q[0] - p[0]) * tpos + toff[0]
        my = p[1] + (q[1] - p[1]) * tpos + toff[1]
        ax.text(mx, my, text, ha="center", va="center", fontsize=fs, color=color,
                bbox=dict(fc="white", ec="none", pad=1.0))


def path_arrow(ax, pts, color=INK, dashed=False):
    xs, ys = zip(*pts[:-1])
    ax.plot(xs, ys, color=color, lw=1.3, ls="--" if dashed else "-")
    arrow(ax, pts[-2], pts[-1], color=color, dashed=dashed)


def canvas(w, h):
    fig, ax = plt.subplots(figsize=(w, h))
    ax.set_xlim(0, w)
    ax.set_ylim(0, h)
    ax.axis("off")
    return fig, ax


def save(fig, name):
    fig.savefig(OUT / name, dpi=200, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print("saved", OUT / name)


def architecture():
    fig, ax = canvas(12, 8.6)
    # 分层背景
    ax.add_patch(FancyBboxPatch((0.2, 5.55), 11.6, 2.85, boxstyle="round,pad=0.02,rounding_size=0.2",
                                fc="#f7faff", ec=UI_EDGE, lw=1, ls="--"))
    ax.text(0.45, 8.15, "界面层 fenc_ui（Qt Widgets，界面线程 + 工作线程）", fontsize=11, color=UI_EDGE, weight="bold")
    ax.add_patch(FancyBboxPatch((0.2, 0.95), 11.6, 4.3, boxstyle="round,pad=0.02,rounding_size=0.2",
                                fc="#f6fbf7", ec=CORE_EDGE, lw=1, ls="--"))
    ax.text(0.45, 5.0, "核心层 fenc_core（标准 C++17，不依赖 Qt，可独立测试）", fontsize=11, color=CORE_EDGE, weight="bold")

    box(ax, 0.5, 5.8, 3.4, 2.1, "MainWindow", "加密 / 解密 / 密钥管理选项卡\n文件对话框、操作概要\n覆盖确认、进度区、取消")
    box(ax, 4.9, 6.45, 2.7, 1.45, "TaskRunner", "QThread 工作线程\n排队信号回传进度、取消标志", size=10.5)
    box(ax, 8.2, 5.8, 3.3, 2.1, "KeyRegistry", "settings.ini：别名、指纹\n密钥标识\n收件人公钥 DER 文件")

    box(ax, 4.45, 3.15, 3.6, 1.55, "Engine", "encryptFile / decryptFile\ninspect（只读文件头）", CORE_FILL, CORE_EDGE)
    box(ax, 0.5, 1.2, 2.55, 1.6, "Format", "v1 文件头\nnonce、AAD、记录数", CORE_FILL, CORE_EDGE)
    box(ax, 3.3, 1.2, 2.55, 1.6, "FileIo", "InputFile 锁定读取\nAtomicOutput 原子提交", CORE_FILL, CORE_EDGE)
    box(ax, 6.1, 1.2, 2.55, 1.6, "Cng", "随机数、PBKDF2\nAES-256-GCM、SHA-256", CORE_FILL, CORE_EDGE)
    box(ax, 8.9, 1.2, 2.6, 1.6, "KeyStore + Der", "NCrypt 持久化私钥\nRSA-OAEP、SPKI 编解码", CORE_FILL, CORE_EDGE)

    box(ax, 0.5, 0.05, 5.35, 0.65, "Windows 文件系统 API（CreateFileW、SetFileInformationByHandle）", fill=SYS_FILL, edge=SYS_EDGE, size=9)
    box(ax, 6.1, 0.05, 5.4, 0.65, "Windows CNG（bcrypt.dll / ncrypt.dll，用户密钥存储）", fill=SYS_FILL, edge=SYS_EDGE, size=9)

    arrow(ax, (3.9, 7.45), (4.9, 7.45), "start(Job)", toff=(0, 0.2), fs=8)
    arrow(ax, (4.9, 6.85), (3.9, 6.85), "finished\nprogress", dashed=True, toff=(0, -0.32), fs=8)
    arrow(ax, (3.9, 6.05), (8.2, 6.05), "增删查密钥", tpos=0.78, toff=(0, 0.17), fs=8.5)
    arrow(ax, (6.6, 6.45), (6.6, 4.7), "工作线程中调用", tpos=0.62, toff=(0.85, 0))
    arrow(ax, (5.6, 4.7), (5.6, 6.45), "", dashed=True)
    ax.text(5.0, 5.25, "ProgressSink", fontsize=8.5, color=INK, ha="center", bbox=dict(fc="white", ec="none", pad=1))
    arrow(ax, (9.85, 5.8), (10.2, 2.8), "生成 / 删除\n导出公钥", tpos=0.45, toff=(0.55, 0))
    arrow(ax, (4.6, 3.2), (1.8, 2.8))
    arrow(ax, (5.6, 3.15), (4.6, 2.8))
    arrow(ax, (6.9, 3.15), (7.4, 2.8))
    arrow(ax, (8.05, 3.6), (9.4, 2.8), "解封 / 封装", toff=(0.35, 0.15))
    for x in (4.6, 7.4, 10.2):
        arrow(ax, (x, 1.2), (x, 0.7))
    save(fig, "arch.png")


def classes():
    fig, ax = canvas(12.5, 8.4)
    ax.set_ylim(-1.1, 8.6)
    fig.set_size_inches(12.5, 9.7)

    def cls(x, y, w, name, attrs, ops, fill=CORE_FILL, edge=CORE_EDGE):
        lh = 0.27
        h = 0.45 + lh * (len(attrs) + len(ops)) + 0.25
        ax.add_patch(FancyBboxPatch((x, y - h), w, h, boxstyle="square,pad=0", fc=fill, ec=edge, lw=1.4))
        ax.text(x + w / 2, y - 0.23, name, ha="center", va="center", fontsize=10.5, weight="bold", color=INK)
        yy = y - 0.45
        ax.plot([x, x + w], [yy, yy], color=edge, lw=1)
        for a in attrs:
            yy -= lh
            ax.text(x + 0.1, yy + 0.06, a, fontsize=8, va="center", color=INK, family=["Consolas", "Microsoft YaHei"])
        yy -= 0.12
        ax.plot([x, x + w], [yy, yy], color=edge, lw=1)
        for o in ops:
            yy -= lh
            ax.text(x + 0.1, yy + 0.08, o, fontsize=8, va="center", color=INK, family=["Consolas", "Microsoft YaHei"])
        return (x, y - h, w, h)

    mw = cls(0.2, 8.2, 3.9, "MainWindow : QMainWindow",
             ["- registry_ : KeyRegistry", "- runner_ : TaskRunner", "- decInfo_ : optional<CipherInfo>"],
             ["+ startEncrypt() / startDecrypt()", "+ generateKey() / importPublicKey()", "# closeEvent(QCloseEvent*)"],
             UI_FILL, UI_EDGE)
    tr = cls(4.5, 8.2, 3.6, "TaskRunner : QObject",
             ["- thread_ : QThread*", "- cancel_ : atomic<bool>"],
             ["+ start(Job) : bool", "+ cancel()", "«signal» progress / finished"], UI_FILL, UI_EDGE)
    kr = cls(8.5, 8.2, 3.8, "KeyRegistry",
             ["- own_ : QList<OwnKey>", "- recipients_ : QList<Recipient>"],
             ["+ addOwnKey() / removeOwnKey()", "+ addRecipient(alias, spki)", "+ recoverFromKeyStore()"], UI_FILL, UI_EDGE)

    ps = cls(4.5, 5.55, 3.6, "«interface» ProgressSink",
             [], ["+ stage(Stage) «virtual»", "+ bytes(done, total) «virtual»", "+ cancelled() : bool «virtual»"])
    sk = cls(0.2, 5.55, 3.9, "Sink（TaskRunner 内部）",
             ["- timer_ : QElapsedTimer"], ["+ stage / bytes / cancelled «override»"], UI_FILL, UI_EDGE)
    en = cls(8.5, 5.55, 3.8, "Engine（命名空间函数）",
             [], ["+ encryptFile(EncryptOptions, Sink&)", "+ decryptFile(DecryptOptions, Sink&)", "+ inspect(path) : CipherInfo"])

    inf = cls(0.2, 3.1, 2.9, "InputFile",
              ["- h_ : HANDLE", "- state_ : FileState"], ["+ read() / readExact()", "+ verifyUnchanged()"])
    ao = cls(3.3, 3.1, 3.0, "AtomicOutput",
             ["- temp_, target_ : wstring", "- expectedTarget_"], ["+ write(p, n)", "+ commit() / abort()"])
    gcm = cls(6.5, 3.1, 2.7, "AesGcm",
              ["- key_ : BCRYPT_KEY_HANDLE"], ["+ encrypt(nonce, aad, ...)", "+ decrypt(...) 验证标签"])
    sb = cls(9.4, 3.1, 2.9, "SecureBuffer",
             ["- data_ : uint8_t*", "- size_ : size_t"], ["+ clear() 清零并释放", "禁止复制，仅可移动"])
    hd = cls(3.3, 1.05, 3.0, "Header", ["mode, originalLength, noncePrefix", "salt / fingerprint, wrappedKey"], ["+ serialize() : Bytes"])
    fe = cls(6.5, 1.05, 2.7, "FencError : runtime_error", ["- code_ : ErrorCode"], ["+ code()"])

    def mid(b, side):
        x, y, w, h = b
        return {"t": (x + w / 2, y + h), "b": (x + w / 2, y), "l": (x, y + h / 2), "r": (x + w, y + h / 2)}[side]

    # 组合（实心菱形用文字标注）
    arrow(ax, mid(mw, "r"), mid(tr, "l"), "组合 1", toff=(0, 0.2))
    arrow(ax, (4.1, 7.95), (8.5, 7.95), "", rad=-0.18)
    ax.text(6.3, 8.38, "组合 1（KeyRegistry）", fontsize=8, ha="center", color=INK)
    # 继承/实现
    ax.add_patch(FancyArrowPatch(mid(sk, "r"), mid(ps, "l"), arrowstyle="-|>", mutation_scale=16, lw=1.3,
                                 color=INK, linestyle="--"))
    ax.text(4.3, mid(ps, "l")[1] + 0.2, "实现", fontsize=8, ha="center")
    arrow(ax, mid(tr, "b"), (2.15, 5.55), "创建", dashed=True, toff=(0, 0.15))
    arrow(ax, mid(en, "l"), mid(ps, "r"), "回调", dashed=True)
    arrow(ax, (7.6, mid(tr, "b")[1]), (10.4, 5.55), "工作线程调用", dashed=True, toff=(0.2, 0.18))
    arrow(ax, (9.3, mid(en, "b")[1]), (1.65, 3.1), "使用", dashed=True, tpos=0.85)
    arrow(ax, (9.6, mid(en, "b")[1]), (4.8, 3.1), "", dashed=True)
    arrow(ax, (10.0, mid(en, "b")[1]), (7.85, 3.1), "", dashed=True)
    arrow(ax, (10.6, mid(en, "b")[1]), (10.85, 3.1), "", dashed=True)
    arrow(ax, mid(ao, "b"), mid(hd, "t"), "", dashed=True)
    ax.text(0.2, -0.95, "实线箭头：组合（拥有并管理生命周期）；虚线箭头：依赖/调用；虚线空心三角：实现接口（多态）",
            fontsize=8.5, color="#4b5563")
    save(fig, "class.png")


def decrypt_flow():
    fig, ax = canvas(11.6, 13.2)
    W = 4.6
    X = 3.2

    def step(y, text, fill=UI_FILL, edge=UI_EDGE, h=0.85, x=X, w=W):
        box(ax, x, y, w, h, text, fill=fill, edge=edge, size=9.5)
        return (x + w / 2, y + h, y)

    def diamond(cx, cy, text, w=2.6, h=1.0):
        ax.add_patch(plt.Polygon([(cx, cy + h / 2), (cx + w / 2, cy), (cx, cy - h / 2), (cx - w / 2, cy)],
                                 fc="#fff8e1", ec="#b7791f", lw=1.5))
        ax.text(cx, cy, text, ha="center", va="center", fontsize=9.5, color=INK)

    cx = X + W / 2
    ys = [12.2, 11.0, 9.8, 8.6, 7.4, 6.2, 5.0, 3.8, 2.6]
    step(ys[0], "① 选择 .fenc 文件（文件对话框）")
    step(ys[1], "② inspect：读取 36 字节公共头\n校验魔数、版本、模式、头长度后再读完整头", CORE_FILL, CORE_EDGE)
    step(ys[2], "③ 显示模式并提示凭据：输入口令\n或自动选中指纹一致的私钥；选择输出位置")
    step(ys[3], "④ 目标存在时：替换 / 另存为 / 取消\n确认操作概要 → TaskRunner 启动工作线程")
    step(ys[4], "⑤ 锁定输入，核对密文总长度\n在目标目录创建仅当前用户可读写的临时文件", CORE_FILL, CORE_EDGE)
    step(ys[5], "⑥ 取得密钥：PBKDF2（600,000 次）\n或 NCrypt 私钥 RSA-OAEP 解封文件密钥", CORE_FILL, CORE_EDGE)
    step(ys[6], "⑦ 逐块 AES-256-GCM：nonce=前缀‖序号\nAAD=头‖序号‖长度‖末块标志，验证标签后写入", CORE_FILL, CORE_EDGE)
    diamond(cx, ys[7] + 0.42, "全部块认证通过\n且无尾随数据？", w=3.4, h=1.15)
    step(ys[8], "⑧ 刷新缓冲 → 恢复继承权限\n→ 原子重命名为目标文件", CORE_FILL, CORE_EDGE)
    box(ax, X, 1.2, W, 0.8, "⑨ 界面显示“已完成”", fill="#e7f6ec", edge=CORE_EDGE, size=10)

    for a, b in zip(ys[:-3], ys[1:-2]):
        arrow(ax, (cx, a), (cx, b + 0.85))
    arrow(ax, (cx, ys[6]), (cx, ys[7] + 0.42 + 0.58))
    arrow(ax, (cx, ys[7] + 0.42 - 0.58), (cx, ys[8] + 0.85), "是", toff=(0.3, 0))
    arrow(ax, (cx, ys[8]), (cx, 2.0))

    # 失败与取消分支
    box(ax, 8.6, 3.65, 2.3, 1.15, "凭据不匹配\n或文件损坏", fill=BAD_FILL, edge=BAD_EDGE, size=9.5)
    box(ax, 8.6, 5.05, 2.3, 0.85, "用户点击取消\n（每块前检查）", fill=BAD_FILL, edge=BAD_EDGE, size=9.5)
    box(ax, 8.6, 1.75, 2.3, 1.35, "截断并删除临时文件\n原有目标不变", fill=BAD_FILL, edge=BAD_EDGE, size=9.5)
    arrow(ax, (cx + 1.7, ys[7] + 0.42), (8.6, ys[7] + 0.42), "否", color=BAD_EDGE, toff=(0, 0.2))
    path_arrow(ax, [(X + W, ys[4] + 0.42), (8.25, ys[4] + 0.42), (8.25, 4.45), (8.6, 4.45)], color=BAD_EDGE)
    ax.text(8.35, ys[4] + 0.62, "长度不符", fontsize=9, color=BAD_EDGE)
    arrow(ax, (X + W, ys[6] + 0.45), (8.6, ys[6] + 0.45), "", color=BAD_EDGE, dashed=True)
    arrow(ax, (9.75, 3.65), (9.75, 3.1), "", color=BAD_EDGE)
    path_arrow(ax, [(10.9, 5.47), (11.25, 5.47), (11.25, 2.42), (10.9, 2.42)], color=BAD_EDGE)
    # 头校验失败
    box(ax, 0.1, 10.95, 2.5, 0.95, "非本工具文件 /\n版本不支持：提示", fill=BAD_FILL, edge=BAD_EDGE, size=9)
    arrow(ax, (X, ys[1] + 0.42), (2.6, 11.42), "", color=BAD_EDGE)
    box(ax, 0.1, 8.5, 2.5, 0.85, "用户取消：\n不写任何文件", fill=SYS_FILL, edge=SYS_EDGE, size=9)
    arrow(ax, (X, ys[3] + 0.42), (2.6, 8.92), "", color=SYS_EDGE)
    ax.text(0.15, 0.55, "蓝色：界面线程；绿色：工作线程中的核心逻辑；红色：失败或取消分支", fontsize=9, color="#4b5563")
    save(fig, "decrypt-flow.png")


if __name__ == "__main__":
    architecture()
    classes()
    decrypt_flow()
