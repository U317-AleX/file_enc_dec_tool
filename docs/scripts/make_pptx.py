"""生成课程展示 PPT：python docs/scripts/make_pptx.py
所有文字、表格和流程图均为 PowerPoint 原生对象，可直接编辑。"""
from io import BytesIO
from pathlib import Path

from PIL import Image

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Emu, Pt

ROOT = Path(__file__).resolve().parents[2]
IMG = ROOT / "docs" / "img"
OUT = ROOT / "文件加密解密工具-课程展示.pptx"

FONT = "Microsoft YaHei"
INK = RGBColor(0x1F, 0x29, 0x37)
MUTED = RGBColor(0x4B, 0x55, 0x63)
BLUE = RGBColor(0x3B, 0x6F, 0xD8)
BLUE_BG = RGBColor(0xE8, 0xF0, 0xFE)
GREEN = RGBColor(0x2E, 0x8B, 0x57)
GREEN_BG = RGBColor(0xE7, 0xF6, 0xEC)
RED = RGBColor(0xC6, 0x28, 0x28)
RED_BG = RGBColor(0xFD, 0xEC, 0xEA)
GRAY_BG = RGBColor(0xF3, 0xF4, 0xF6)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)

prs = Presentation()
prs.slide_width = Emu(12192000)   # 16:9
prs.slide_height = Emu(6858000)
BLANK = prs.slide_layouts[6]
CM = 360000


def cm(v):
    return Emu(int(v * CM))


def set_font(run, size, bold=False, color=INK):
    run.font.name = FONT
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = color
    rpr = run._r.get_or_add_rPr()
    ea = rpr.find(qn("a:ea"))
    if ea is None:
        ea = rpr.makeelement(qn("a:ea"), {})
        rpr.append(ea)
    ea.set("typeface", FONT)


def text(slide, x, y, w, h, lines, size=16, bold=False, color=INK, align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP,
         bullet=False, spacing=1.15):
    tb = slide.shapes.add_textbox(cm(x), cm(y), cm(w), cm(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    for m in ("margin_left", "margin_right"):
        setattr(tf, m, cm(0.1))
    if isinstance(lines, str):
        lines = [lines]
    for i, line in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = spacing
        p.space_after = Pt(6 if bullet else 2)
        b, c, s, t, mark = bold, color, size, line, bullet
        if isinstance(line, tuple):
            t, opts = line
            b, c, s = opts.get("bold", b), opts.get("color", c), opts.get("size", s)
            mark = bullet and not b  # 加粗的栏目标题不加项目符号
            if b:
                props = p._p.get_or_add_pPr()
                props.append(props.makeelement(qn("a:buNone"), {}))
        r = p.add_run()
        r.text = ("• " if mark else "") + t
        set_font(r, s, b, c)
    return tb


def box(slide, x, y, w, h, label, fill=BLUE_BG, line=BLUE, size=14, bold=False, shape=MSO_SHAPE.ROUNDED_RECTANGLE,
        color=INK, dashed=False):
    sp = slide.shapes.add_shape(shape, cm(x), cm(y), cm(w), cm(h))
    sp.fill.solid()
    sp.fill.fore_color.rgb = fill
    sp.line.color.rgb = line
    sp.line.width = Pt(1.5)
    if dashed:
        sp.line.dash_style = 4  # 虚线
    if shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        # 截图占位框使用固定的 1.2 mm 圆角。
        sp.adjustments[0] = 0.12 / min(w, h) if dashed else (0.12 if h < 4 else 0.04)
    sp.shadow.inherit = False
    tf = sp.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    for m in ("margin_left", "margin_right", "margin_top", "margin_bottom"):
        setattr(tf, m, cm(0.12))
    for i, line in enumerate(label.split("\n")):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = PP_ALIGN.CENTER
        r = p.add_run()
        r.text = line
        set_font(r, size, bold and i == 0, color)
    return sp


def connect(slide, a, b, color=INK, dashed=False, a_side="r", b_side="l"):
    idx = {"t": 0, "l": 1, "b": 2, "r": 3}
    c = slide.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, 0, 0, 0, 0)
    c.begin_connect(a, idx[a_side])
    c.end_connect(b, idx[b_side])
    c.line.color.rgb = color
    c.line.width = Pt(1.75)
    if dashed:
        c.line.dash_style = 4
    ln = c.line._get_or_add_ln()
    tail = ln.makeelement(qn("a:tailEnd"), {"type": "triangle", "w": "med", "len": "med"})
    ln.append(tail)
    return c


def header(slide, title, sub=None):
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, prs.slide_width, cm(0.25))
    bar.fill.solid()
    bar.fill.fore_color.rgb = BLUE
    bar.line.fill.background()
    text(slide, 1.2, 0.4 if sub else 0.6, 30, 1.4, title, size=28, bold=True,
         spacing=1.0 if sub else 1.15)
    if sub:
        text(slide, 1.2, 2.15, 30, 0.9, sub, size=14, color=MUTED)


def notes(slide, body):
    slide.notes_slide.notes_text_frame.text = body


def footer(slide, n):
    text(slide, 29.5, 18.1, 3.9, 0.7, str(n), size=11, color=MUTED, align=PP_ALIGN.RIGHT)
    text(slide, 1.2, 18.1, 20, 0.7, "文件加密解密工具 · 面向对象程序设计课程设计", size=11, color=MUTED)


def table(slide, x, y, w, rows, col_w, size=12, row_h=0.9, head_fill=BLUE):
    shp = slide.shapes.add_table(len(rows), len(rows[0]), cm(x), cm(y), cm(w), cm(row_h * len(rows)))
    t = shp.table
    for j, cw in enumerate(col_w):
        t.columns[j].width = cm(cw)
    for i, row in enumerate(rows):
        t.rows[i].height = cm(row_h)
        for j, val in enumerate(row):
            cell = t.cell(i, j)
            cell.margin_left = cell.margin_right = cm(0.15)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            cell.fill.solid()
            cell.fill.fore_color.rgb = head_fill if i == 0 else (WHITE if i % 2 else GRAY_BG)
            tf = cell.text_frame
            tf.word_wrap = True
            for k, line in enumerate(str(val).split("\n")):
                p = tf.paragraphs[0] if k == 0 else tf.add_paragraph()
                r = p.add_run()
                r.text = line
                set_font(r, size, i == 0, WHITE if i == 0 else INK)
    return shp


slides = []


def new_slide(title=None, sub=None):
    s = prs.slides.add_slide(BLANK)
    slides.append(s)
    if title:
        header(s, title, sub)
        footer(s, len(slides))
    return s


# 1 封面 ---------------------------------------------------------------------
s = new_slide()
bg = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, prs.slide_width, prs.slide_height)
bg.fill.solid()
bg.fill.fore_color.rgb = RGBColor(0x1E, 0x3A, 0x6E)
bg.line.fill.background()
text(s, 2.5, 5.0, 29, 2.2, "文件加密解密工具", size=48, bold=True, color=WHITE)
text(s, 2.5, 8.05, 29, 1.4, "如何把文件安全地发给收件人", size=26, color=RGBColor(0xC7, 0xD7, 0xF5))
text(s, 2.5, 10.4, 29, 2.6, ["C++17 · Qt 6 Widgets · Windows CNG",
                              "口令模式：PBKDF2-HMAC-SHA-256 + AES-256-GCM",
                              "收件人公钥模式：RSA-3072 OAEP-SHA-256 + AES-256-GCM"],
     size=16, color=RGBColor(0xE5, 0xEC, 0xF8))
text(s, 2.5, 15.6, 29, 1.0, "面向对象程序设计 · 课程设计展示", size=14, color=RGBColor(0xC7, 0xD7, 0xF5))
notes(s, "开场：今天展示的是一个中文 Windows 文件加密工具。整个讲解围绕一个问题展开——怎样把一份文件安全地发给收件人，"
         "让中途经手的邮箱、网盘、U 盘都看不到内容，而收件人能够完整还原。")

# 2 场景 ---------------------------------------------------------------------
s = new_slide("使用场景：文件要经过不可信的通道", "邮件附件、网盘链接、U 盘拷贝——任何一环泄露，文件内容就暴露")
box(s, 1.5, 4.0, 6.0, 2.6, "发件人\n季度报告.pdf", BLUE_BG, BLUE, 18, True)
mid = box(s, 12.4, 4.0, 8.6, 2.6, "不可信通道\n邮箱 · 网盘 · 聊天软件 · U 盘", RED_BG, RED, 16, True)
r = box(s, 26.0, 4.0, 6.0, 2.6, "收件人\n恢复原件", GREEN_BG, GREEN, 18, True)
connect(s, slides[-1].shapes[-3], mid)
connect(s, mid, r)
text(s, 1.5, 8.0, 15, 9, [("需要解决的问题", {"bold": True, "size": 18}),
                          "中途的人拿到文件也读不出内容",
                          "内容被改动、截断、拼接时一定能发现",
                          "收件人还原后与原件逐字节一致",
                          "不必事先共享口令也能发文件给特定的人"], size=16, bullet=True)
text(s, 17.5, 8.0, 15, 9, [("工具给出的答案", {"bold": True, "size": 18}),
                           "AES-256-GCM 认证加密，每块都带 16 字节标签",
                           "口令模式：双方约定口令，适合自己或熟人",
                           "公钥模式：用收件人公钥加密，只有其私钥能解",
                           "临时文件 + 原子提交：失败时绝不留下半成品"], size=16, bullet=True)
notes(s, "左边是需求，右边是对应的设计。强调“认证”加密：不仅保密，还要能发现篡改。"
         "两种模式解决两类场景：已经有安全渠道约定口令的，用口令；没有的，用收件人公钥。")

# 3 两种模式对比 ---------------------------------------------------------------
s = new_slide("两种加密模式的区别", "同一套分块 AES-256-GCM 格式，区别只在于 32 字节内容密钥从哪里来")
table(s, 1.5, 3.4, 31, [
    ["对比项", "口令模式", "收件人公钥模式"],
    ["内容密钥来源", "PBKDF2-HMAC-SHA-256(口令, 16 字节随机盐, 600,000 次)", "BCryptGenRandom 生成 32 字节随机文件密钥"],
    ["文件头保存", "盐与 KDF 参数（58 字节头）", "收件人公钥指纹 + RSA-OAEP 封装的文件密钥（455 字节头）"],
    ["解密需要", "相同的口令（空格、中文按原样）", "本机 Windows 账户中对应的不可导出私钥"],
    ["事先准备", "通过安全渠道约定口令", "收件人生成密钥对、导出公钥；发件人导入并核对指纹"],
    ["适用场景", "加密自己的文件；与熟人共享", "发给特定收件人，无需共享任何秘密"],
    ["风险提示", "忘记口令无法恢复；弱口令可被暴力猜测", "删除私钥或丢失账户后无法解开对应文件"],
], [5.0, 13.0, 13.0], size=13, row_h=1.55)
notes(s, "强调两种模式共用同一套记录格式：每 1 MiB 一块，nonce 由 8 字节随机前缀和 4 字节块序号组成，"
         "整个文件头都放进每一块的附加认证数据里。区别只在于内容密钥的来源。")

# 4 公钥模式流程 ---------------------------------------------------------------
s = new_slide("收件人公钥模式：一次完整的发送", "公钥可以公开传递，但必须通过第二个渠道核对 SHA-256 指纹")
steps = [
    ("① 收件人\n生成密钥对", "RSA-3072 私钥存入\nWindows 密钥存储", BLUE_BG, BLUE),
    ("② 导出公钥", "DER SubjectPublicKeyInfo\n.pub.der 文件", BLUE_BG, BLUE),
    ("③ 发件人导入", "校验类型与长度\n电话核对指纹", GREEN_BG, GREEN),
    ("④ 加密", "随机文件密钥\nOAEP 封装进文件头", GREEN_BG, GREEN),
    ("⑤ 收件人解密", "按指纹自动选私钥\n逐块认证解密", BLUE_BG, BLUE),
]
prev = None
for i, (t1, t2, f, l) in enumerate(steps):
    x = 1.3 + i * 6.45
    b = box(s, x, 4.2, 5.4, 2.4, t1, f, l, 17, True)
    text(s, x, 6.9, 5.4, 1.8, t2.split("\n"), size=13, color=MUTED, align=PP_ALIGN.CENTER)
    if prev is not None:
        connect(s, prev, b)
    prev = b
box(s, 1.3, 10.3, 31.2, 2.2, "私钥设置为不可导出，只能由生成它的电脑上的当前 Windows 账户使用；界面明确提示：删除私钥后，用对应公钥加密的文件将永远无法解开。",
    GRAY_BG, RGBColor(0x9C, 0xA3, 0xAF), 15)
text(s, 1.3, 13.3, 31, 4, ["设置中只记录别名、指纹和密钥标识，私钥本身不离开 Windows 密钥存储",
                           "导入时严格解析 DER：只接受 rsaEncryption、3072 位模数、最短长度编码、无尾随数据",
                           "解密时文件头中的指纹与所选私钥不一致，会直接提示“凭据不匹配或文件损坏”"], size=15, bullet=True)
notes(s, "按编号讲解小王（收件人）和小李（发件人）的交互。指纹核对是防止中间人替换公钥的关键一步。"
         "可以现场在“密钥管理”页演示生成、导出、导入三个按钮。")

# 5 模块协作 -----------------------------------------------------------------
s = new_slide("模块协作", "界面、后台任务、文件读写、密码操作、密钥管理分层；核心层不依赖 Qt，可独立测试")
s.shapes.add_picture(str(IMG / "arch.png"), cm(1.0), cm(3.0), height=cm(14.6))
text(s, 22.6, 3.4, 10.4, 14, [
    ("MainWindow", {"bold": True}), "收集文件、凭据和输出位置，显示操作概要与进度",
    ("TaskRunner", {"bold": True}), "在 QThread 中运行任务，排队信号回传进度，原子标志取消",
    ("Engine", {"bold": True}), "按 1 MiB 分块读—认证加解密—写，最后原子提交",
    ("FileIo", {"bold": True}), "锁定源文件、识别同一文件、私有临时文件",
    ("Cng / KeyStore", {"bold": True}), "封装 bcrypt 与 ncrypt，敏感缓冲区用后清零",
], size=13)
notes(s, "面向对象设计要点：ProgressSink 是抽象接口，Engine 只依赖接口；TaskRunner 内部的 Sink 子类通过虚函数把进度转成 Qt 信号，"
         "测试里则用另一个 Sink 子类模拟取消或在处理中途修改文件——这就是多态带来的可测试性。"
         "AtomicOutput、InputFile、AesGcm、SecureBuffer 都用 RAII 封装系统资源，异常时自动清理。")

# 6 解密流程 -----------------------------------------------------------------
s = new_slide("一次解密的全过程", "读取文件头 → 取得密钥 → 分块认证解密 → 原子提交；任何失败都只删除临时文件")
s.shapes.add_picture(str(IMG / "decrypt-flow.png"), cm(1.0), cm(2.9), height=cm(15.2))
text(s, 15.6, 3.4, 17.4, 14, [
    ("先校验，后分配", {"bold": True}), "先读 36 字节公共头，确认头长度与模式相符后再读剩余部分；密文总长度必须等于公式值",
    ("每块独立认证", {"bold": True}), "AAD = 完整文件头‖序号‖长度‖末块标志，篡改、交换、重复、截断都会失败",
    ("明文只进临时文件", {"bold": True}), "临时文件 DACL 只授予当前用户，设置关闭即删除；进程被强制结束也不残留",
    ("提交时再确认目标", {"bold": True}), "新建用不替换重命名；替换前确认目标仍是用户确认时的那个文件",
], size=14)
notes(s, "沿着流程图从上往下讲。重点讲红色分支：认证失败或取消时，临时文件先被截断再删除，"
         "原来已存在的目标文件保持原样。最后一块认证通过之前，目标路径不会出现任何内容。")

# 7 格式 ---------------------------------------------------------------------
s = new_slide("v1 密文格式", "所有整数大端序；文件头只包含解密必需的信息，不含文件名与路径")
fields = [("魔数\n8", 2.6), ("版本\n2", 1.6), ("模式\n1", 1.5), ("保留\n1", 1.5), ("头长\n4", 1.6),
          ("原始长度\n8", 2.8), ("分块大小\n4", 2.6), ("nonce 前缀\n8", 3.0), ("模式参数\n口令 22 / 公钥 419", 6.0)]
x = 1.5
for label, w in fields:
    box(s, x, 3.5, w, 1.9, label, BLUE_BG, BLUE, 12, shape=MSO_SHAPE.RECTANGLE)
    x += w
text(s, 1.5, 5.6, 25, 0.8, "文件头（口令 58 字节 / 公钥 455 字节）", size=13, color=MUTED)
x = 1.5
for i, (label, w) in enumerate([("块 0 密文\n1 MiB", 4.6), ("标签\n16", 1.6), ("块 1 密文\n1 MiB", 4.6), ("标签\n16", 1.6),
                                ("……", 2.4), ("末块密文\n≤ 1 MiB", 4.6), ("标签\n16", 1.6)]):
    f, l = (GREEN_BG, GREEN) if "标签" not in label else (RGBColor(0xFF, 0xF8, 0xE1), RGBColor(0xB7, 0x79, 0x1F))
    box(s, x, 7.0, w, 1.9, label, f, l, 12, shape=MSO_SHAPE.RECTANGLE)
    x += w
text(s, 1.5, 9.1, 25, 0.8, "记录数 N = max(1, ⌈原始长度 / 1 MiB⌉)，N ≤ 2³²；空文件只有一条零长度末块（16 字节标签）", size=13, color=MUTED)
table(s, 1.5, 10.6, 31, [
    ["每块参数", "构成", "作用"],
    ["nonce（96 位）", "8 字节随机前缀 ‖ 4 字节大端块序号", "同一密钥下每块 nonce 唯一"],
    ["AAD", "完整文件头 ‖ 序号 ‖ 本块明文长度 ‖ 末块标志", "头部任何字节、块顺序、截断都被认证"],
    ["长度检查", "密文总长 = 头长 + 原始长度 + 16 × N", "解密前拒绝缺块与尾随数据"],
], [6, 14, 11], size=13, row_h=1.25)
notes(s, "格式是双方的契约。读取时只接受 v1 规定的参数：分块 1 MiB、PBKDF2 600,000 次、盐 16 字节、封装密钥 384 字节，"
         "其他值一律按“不支持的版本”拒绝，并且在分配内存或调用密码 API 之前先完成长度检查。")

# 8 测试 ---------------------------------------------------------------------
s = new_slide("实际完成的测试", "8 个 Qt Test 套件由 CTest 运行，共 78 项结果全部通过（Release，MinGW 13.1.0）")
table(s, 1.5, 3.3, 31, [
    ["套件", "项数", "覆盖内容"],
    ["test_crypto", "8", "SHA-256、PBKDF2（RFC 7914 向量）、AES-256-GCM（GCM 规范用例 14）、零长度标签"],
    ["test_format", "7", "文件头逐字节布局、各字段拒绝条件、> 4 GiB 与 2³² 块边界、nonce/AAD"],
    ["test_der", "6", "与 Windows crypt32 编码逐字节一致；拒绝 2048 位、截断、尾随、非最短长度"],
    ["test_keystore", "7", "重新打开密钥、私钥不可导出、无关私钥失败、设置不含密钥材料"],
    ["test_roundtrip", "13", "两种模式：空文件、1 字节、恰好一块、跨块、全零、中文空格路径；两次密文不同"],
    ["test_tamper", "17", "错误口令、无关私钥、改头/标签/密文、交换/重复块、截断、追加；目标保持原样"],
    ["test_fileops", "14", "覆盖确认、硬链接/短名同文件、取消、目标竞争修改、源被修改、无写权限、磁盘满"],
    ["test_ui", "6", "界面驱动加解密、防重复启动、进度、错误提示、取消、处理中关闭窗口"],
], [5.2, 2.0, 23.8], size=12.5, row_h=1.2)
text(s, 1.5, 14.6, 31, 3, ["项数含数据驱动行及初始化/清理项；每个失败场景都检查“原有目标未被修改、没有临时文件残留”",
                           "跨账户导入公钥、重启后使用密钥按 READ.md 中的手工步骤验证"], size=14, bullet=True, color=MUTED)
notes(s, "测试分层：密码原语用公开测试向量，格式与 DER 用逐字节比较，引擎用真实文件往返和篡改，"
         "文件操作用真实的硬链接、ACL 和磁盘剩余空间，界面用 offscreen 平台驱动真实主窗口。")

# 9 性能 ---------------------------------------------------------------------
s = new_slide("性能与响应", "Ryzen 7 6800HS · 14.7 GiB 内存 · KIOXIA NVMe SSD · Windows 11 25H2 · Release")
table(s, 1.5, 3.4, 31, [
    ["文件大小", "模式", "加密耗时", "加密吞吐", "解密耗时", "解密吞吐", "峰值私有内存", "逐字节一致"],
    ["100 MiB", "口令", "0.31 s", "322 MiB/s", "0.31 s", "322 MiB/s", "2.4 MiB", "是"],
    ["100 MiB", "公钥", "0.12 s", "837 MiB/s", "0.13 s", "750 MiB/s", "2.4 MiB", "是"],
    ["4.5 GiB", "口令", "8.01 s", "575 MiB/s", "15.15 s", "304 MiB/s", "2.3 MiB", "是"],
    ["4.5 GiB", "公钥", "14.27 s", "323 MiB/s", "10.59 s", "435 MiB/s", "2.4 MiB", "是"],
], [3.6, 2.6, 3.6, 4.0, 3.6, 4.0, 5.2, 4.4], size=13, row_h=1.25)
text(s, 1.5, 10.4, 31, 7, [
    "峰值私有内存与文件大小无关：工作缓冲区只有一个 1 MiB + 16 字节的分块",
    "整个进程峰值工作集 13.3–13.8 MiB；读写偏移与进度计数全部使用 64 位整数",
    "口令模式每次约 0.2 s 用于 600,000 次 PBKDF2，在小文件上占比明显",
    "进度信号限制为约每秒 25 次，处理大文件时窗口可移动、进度实时更新、可随时取消",
], size=16, bullet=True)
notes(s, "数据来自 fenc_bench 工具，源文件、密文、输出都在同一块 SSD 上。4.5 GiB 时吞吐量的波动主要来自 SSD 写缓存和系统文件缓存。")

# 10 实际运行效果（一） -------------------------------------------------------
def screenshot(slide, filename, x, y, width, area=None):
    path = IMG / filename
    if area is None:
        picture = slide.shapes.add_picture(str(path), cm(x), cm(y), width=cm(width))
    else:
        # 使用原始界面的局部截图，让后排也能看清操作和状态。
        with Image.open(path) as image:
            crop = image.crop(tuple(round(v * size) for v, size in zip(area, image.size * 2)))
            stream = BytesIO()
            crop.save(stream, format="PNG")
            stream.seek(0)
            picture = slide.shapes.add_picture(stream, cm(x), cm(y), width=cm(width))
    return picture


s = new_slide("实际运行效果（一）：选择文件 → 加密进度 → 生成密文")
text(s, 1.3, 3.1, 16.5, 1.0, "选择文件和口令", size=19, bold=True)
screenshot(s, "01-encrypt-ready.png", 1.3, 4.6, 16.5, (0, 0, 1, 0.37))
text(s, 1.3, 10.4, 16.5, 1.0, "开始前核对输出路径", size=17, bold=True)
screenshot(s, "01-encrypt-ready.png", 1.3, 11.9, 16.5, (0, 0.62, 1, 0.83))

text(s, 19.0, 3.1, 13.5, 1.0, "加密进度", size=19, bold=True)
screenshot(s, "02-encrypt-progress.png", 19.0, 4.6, 13.5, (0, 0.83, 1, 1))
text(s, 19.0, 7.0, 13.5, 1.5, "已处理 44 / 48 MiB（91%）", size=15, color=MUTED)
text(s, 19.0, 10.4, 13.5, 1.0, "生成的密文", size=19, bold=True)
screenshot(s, "demo-file-sizes.png", 19.0, 11.9, 13.5)
text(s, 19.0, 16.3, 13.5, 1.0, "密文比原件增加 826 字节。", size=14, color=MUTED)
notes(s, """在“加密”页选择 48 MiB 的演示文件“季度报告.pdf”，核对输出名“季度报告.pdf.fenc”，输入并确认口令。指出左侧的文件信息，再点击“开始加密”。
右上是程序在 44 MiB 时的进度截图。完成后检查输出文件。右下按实际文件属性列出长度；差额来自 58 字节文件头和 48 个 16 字节认证标签。现场可用 PowerShell 的 Get-ChildItem -Force 查看文件及其 Length。""")

# 11 实际运行效果（二） -------------------------------------------------------
s = new_slide("实际运行效果（二）：SHA-256 对比与错误凭据反馈")
text(s, 1.3, 3.2, 16.3, 1.0, "正确口令：核对恢复文件", size=19, bold=True)
text(s, 18.9, 3.2, 13.7, 1.0, "错误口令：认证失败", size=19, bold=True)
screenshot(s, "demo-file-hashes.png", 1.3, 5.0, 16.3)
screenshot(s, "04-decrypt-wrong-password.png", 18.9, 5.0, 13.7, (0, 0, 1, 0.31))
screenshot(s, "04-decrypt-wrong-password.png", 18.9, 9.15, 13.7, (0, 0.83, 1, 1))
text(s, 1.3, 14.0, 16.3, 2.2, "Get-FileHash 计算的两组 SHA-256 完全相同。", size=16, color=MUTED)
text(s, 18.9, 14.0, 13.7, 2.2, "提示“凭据不匹配或文件损坏”，进度为 0%。", size=16, color=MUTED)
notes(s, """在“解密”页选择同一份 .fenc 文件，把输出另存为“季度报告-恢复.pdf”。先用错误口令演示右侧的认证失败提示，再输入正确口令恢复文件。
在演示文件所在目录执行 Get-FileHash -LiteralPath '季度报告.pdf','季度报告-恢复.pdf' -Algorithm SHA256。左侧列出实测的完整摘要，每个摘要分两行显示。""")




# 12 总结 --------------------------------------------------------------------
s = new_slide("总结与后续")
text(s, 1.5, 3.0, 15, 14, [("已完成", {"bold": True, "size": 20, "color": GREEN}),
                           "口令与收件人公钥两种模式，全部基于 Windows CNG",
                           "v1 字节级格式说明与严格解析",
                           "私有临时文件、原子提交、同文件与竞争检测",
                           "超过 4 GiB 文件往返，内存占用恒定",
                           "78 项自动化测试、发布目录在无 Qt 环境下验证"], size=16, bullet=True)
text(s, 17.5, 3.0, 15, 14, [("可以继续改进", {"bold": True, "size": 20, "color": BLUE}),
                            "一个文件加密给多个收件人（多条封装密钥）",
                            "批量加密文件夹、资源管理器右键菜单",
                            "口令强度提示；支持 Argon2 等内存困难 KDF（v2 格式）",
                            "私钥存入 TPM（Microsoft Platform Crypto Provider）",
                            "命令行版本，便于脚本化"], size=16, bullet=True)
notes(s, "总结：回到开头的问题——文件经过任何不可信通道，内容都不可读，改动可被发现，收件人能逐字节还原。最后欢迎提问。")

prs.save(OUT)
print("saved", OUT)
