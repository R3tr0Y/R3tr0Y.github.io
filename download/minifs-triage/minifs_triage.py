#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MiniFS/1 取证分诊脚本。

解析 MiniFS/1 卷宗的看板数据（超级块 / inode / 目录块 / 数据块的十六进制 dump），
定位并重建被删除的制品。

用法:
    python3 minifs_triage.py board.json              # 解析本地保存的 /api/board 响应
    python3 minifs_triage.py https://your-host/api/board   # 直接抓取

只依赖标准库。
"""
import json
import re
import struct
import sys
import urllib.request

DIRENT_HDR = 4
# 常见的 flag 形态，如 flag{...} / CTF2{...}
FLAG_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{2,12}\{[^}]{6,64}\}")


def load_board(src):
    if src.startswith("http"):
        with urllib.request.urlopen(src) as r:
            return json.loads(r.read().decode())
    with open(src, "r", encoding="utf-8") as f:
        return json.load(f)


def hexdump(detail):
    """从卡片 detail 里抠出十六进制 dump，兼容原始 HTML(<pre class=hex>) 与 markdown 代码块两种形态。"""
    text = re.sub(r"<[^>]+>", "\n", detail)
    out = bytearray()
    for line in text.splitlines():
        m = re.match(r"^\s*([0-9a-f]{4})\s+((?:[0-9a-f]{2}\s*)+)$", line.strip())
        if m:
            out += bytes(int(h, 16) for h in m.group(2).split())
    return bytes(out)


def kv(detail):
    """解析 <b>key</b><span>value</span> 形式的键值对。"""
    return dict(re.findall(r"<b>([^<]*)</b><span>([^<]*)</span>", detail))


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def parse_inode(raw):
    return {
        "mode": u16(raw, 0x00), "uid": u16(raw, 0x02), "size": u32(raw, 0x04),
        "links": u16(raw, 0x08), "flags": u16(raw, 0x0A),
        "mtime": u32(raw, 0x0C), "dtime": u32(raw, 0x10),
        "block_count": raw[0x14], "ptrs": list(raw[0x16:0x1E]),
    }


def parse_dir(block):
    """目录块: u16 inode; u8 rec_len; u8 name_len; name[name_len]，按 rec_len 前进，不跨块。"""
    slots = []
    off = 0
    while off + DIRENT_HDR <= len(block):
        ino, rec_len, name_len = u16(block, off), block[off + 2], block[off + 3]
        if rec_len < DIRENT_HDR:
            break
        name = block[off + 4: off + 4 + name_len].decode("latin-1")
        slots.append({"off": off, "inode": ino, "rec_len": rec_len, "name": name})
        off += rec_len
    return slots


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else "board.json"
    board = load_board(src)
    blocks, inodes = {}, {}
    for card in board["cards"]:
        no = int(re.sub(r"\D", "", card["title"]) or 0)
        if card["type"] in ("block", "dir"):
            blocks[no] = hexdump(card["detail"])
        elif card["type"] == "inode":
            inodes[no] = parse_inode(hexdump(card["detail"]))

    root = inodes[1]
    root_bytes = b"".join(blocks[b] for b in root["ptrs"][: root["block_count"]])
    print("== 根目录 (inode 1, 块 %s) ==" % root["ptrs"][: root["block_count"]])
    for slot in parse_dir(root_bytes[: root["size"]]):
        tag = "活动" if slot["inode"] else "删除/无效"
        print("  0x%02x  inode=%-3d rec_len=%-3d name=%-20s [%s]" % (
            slot["off"], slot["inode"], slot["rec_len"], slot["name"], tag))

    print("\n== inode 概览 ==")
    for no, ino in sorted(inodes.items()):
        kind = {0x4000: "目录", 0x8000: "普通文件", 0x0000: "空闲"}.get(ino["mode"] & 0xF000, "?")
        print("  inode %d  %-6s size=%-4d links=%d dtime=%-11d ptrs=%s" % (
            no, kind, ino["size"], ino["links"], ino["dtime"], ino["ptrs"][: ino["block_count"]]))

    print("\n== 被删除的制品 (dtime != 0) ==")
    for no, ino in sorted(inodes.items()):
        if ino["dtime"] == 0:
            continue
        ptrs = ino["ptrs"][: ino["block_count"]]
        raw = b"".join(blocks[b] for b in ptrs)
        data = raw[: ino["size"]]
        text = data.decode("latin-1")
        print("  inode %d  size=%d  ptrs=%s  (拼接 %d 字节 -> 截断 %d 字节)" % (
            no, ino["size"], ptrs, len(raw), len(data)))
        print(text)
        m = FLAG_RE.search(text)
        if m:
            print("  flag:", m.group(0))


if __name__ == "__main__":
    main()
