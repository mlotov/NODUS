#!/usr/bin/env python3
"""Генератор strategies.json из general*.bat апстрима zapret-discord-youtube.

Повторяет логику парсинга :service_install из service.bat:
- ищем строку, начинающуюся со "start " и содержащую "winws2.exe";
- аргументы — всё после winws2.exe, с учётом продолжений строк через ^;
- %BIN% -> .\\   %LISTS% -> ..\\lists\\   %LUA% -> ..\\lua\\
- переменные %GameFilterTCP%/%GameFilterUDP%/%GameFilter%/
  %YoutubeWSOptions%/%YoutubeWSProfile% -> {}-плейсхолдеры.

Использование:
  python3 extract_strategies.py <path-to-zapret-discord-youtube> <out strategies.json>
"""

import glob
import json
import os
import re
import sys

VARIABLES = [
    "GameFilterTCP",
    "GameFilterUDP",
    "GameFilter",
    "YoutubeWSOptions",
    "YoutubeWSProfile",
]


def parse_bat(text: str) -> str | None:
    lines = text.splitlines()
    args_parts: list[str] = []
    capture = False
    for raw in lines:
        line = raw.rstrip("\r\n")
        if not capture:
            if line[:6].lower() == "start " and "winws2.exe" in line.lower():
                tail = line[line.lower().index("winws2.exe") + len("winws2.exe"):]
                # сразу после winws2.exe в bat стоит закрывающая кавычка: "%BIN%winws2.exe" --...
                tail = tail.lstrip()
                if tail.startswith('"'):
                    tail = tail[1:]
                line = tail
                capture = True
            else:
                continue
        # мы в режиме захвата
        stripped = line.rstrip()
        continuation = stripped.endswith("^")
        if continuation:
            stripped = stripped[:-1].rstrip()
        stripped = stripped.strip()
        if not stripped:
            continue  # пустые строки внутри команды (в general.bat есть) — пропускаем
        args_parts.append(stripped)
        if not continuation:
            break

    if not args_parts:
        return None

    joined = " ".join(args_parts)
    # замены путей как в :service_install (порядок важен: GameFilterTCP раньше GameFilter)
    joined = joined.replace("%BIN%", ".\\")
    joined = joined.replace("%LISTS%", "..\\lists\\")
    joined = joined.replace("%LUA%", "..\\lua\\")
    for var in VARIABLES:
        joined = joined.replace(f"%{var}%", "{" + var + "}")
    # нормализация пробелов — аккуратно, не внутри кавычек (для стартера допустимо:
    # в .bat аргументы разделены одинарными пробелами и переводами строк)
    joined = re.sub(r"\s+", " ", joined).strip()
    return joined


def extract(root: str) -> list[dict]:
    strategies = []
    for path in sorted(glob.glob(os.path.join(root, "*.bat"))):
        name = os.path.basename(path)
        if name.lower().startswith("service"):
            continue
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            args = parse_bat(f.read())
        if not args:
            print(f"WARNING: не удалось распарсить {name}", file=sys.stderr)
            continue
        strategies.append(
            {
                "id": os.path.splitext(name)[0],
                "file": name,
                "args_template": args,
            }
        )
    return strategies


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: extract_strategies.py <zapret-repo> <out.json>", file=sys.stderr)
        return 2
    root, out_path = sys.argv[1], sys.argv[2]
    strategies = extract(root)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({"strategies": strategies}, f, ensure_ascii=False, indent=1)
    print(f"wrote {len(strategies)} strategies -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
