#!/usr/bin/env python3
"""Генерация resources/zapret/windows/strategies.json из general*.bat апстрима.

Повторяет семантику `:service_install` из service.bat:
  - ищет строку `start ... winws2.exe`, берёт хвост после winws2.exe;
  - склеивает продолжения строк, оканчивающиеся на `^`;
  - подставляет %BIN% -> .\\, %LISTS% -> ..\\lists\\, %LUA% -> ..\\lua\\;
  - оставляет плейсхолдеры {GameFilterTCP}, {GameFilterUDP},
    {YoutubeWSOptions}, {YoutubeWSProfile} (их подставляет приложение).

Запуск:
  python scripts/extract_strategies.py <путь к zapret-discord-youtube> <выходной json>
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path


def parse_bat(path: Path) -> str | None:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    args = None
    capture = 0
    for raw in lines:
        line = raw.rstrip("\r\n")
        if capture == 0:
            low = line.lstrip().lower()
            if low.startswith("start ") and "winws2.exe" in line.lower():
                idx = line.lower().index("winws2.exe") + len("winws2.exe")
                line = line[idx:]
                # В апстриме `start ... "%BIN%winws2.exe" ...` — сразу после имени
                # идёт закрывающая кавычка. Её надо снять, иначе в шаблон попадает
                # лишняя `"` и binPath службы ломается (winws2 падает с 1067).
                if line.startswith('"'):
                    line = line[1:]
                capture = 1
            else:
                continue
        if capture == 1:
            # `for /f` в service.bat пропускает пустые строки — делаем так же
            if not line.strip():
                continue
            if line.endswith("^"):
                line = line[:-1]
            else:
                capture = 2
            line = line.strip()
            line = line.replace("%BIN%", ".\\")
            line = line.replace("%LISTS%", "..\\lists\\")
            line = line.replace("%LUA%", "..\\lua\\")
            # плейсхолдеры, которые подставляет приложение
            line = line.replace("%GameFilterTCP%", "{GameFilterTCP}")
            line = line.replace("%GameFilterUDP%", "{GameFilterUDP}")
            line = line.replace("%YoutubeWSOptions%", "{YoutubeWSOptions}")
            line = line.replace("%YoutubeWSProfile%", "{YoutubeWSProfile}")
            args = line if args is None else args + " " + line
        if capture == 2:
            break
    if args is None:
        return None
    # нормализуем пробелы
    args = re.sub(r"\s+", " ", args).strip()
    # экранирование кавычек как в апстриме (\" в binPath)
    return args


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    src = Path(sys.argv[1])
    out = Path(sys.argv[2])

    strategies = []
    for bat in sorted(src.glob("*.bat")):
        if bat.name.lower().startswith("service"):
            continue
        template = parse_bat(bat)
        if template is None:
            print(f"skip (no winws2 line): {bat.name}")
            continue
        strategies.append(
            {
                "id": bat.stem,
                "file": bat.name,
                "args_template": template,
            }
        )

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps({"strategies": strategies}, ensure_ascii=False, indent=1),
        encoding="utf-8",
    )
    print(f"wrote {len(strategies)} strategies -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
