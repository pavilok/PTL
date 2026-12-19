"""Терминал для учебных данных. Имена файлов разрешаются внутри одного задания."""

import difflib
import fnmatch
import hashlib
import shlex
from collections import Counter

WORK = "/etc/ptl/work"
LOGS = "/var/log/ptl/"
HELP = """ls, pwd, cat, head -n 5, tail -n 5, grep, grep -E 'слово|слово', sha256sum
ptl logs, ptl timeline [событие], ptl count source, ptl diff
nano ИМЯ, mv ИМЯ quarantine.txt, ptl restore КОПИЯ.bak ТАБЛИЦА.csv
cat ФАЙЛ.delta >> ТАБЛИЦА.csv
История команд — стрелки вверх и вниз. Очистить экран — clear."""


def _journal(facts):
    result = {"events.log": []}
    for e in facts["events"]:
        line = "{} {} {} {} {} {}\n".format(
            e["timestamp"], e["id"], e["host"], e["source"], e["src_ip"], e["message"]
        )
        result["events.log"].append(line)
        result.setdefault(e["source"], []).append(line)
    return {LOGS + key: "".join(value) for key, value in result.items()}


def _names(patterns, files):
    selected = []
    for pattern in patterns:
        if pattern.startswith(WORK + "/"):
            pattern = pattern[len(WORK) + 1:]
        matches = sorted(key for key in files if key.startswith("/") == pattern.startswith("/")
                         and fnmatch.fnmatchcase(key, pattern))
        if not matches:
            raise ValueError(f"Файл {pattern} не найден")
        selected.extend(matches)
    return selected


def _filter(words, content):
    name, *args = words
    lines = content.splitlines(keepends=True)
    if name in ("head", "tail"):
        count = int(args[1]) if len(args) == 2 and args[0] == "-n" else 10
        if not 1 <= count <= 1000:
            raise ValueError("Укажите число строк от 1 до 1000")
        return "".join(lines[:count] if name == "head" else lines[-count:])
    if name == "grep" and args:
        # Для заданий достаточно поиска подстрок и альтернатив через |.
        needles = args[-1].split("|") if "-E" in args else [args[-1]]
        return "".join(line for line in lines if any(word in line for word in needles))
    if words == ["wc", "-l"]:
        return str(len(lines))
    if words == ["less"]:
        return content
    raise ValueError("Фильтры вывода — grep, head, tail, wc -l, less")


def _digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _read(words, files, facts, journal):
    name, *args = words
    sources = {**files, **journal}
    if words in (["help"], ["ptl", "help"]):
        return HELP
    if name == "pwd" or words == ["cd", WORK]:
        return WORK
    if name == "ls":
        return "\n".join(sorted(journal if args and args[-1].rstrip("/") == LOGS[:-1] else files))
    if name == "ptl" and args:
        if args[0] in ("timeline", "logs", "watch"):
            content = journal[LOGS + "events.log"]
            return _filter(["grep", args[1]], content) if len(args) > 1 else content
        if args[0] == "count" and len(args) == 2:
            rows = facts["events"]
            key = args[1]
            counts = Counter(e.get(key) or dict(item.split("=", 1) for item in
                             e["message"].split() if "=" in item).get(key) for e in rows)
            return "\n".join(f"{n:4}  {key}={k}" for k, n in counts.most_common() if k)
        if args[0] == "diff":
            seed = facts["workshop"]["initial_files"]
            return "".join("".join(difflib.unified_diff(
                seed.get(k, "").splitlines(True), files.get(k, "").splitlines(True), "до/" + k, "после/" + k
            )) for k in sorted(set(seed) | set(files))) or "Изменений нет"
    if name == "sha256sum" and args:
        if args[0] == "-c" and len(args) == 2:
            result = []
            for line in files.get(args[1], "").splitlines():
                wanted, key = line.split()
                ok = key in files and _digest(files[key]) == wanted
                result.append(f"{key}: {'OK' if ok else 'FAILED'}")
            return "\n".join(result) or "Список сумм не найден"
        return "\n".join(f"{_digest(sources[k])}  {k}" for k in _names(args, sources))
    if name in ("cat", "grep", "head", "tail") and args:
        skip = 0 if name == "cat" else (2 if args[0] in ("-E", "-n") else int(name == "grep"))
        if len(args) <= skip:
            raise ValueError("Укажите файл")
        data = "".join(sources[k] for k in _names(args[skip:], sources))
        return data if name == "cat" else _filter(words[:1 + skip], data)
    raise ValueError("Введите help для списка команд")


def execute(command, files, facts, writable):
    """Изменяем снимок только после допуска. Системная оболочка здесь не вызывается."""
    try:
        # Браузер присылает содержимое редактора отдельным многострочным сообщением.
        if command.startswith("save "):
            name, marker, value = command[5:].partition("\n")
            if not writable or name not in files or name == "brief.txt":
                return "Запись недоступна"
            if not marker or len(value.encode()) > 8192 or "\x00" in value:
                return "Нужно до 8192 байт текстовых данных"
            files[name] = value.rstrip("\r\n") + "\n" if value else ""
            return "Сохранено — " + name
        tokens = shlex.split(command)
        if not tokens:
            return ""
        if tokens[:1] == ["mv"] or tokens[:2] == ["ptl", "restore"] or ">>" in tokens:
            if not writable:
                return "Сначала дождитесь одобрения отчёта"
            if len(tokens) == 3 and tokens[0] == "mv" and tokens[2] == "quarantine.txt":
                key = tokens[1]
                if key in files and key != "brief.txt" and tokens[2] not in files:
                    files[tokens[2]] = files.pop(key)
                    return "Оригинал помещён в карантин"
            if len(tokens) == 4:
                src, dst = tokens[-2:]
                if tokens[:2] == ["ptl", "restore"] and src.endswith(".bak") and dst.endswith(".csv"):
                    if src in files and dst in files:
                        files[dst] = files[src]
                        return "Копия восстановлена"
                if tokens[0] == "cat" and tokens[2] == ">>":
                    src = tokens[1]
                    if src in files and dst in files and src.endswith(".delta") and dst.endswith(".csv"):
                        combined = files[dst] + files[src]
                        if len(combined.encode()) <= 8192:
                            files[dst] = combined
                            return "Строки добавлены"
            return "Проверьте имена и формат команды"
        if tokens == ["test", "-w", "."]:
            return "Запись разрешена" if writable else "Только чтение"
        # Разделитель обрабатывается как отдельный аргумент, чтобы не разбить шаблон grep.
        chunks = [[]]
        for word in tokens:
            if word == "|":
                chunks.append([])
            else:
                chunks[-1].append(word)
        if not all(chunks) or len(chunks) > 6 or len(tokens) > 40:
            return "Проверьте длину команды и разделители"
        content = _read(chunks[0], files, facts, _journal(facts))
        for part in chunks[1:]:
            content = _filter(part, content)
        return content[:65536]
    except (ValueError, KeyError, IndexError) as error:
        return str(error) or "Проверьте команду"
