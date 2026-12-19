"""Учебные инциденты с реквизитами и резервными копиями. Только текстовые снимки."""
from hashlib import sha256
import re


def _digest(text):
    return sha256(text.encode("utf-8")).hexdigest()


def _check(label, ok, yes, no):
    return dict(label=label, ok=ok, detail=yes if ok else no)


def _isolated(files, name, original):
    return (name not in files and files.get("quarantine.txt") == original
            and list(files.values()).count(original) == 1)


def _payment(tag, files=None, n=1):
    variant = int(tag, 16)
    index = variant % 3
    sources = [f"feed-{code}-{tag[:4]}.txt" for code in "ABC"]
    suspect = sources[index]
    vendors = [f"V-{tag[4:]}-{i}" for i in range(1, 4)]
    accounts = [f"DEMO-{tag}-{i}" for i in range(1, 4)]
    vendor, approved = vendors[index], accounts[index]
    changed = f"DEMO-X-{tag}"
    registry = "vendor,account,state\n" + "".join(
        f"{v},{a},active\n" for v, a in zip(vendors, accounts)
    ) + f"{vendor},DEMO-OLD-{tag},retired\n"
    records = [f"{v},{a}\n" for v, a in zip(vendors, accounts)]
    master = "vendor,account\n" + "".join(records)
    queue = [f"PAY-{tag}-{i},{v},{(variant % 80 + i) * 100}\n"
             for i, v in enumerate(vendors, 1)]
    feeds = {src: f"vendor={v}\naccount={changed if src == suspect else a}\n"
             for src, v, a in zip(sources, vendors, accounts)}
    jobs = [f"tick-{i},{src}\n" for i, src in enumerate(sources, 1)]
    header = "cycle,source\n"
    seed = {
        **feeds,
        "schedule.csv": header + "".join(jobs),
        "payees.csv": master.replace(approved, changed),
        "registry.csv": registry,
        "queue.csv": "payment,vendor,amount\n" + "".join(queue),
    }
    if files is None:
        seed["brief.txt"] = (
            "После ручной правки получатель платежа вновь изменился. Все реквизиты условные.\n"
            "Сопоставьте в /var/log/ptl/events.log циклы синхронизации, источник и получателя.\n"
            "Эталон — подписанный реестр registry.csv. Статус проверки подписи и SHA-256\n"
            "есть в журнале. Действуют только строки active. Подпись имитируется стендом.\n"
            "Переместите посторонний текстовый источник в quarantine.txt без изменения содержимого.\n"
            "В модели расписания schedule.csv удалите только его строку. Сохраните прочие источники.\n"
            "Исправьте неверный счёт в payees.csv. Сохраните заголовки, порядок строк и переводы\n"
            "строк LF. Не меняйте реестр и очередь queue.csv. Проверьте все три платежа.\n"
        )
        events = [
            ("audit.log", f"registry file=registry.csv signature=valid sha256={_digest(registry)}"),
            ("app.log", f"approval vendor={vendor} account={approved} state=active"),
            ("audit.log", f"import source={sources[(index + 1) % 3]} signature=valid"),
            ("audit.log", f"import source={suspect} signature=missing"),
            ("jobs.log", f"sync cycle=tick-{index+1} source={suspect} run=1"),
            ("db.log", f"change vendor={vendor} account={changed} run=1"),
            ("app.log", f"hold payment={queue[index].split(',')[0]} reason=account_mismatch"),
            ("db.log", f"correction vendor={vendor} account={approved} actor=operator"),
            ("jobs.log", f"sync cycle=tick-{index+1} source={suspect} run=2"),
            ("db.log", f"change vendor={vendor} account={changed} run=2"),
            ("app.log", f"hold vendor={vendor} reason=repeat_mismatch"),
        ]
        return dict(seed=seed, events=events,
                    guide="grep -E 'registry|import|sync|change|correction' /var/log/ptl/events.log\n"
                          "sha256sum registry.csv\ncat schedule.csv feed-*.txt registry.csv payees.csv queue.csv\n"
                          "mv ИСТОЧНИК.txt quarantine.txt\nnano schedule.csv\nnano payees.csv",
                    explanation=f"Оба изменения {vendor} следуют за синхронизацией {suspect}. "
                                f"Изолируйте файл и удалите tick-{index+1}. В реестре активен {approved}. "
                                "Одна ручная правка оставляет причину повторной подмены.")

    isolated = _isolated(files, suspect, feeds[suspect])
    schedule = files.get("schedule.csv", "").splitlines()
    unbound = schedule[:1] == [header.strip()] and all(suspect not in row for row in schedule)
    regular = (files.get("schedule.csv") == header + "".join(j for j in jobs if suspect not in j)
               and all(files.get(k) == v for k, v in feeds.items() if k != suspect))
    intact = files.get("registry.csv") == registry
    correct = files.get("payees.csv") == master
    i = (index + n - 1) % 3
    payment = queue[i].split(",")[0]
    payable = (files.get("queue.csv") == seed["queue.csv"]
               and [r for r in files.get("payees.csv", "").splitlines()
                    if r.startswith(vendors[i] + ",")] == [records[i].strip()])
    checks = [
        _check("Карантин источника", isolated, "Оригинал сохранён в карантине.",
               "Нужен один неизменённый экземпляр постороннего источника в карантине."),
        _check("Повторная синхронизация", unbound, "Привязка снята.", "Проверьте расписание и привязку источника."),
        _check("Штатные задания", regular, "Оба задания сохранены.", "Сверьте расписание и штатные источники."),
        _check("Подписанный реестр", intact, "Эталон цел.", "Содержимое реестра изменено."),
        _check("Счета получателей", correct, "Все счета действуют.", "Сверьте таблицу с активными записями."),
        _check(f"Платёж {payment}", payable, "Очередь цела, счёт подтверждён.", "Проверьте очередь и получателя."),
    ]
    return dict(blocked=isolated and unbound, available=regular and payable, restored=correct and intact,
                checks=checks, signal=f"{payment} • {'счёт подтверждён' if payable else 'платёж удержан'}"
                f" • {'источник изолирован' if isolated and unbound else 'риск повторной подмены'}")


_TABLES = ("clients", "orders", "ledger")


def _recovery(tag, files=None, n=1):
    variant = int(tag, 16)
    healthy = _TABLES[variant % 3]
    groups = {letter: tuple(t + ".csv" for t in _TABLES if t != skip)
              for letter, skip in zip("ABC", _TABLES)}
    group = "ABC"[variant % 3]
    affected = groups[group]
    evidence = f"batch-{tag}.py.txt"
    seed = {
        evidence: (
            "# Учебный фрагмент Python. Только описание набора и зависимостей.\n"
            f"batch = {tag!r}\n"
            f"groups = {groups!r}\n"
            f"selected = {group!r}\n"
            "restore_order = groups[selected]  # от родительской таблицы к зависимой\n"
        ),
        "plan.txt": "",
    }
    headers = ("client,region\n", "order,client\n", "entry,order,amount\n")
    rows = {name: [] for name in _TABLES}
    for i in range(1, 6):
        key = f"{tag}-{i}"
        rows["clients"].append(f"C-{key},R{(variant+i) % 7}\n")
        rows["orders"].append(f"O-{key},C-{key}\n")
        rows["ledger"].append(f"L-{key},O-{key},{100 + variant % 997 + i}\n")
    targets = {}
    source_hashes = []
    for table, header in zip(_TABLES, headers):
        name = table + ".csv"
        targets[name] = header + "".join(rows[table])
        seed[name] = targets[name] if table == healthy else f"[LOCKED-DEMO] batch={tag}\n"
        for suffix, data in (("-0800.bak", header + "".join(rows[table][:2])),
                             ("-1000.bak", header + "".join(rows[table][:3])),
                             (".delta", "".join(rows[table][3:]))):
            seed[table + suffix] = data
            source_hashes.append(f"{_digest(data)}  {table}{suffix}\n")
    seed["sources.sha256"] = "".join(source_hashes)
    seed["targets.sha256"] = "".join(f"{_digest(data)}  {name}\n" for name, data in targets.items())
    if files is None:
        seed["brief.txt"] = (
            "Две таблицы заранее заменены учебными метками. Реального шифрования нет.\n"
            "По /var/log/ptl/events.log найдите описание пакета. Прочитайте текст Python без запуска.\n"
            "Определите группу и порядок восстановления. Запишите в plan.txt два имени с .csv,\n"
            "по одному в строке в порядке зависимостей. Переместите описание в quarantine.txt без правок.\n"
            "Сопоставьте время копий и границы дельты. sources.sha256 проверяет копии и дельты,\n"
            "targets.sha256 — результат после последних операций. Контрольные суммы самих списков в журнале.\n"
            "Для каждой повреждённой таблицы после восстановления добавьте в конец строки из её .delta\n"
            "один раз. Сохраните целую таблицу, все копии, дельты и списки контрольных сумм.\n"
        )
        events = [
            ("backup.log", "snapshot time=0800 last=2 status=verified"),
            ("db.log", f"commit entry=L-{tag}-3 sequence=3"),
            ("backup.log", "snapshot time=1000 last=3 status=verified"),
            ("db.log", f"commit entry=L-{tag}-4 sequence=4"),
            ("db.log", f"commit entry=L-{tag}-5 sequence=5"),
            ("backup.log", "delta first=4 last=5 status=verified"),
            ("audit.log", f"manifest file=sources.sha256 sha256={_digest(seed['sources.sha256'])}"),
            ("audit.log", f"manifest file=targets.sha256 sha256={_digest(seed['targets.sha256'])}"),
            ("audit.log", f"batch descriptor={evidence} batch={tag} approval=missing"),
            ("db.log", f"integrity batch={tag} mismatch=2 unchanged=1"),
            ("app.log", f"lookup entry=L-{tag}-5 result=incomplete"),
        ]
        return dict(seed=seed, events=events,
                    guide="grep -E 'snapshot|delta|commit|batch|manifest' /var/log/ptl/events.log\n"
                          "cat *.py.txt\nsha256sum sources.sha256 targets.sha256\nsha256sum -c sources.sha256\n"
                          "nano plan.txt\nmv ОПИСАНИЕ.py.txt quarantine.txt\n"
                          "ptl restore ТАБЛИЦА-ВРЕМЯ.bak ТАБЛИЦА.csv\ncat ТАБЛИЦА.delta >> ТАБЛИЦА.csv\n"
                          "sha256sum -c targets.sha256\ntail -n 2 ledger.csv",
                    explanation=f"Группа {group} из {evidence}. Порядок в плане — {' → '.join(affected)}. "
                                f"Сохраните {healthy}.csv. Копии 10:00 содержат запись 3, дельты добавляют 4 и 5. "
                                "Копии 08:00 имеют верную сумму, но теряют операцию 3. "
                                "Стенд проверяет заявленный порядок и результат по снимку.")

    isolated = _isolated(files, evidence, seed[evidence])
    plan = files.get("plan.txt", "").splitlines() == list(affected)
    unchanged = files.get(healthy + ".csv") == targets[healthy + ".csv"]
    intact = all(files.get(k) == v for k, v in seed.items() if k.endswith((".bak", ".delta", ".sha256")))
    matches = {k: _digest(files.get(k, "")) == _digest(targets[k]) for k in affected}
    entry = f"L-{tag}-{n + 2}"
    linked = all(files.get(t + ".csv", "").splitlines().count(rows[t][n + 1].strip()) == 1 for t in _TABLES)
    checks = [
        _check("Карантин пакета", isolated, "Описание сохранено.", "Сохраните исходное описание в карантине."),
        _check("Порядок в плане", plan, "Зависимости учтены.", "Сверьте группу, имена таблиц и их порядок."),
        _check("Неповреждённая таблица", unchanged, "Данные сохранены.", "Изменилась исправная таблица."),
        _check("Копии и дельты", intact, "Исходные материалы целы.", "Изменены копии, дельты или списки сумм."),
        *[_check(f"Сумма SHA-256 для {k}", ok, "Таблица полна.", "Сверьте время среза и границы дельты.")
          for k, ok in matches.items()],
        _check(f"Операция {entry}", linked, "Клиент, заказ и проводка найдены по одному разу.",
               "Нарушена связь записей или есть дубликат."),
    ]
    return dict(blocked=isolated, available=linked and unchanged,
                restored=plan and intact and all(matches.values()) and unchanged,
                checks=checks, signal=f"{entry} • {'операция подтверждена' if linked else 'операция не сходится'}"
                f" • совпало сумм {sum(matches.values())}/2")


def _scenario(case, tag):
    if not isinstance(tag, str) or not re.fullmatch("[0-9a-fA-F]{8}", tag):
        raise ValueError("Неверный код варианта.")
    if case not in ("payment", "recovery"):
        raise ValueError("Неизвестный сценарий.")
    return _payment if case == "payment" else _recovery


def build(case, tag):
    return _scenario(case, tag)(tag)


def _valid_snapshot(files):
    """Границы console_node.validate_files для вызова без файловой системы."""
    if type(files) is not dict or len(files) > 64:
        return False
    budget = 128 * 1024
    for key, text in files.items():
        if (type(key) is not str or key in (".", "..") or not re.fullmatch("[a-zA-Z0-9._-]{1,60}", key)
                or type(text) is not str or len(text) > budget or "\0" in text):
            return False
        try:
            budget -= len(text.encode("utf-8"))
        except UnicodeEncodeError:
            return False
        if budget < 0:
            return False
    return True


def probe(case, tag, files, n):
    if type(n) is not int or n not in (1, 2, 3):
        raise ValueError("Неверный раунд.")
    if not _valid_snapshot(files):
        files = {}
    return _scenario(case, tag)(tag, files, n)
