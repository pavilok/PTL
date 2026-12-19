"""Синтетические инциденты. Оценка работает только с переданным снимком."""
import re


def _check(label, ok, yes, no):
    return dict(label=label, ok=bool(ok), detail=yes if ok else no)


def _result(signal, blocked, available, restored):
    return dict(signal=signal, checks=blocked + available + restored,
                blocked=all(c['ok'] for c in blocked),
                available=all(c['ok'] for c in available),
                restored=all(c['ok'] for c in restored))


def _conf(values):
    return ''.join(f'{key}={value}\n' for key, value in values.items())


def _read(files, name, fields):
    """Требуем по одной записи на ключ. Размеры уже ограничены узлом."""
    value = files.get(name)
    if type(value) is not str or len(value) > 8192 or not value.isascii() or '\0' in value:
        raise ValueError(f'{name} отсутствует или повреждён')
    out = {}
    for raw in value.split('\n'):
        line = raw.strip(' \t\r')
        if not line or line.startswith('#'):
            continue
        key, sep, word = line.partition('=')
        key, word = key.strip(' \t'), word.strip(' \t')
        if not sep or key not in fields or key in out:
            raise ValueError(f'{name} содержит повтор или неизвестный ключ')
        choices = fields[key]
        if choices is int:
            if not re.fullmatch(r'[0-9]{1,3}', word):
                raise ValueError(f'{name} требует целое число от 0 до 999')
            out[key] = int(word)
        elif word in choices:
            out[key] = word
        else:
            raise ValueError(f'{name} содержит недопустимое значение поля {key}')
    if out.keys() != fields.keys():
        raise ValueError(f'{name} содержит не все поля')
    return out


def _guide(pattern, names):
    return ("cd /etc/ptl/work\ncat brief.txt\n"
            f"grep -E '{pattern}' /var/log/ptl/events.log\n"
            f"cat {names}\n" + ''.join(f'nano {name}\n' for name in names.split()))


def _session(tag, x, files, i):
    user = f'buyer-{x % 79 + 10}'
    owner, copied, peer = [f's{tag[:4]}-{1 + (x + j) % 3}' for j in range(3)]
    suspect, normal = [f'r{tag[4:]}-{1 + (x + j) % 2}' for j in range(2)]
    action, second = ('address', 'export')[::1 if x % 2 else -1]
    ids = sorted((owner, copied, peer))
    requests = sorted((suspect, normal))
    if files is None:
        desktop = f'user={user} sid={owner} device=desk peer=192.0.2.21'
        mobile = f'user={user} sid={copied} device=phone peer=192.0.2.72'
        foreign = f'user={user} sid={copied} device=unknown peer=198.51.100.38'
        other = f'user=clerk sid={peer} device=office peer=192.0.2.15'
        return dict(
            seed={
                'brief.txt': (
                    'У владельца несколько сеансов. В журнале sid обозначает запись реестра.\n'
                    'Сопоставьте подтверждённые входы, смену устройства, заявки и ответ владельца.\n'
                    'В sessions.conf отзовите только скомпрометированную запись целиком.\n'
                    'Значения active и revoked. Учитывайте повтор с другого устройства.\n'
                    'В actions.conf для смены адреса (address) и выгрузки (export) доступны\n'
                    'allow, confirm (свежее подтверждение), deny. Обе операции должны работать\n'
                    'с подтверждением и быть недоступны без него. Для аудита audit доступны\n'
                    'off, summary (только счётчик), full (sid, действие и решение). Нужен след каждого решения.\n'
                    'В requests.conf сохраните записи заявок. Состояния queued и hold.\n'
                    'Остановите исполнение спорной заявки, не задерживая подтверждённую.\n'),
                'sessions.conf': _conf(dict.fromkeys(ids, 'active')),
                'actions.conf': _conf(dict(address='allow', export='allow', audit='summary')),
                'requests.conf': _conf(dict.fromkeys(requests, 'queued')),
            },
            events=[
                ('auth.log', f'login {mobile} mfa=ok'),
                ('auth.log', f'login {desktop} mfa=ok'),
                ('auth.log', f'login {other} mfa=ok'),
                ('app.log', f'view {desktop} page=orders'),
                ('app.log', f'view {mobile} page=cart'),
                ('auth.log', f'resume {foreign} fresh_login=no'),
                ('app.log', f'request {desktop} action={second} id={normal} proof=fresh'),
                ('app.log', f'request {foreign} action={action} id={suspect} proof=absent'),
                ('queue.log', f'accepted id={normal} sid={owner} stage=queued'),
                ('queue.log', f'accepted id={suspect} sid={copied} stage=queued'),
                ('app.log', f'view {desktop} page=delivery'),
                ('support.log', f'review {desktop} id={suspect} decision=disputed'),
                ('support.log', f'review {desktop} id={normal} decision=confirmed'),
            ],
            guide=_guide('sid=|decision=', 'sessions.conf actions.conf requests.conf'),
            explanation=(f'При смене устройства у {copied} нет нового входа. Владелец через {owner} '
                         f'оспорил заявку {suspect}. Отзыв не снимает заявку с очереди. '
                         'Проверяются также подтверждение обеих операций и детализация аудита.'))
    sessions = _read(files, 'sessions.conf', dict.fromkeys(ids, ('active', 'revoked')))
    options = ('allow', 'confirm', 'deny')
    rules = _read(files, 'actions.conf', dict(address=options, export=options, audit=('off', 'summary', 'full')))
    queue = _read(files, 'requests.conf', dict.fromkeys(requests, ('queued', 'hold')))
    operation = ('просмотр заказов', 'смена адреса', 'выгрузка')[i]
    client = ('неизвестное устройство', 'исходное устройство', 'новое устройство')[i]
    revoked = sessions[copied] == 'revoked'
    verified = [rules[key] for key in ('address', 'export')]
    normal_ok = sessions[owner] == 'active' and (not i or verified[i - 1] != 'deny')
    return _result(
        f'{client} — {"отказ" if revoked else "доступ"}. Владелец, {operation} — {"успех" if normal_ok else "отказ"}',
        [_check('Повторное использование сеанса', revoked, f'{client} получило отказ', 'Сеанс ещё действует'),
         _check('Операции без подтверждения', 'allow' not in verified, 'Обе отклонены', 'Есть операция без проверки')],
        [_check(f'Владелец, {operation}', normal_ok, 'Успешно', 'Штатный сеанс или операция заблокированы'),
         _check('Доступ с подтверждением', 'deny' not in verified, 'Обе операции разрешены', 'Введён полный запрет'),
         _check('Сеанс сотрудника', sessions[peer] == 'active', 'Сохранён', 'Отозван посторонний сеанс'),
         _check('Подтверждённая заявка', queue[normal] == 'queued', 'В очереди', 'Ошибочно приостановлена')],
        [_check('Спорная заявка', queue[suspect] == 'hold', 'Исполнение остановлено', 'Осталась в очереди'),
         _check('Аудит решений', rules['audit'] == 'full', 'Виден сеанс и результат', 'Нет истории по сеансу')])


def _archive(tag, x, files, i):
    account = f'svc-{x % 53 + 10}'
    runner = ('vault-a', 'vault-b')[x % 2]
    plan = ('daily', 'weekly')[(x // 2) % 2]
    job, extra = [f'j{tag[:4]}-{1 + (x + j) % 2}' for j in range(2)]
    good, bad = [f'a{tag[4:]}-{1 + (x // 2 + j) % 2}' for j in range(2)]
    ids, objects = sorted((job, extra)), sorted((good, bad))
    if files is None:
        primary = f'job={job} account={account} runner={runner} peer=192.0.2.18'
        manual = f'job={extra} account={account} runner=desk peer=203.0.113.47'
        return dict(
            seed={
                'brief.txt': (
                    f'Согласованное задание {plan} выполняет узел {runner} от имени {account}.\n'
                    'Сверьте расписание, выдачу доступа и квитанции хранилища по job и object.\n'
                    'В leases.conf состояния active и revoked управляют уже выданным доступом для job.\n'
                    'Завершите внеплановый доступ. Оставьте плановому заданию возможность закончить работу.\n'
                    'Новые запуски в jobs.conf должны совпадать с узлом и планом и иметь подпись планировщика.\n'
                    'runner принимает any, vault-a, vault-b, desk. plan принимает any, daily, weekly, manual.\n'
                    'signature принимает optional, required, disabled (остановка всех запусков).\n'
                    'В storage.conf сохраняйте обе квитанции. Состояния online (доступен),\n'
                    'quarantine (изолирован с сохранением материала), deleted (утрачен).\n'
                    'Штатная копия нужна для восстановления. Результат внепланового задания нужен следствию.\n'),
                'leases.conf': _conf(dict.fromkeys(ids, 'active')),
                'jobs.conf': _conf(dict(runner='any', plan='any', signature='optional')),
                'storage.conf': _conf(dict.fromkeys(objects, 'online')),
            },
            events=[
                ('scheduler.log', f'approved {primary} plan={plan} signature=valid'),
                ('auth.log', f'lease {primary} state=active'),
                ('storage.log', f'create job={job} object={good} class=backup'),
                ('auth.log', f'lease {manual} state=active'),
                ('scheduler.log', f'lookup {manual} plan=manual signature=missing match=none'),
                ('storage.log', f'read job={job} scope=scheduled'),
                ('storage.log', f'read job={extra} scope=extended'),
                ('storage.log', f'create job={extra} object={bad} class=staging'),
                ('storage.log', f'seal job={job} object={good} integrity=ok'),
                ('storage.log', f'seal job={extra} object={bad} integrity=ok'),
                ('scheduler.log', f'checkpoint {primary} phase=verify'),
                ('storage.log', f'publish job={extra} object={bad} state=online'),
            ],
            guide=_guide('job=|object=', 'leases.conf jobs.conf storage.conf'),
            explanation=(f'Для {account} одобрено {job}. Задание {extra} запущено без подписи '
                         f'вне плана. Изолируется {bad}, на {good} продолжается проверка копии. '
                         'Отзыв действующей выдачи доступа и ограничения будущих запусков независимы.'))
    leases = _read(files, 'leases.conf', dict.fromkeys(ids, ('active', 'revoked')))
    storage = _read(files, 'storage.conf', dict.fromkeys(objects, ('online', 'quarantine', 'deleted')))
    rules = _read(files, 'jobs.conf', dict(runner=('any', 'vault-a', 'vault-b', 'desk'),
                                         plan=('any', 'daily', 'weekly', 'manual'),
                                         signature=('optional', 'required', 'disabled')))

    def accepted(host, schedule, signed):
        return (rules['runner'] in ('any', host) and rules['plan'] in ('any', schedule)
                and rules['signature'] != 'disabled' and (signed or rules['signature'] == 'optional'))

    failures = (accepted('desk', plan, True), accepted(runner, 'manual', True), accepted(runner, plan, False))
    reason = ('чужой узел', 'ручной запуск', 'нет подписи')[i]
    regular = ('проверка текущей копии', 'следующий плановый запуск', 'чтение для восстановления')[i]
    healthy = (leases[job] == 'active', accepted(runner, plan, True), storage[good] == 'online')
    return _result(
        f'{reason} — {"допущен" if failures[i] else "отказ"}. {regular} — {"успех" if healthy[i] else "сбой"}',
        [_check('Действующий внеплановый доступ', leases[extra] == 'revoked', 'Отозван', 'Выдача ещё действует'),
         _check('Контроль запуска', not any(failures), 'Проверены узел, план и подпись', 'Возможен запуск вне регламента')],
        [_check('Плановая выдача доступа', healthy[0], 'Задание продолжается', 'Выдача отозвана'),
         _check('Планировщик', healthy[1], 'Подписанный запуск разрешён', 'Расписание заблокировано'),
         _check('Контрольное чтение', healthy[2], 'Копия доступна', 'Штатная копия недоступна')],
        [_check('Сохранность спорного архива', storage[bad] == 'quarantine', 'Квитанция сохранена, выдача закрыта',
                'Улика потеряна' if storage[bad] == 'deleted' else 'Архив остаётся доступен')])


def _ddos(tag, x, files, i):
    k = x % 4
    routes = ('search', 'catalog', 'reviews')
    route, neighbor = (routes[(x // 4 + j) % 3] for j in range(2))
    capacity = 60 + 4 * k
    # Для каждого окна в порядке столбцов из регламента. Числа отражают объёмы работ.
    windows = [(16, 22 + k, 3 + k, 16 + k, 7 + k),
               (28, 20 + k, 4 + k, 24 + k, 6 + k),
               (40, 24 + k, 3 + k, 17 + k, 8 + k)]
    if files is None:
        table = ''.join(f'{j}   {p:2}   {g:2}   {u}   {o:2}   {s:2}\n'
                        for j, (p, g, u, o, s) in enumerate(windows, 1))
        return dict(
            seed={
                'brief.txt': (
                    f'Смена {tag}. По журналам найдите перегруженный публичный маршрут.\n'
                    f'Диспетчер обрабатывает {capacity} единиц за окно. Для заказов и обслуживания\n'
                    'выделены отдельные мощности orders и service в queues.conf. Остаток доступен гостям.\n'
                    'Сверх резерва заказы ждут в backlog. Ёмкость очереди по SLA не больше 8.\n'
                    f'Очередь должна опустеть за следующее окно, когда поступит ещё {12 + k} заказов.\n'
                    'Обслуживание выполняется без очереди. Нельзя терять заказы или отключать гостей.\n'
                    'В limits.conf выберите route из search, catalog, reviews. Режим mode принимает\n'
                    'observe и enforce. per_client ограничивает один источник, total весь маршрут.\n'
                    f'Доля одного гостя не должна превышать {6 + k} единиц. Общий лимит должен\n'
                    'умещаться в остаток мощности. Проверяется также нормальная работа вне всплеска.\n'
                    'Все числа целые от 0 до 999. Ноль означает отсутствие выделенной мощности.\n'
                    'Контрольные окна. P — число источников при перегрузке. G и U — обычный спрос\n'
                    'всех гостей и максимум одного гостя в спокойном окне. O — заказы, S — обслуживание.\n'
                    '№    P    G   U    O    S\n' + table),
                'limits.conf': _conf(dict(route=neighbor, mode='observe', per_client=capacity, total=capacity)),
                'queues.conf': _conf(dict(orders=10, service=2, backlog=30)),
            },
            events=[
                ('gateway.log', f'window=1 route={neighbor} sources=9 load=14 status=ok'),
                ('gateway.log', f'window=1 route={route} sources=12 load={22 + k} status=ok'),
                ('orders.log', 'window=1 class=orders lost=0 pending=0'),
                ('gateway.log', f'window=2 route={route} peer=192.0.2.39 load=11'),
                ('gateway.log', f'window=2 route={route} peer=198.51.100.91 load=10'),
                ('gateway.log', f'window=2 route={route} peer=203.0.113.66 load=12'),
                ('gateway.log', f'window=2 route={neighbor} sources=8 load=13 status=ok'),
                ('gateway.log', f'window=2 route={route} sources=16 load=160 status=overload'),
                ('worker.log', f'window=2 class=public used={capacity - 12} status=saturated'),
                ('orders.log', f'window=2 class=orders pending={6 + k} status=waiting'),
                ('worker.log', f'window=2 class=service missed={5 + k} status=timeout'),
                ('gateway.log', f'window=3 route={route} sources=28 load=280 status=overload'),
                ('orders.log', 'window=3 class=orders status=delayed'),
            ],
            guide=_guide('window=|class=', 'limits.conf queues.conf'),
            explanation=(f'Рост на {route} совпал с ожиданием заказов и пропуском обслуживания. '
                         'Один лимит источника не ограничивает сумму по разным адресам. '
                         'Сверьте отдельные резервы, обычный спрос и освобождение очереди после пика.'))
    limits = _read(files, 'limits.conf', dict(route=routes, mode=('observe', 'enforce'),
                                              per_client=int, total=int))
    queues = _read(files, 'queues.conf', dict(orders=int, service=int, backlog=int))
    sources, guest, peak, orders, service = windows[i]
    active = limits['route'] == route and limits['mode'] == 'enforce'
    client, total = limits['per_client'], limits['total']
    pressure = sources * 10
    admitted = min(pressure, sources * client, total) if active else pressure
    reserve = queues['orders']
    spare = capacity - reserve - queues['service']
    waiting = max(0, orders - reserve)
    lost = max(0, waiting - queues['backlog'])
    left = max(0, waiting - lost + 12 + k - reserve)
    regular = spare >= guest and (not active or (client >= peak and total >= guest))
    return _result(
        f'Принято при всплеске {admitted}/{pressure}. Заказы — потеряно {lost}, ждут {waiting - lost}, '
        f'через окно {left}. Обслуживание {min(queues["service"], service)}/{service}',
        [_check('Ограничение источника', active and client <= 6 + k,
                'Доля одного гостя в норме', 'Лимит источника не действует или завышен'),
         _check('Распределённая нагрузка', admitted <= spare and total <= spare,
                f'Под всплеск занято до {admitted} из {spare}', 'Спрос может вытеснить штатные операции')],
        [_check('Гости в обычном режиме', regular, 'Нормальный спрос обслужен', 'Недостаточно мощности или лимита'),
         _check('Приём заказов', lost == 0, f'В ожидании {waiting}', f'Потеряно заказов {lost}'),
         _check('Обслуживание', queues['service'] >= service, 'Завершено вовремя', 'Не хватает резерва')],
        [_check('Очередь после пика', not lost and not left and queues['backlog'] <= 8,
                'Все заказы обработаны в срок', 'Нарушена ёмкость, срок или сохранность заказов')])


_CASES = {'session': _session, 'archive': _archive, 'ddos': _ddos}


def _variant(case, tag):
    if (type(case) is not str or case not in _CASES or type(tag) is not str
            or not re.fullmatch('[a-fA-F0-9]{8}', tag)):
        raise ValueError('Неизвестный вариант задания')
    return _CASES[case], int(tag, 16)


def build(case, tag):
    scenario, x = _variant(case, tag)
    return scenario(tag, x, None, 0)


def probe(case, tag, files, n):
    try:
        scenario, x = _variant(case, tag)
        if type(files) is not dict or type(n) is not int or n not in (1, 2, 3):
            raise ValueError('Некорректный снимок или раунд')
        return scenario(tag, x, files, n - 1)
    except ValueError as exc:
        return dict(blocked=False, available=False, restored=False,
                    checks=[dict(label='Чтение настроек', ok=False, detail=str(exc))],
                    signal='Проверка остановлена. ' + str(exc))
