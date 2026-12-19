"""Учебный разбор разнородных журналов. Все идентификаторы вымышлены."""
import re


def identifiers(tag):
    return 'sid-'+tag[:5], 'web-sid-'+tag[3:], 'svc_'+tag[-4:], 'usr_'+tag[:4], 'user_'+tag[2:6]


def build(case,tag):
    suspect,normal,svc,user,peer = identifiers(tag)
    linked = int(tag,16) % 2 == 0
    target = user if linked else peer
    bad,good = 'req-'+tag[:6], 'job-req-'+tag[-6:]
    source='10.21.'+str(int(tag[:2],16))+'.51'
    owner='10.42.'+str(int(tag[2:4],16))+'.28'
    other='10.88.'+str(int(tag[4:6],16))+'.14'
    burst=source if linked else other
    rows=1800+int(tag[3:7],16)%4700
    table='clients_'+tag[-3:]
    events=[
        ('identity.log', f'user={user} sid={normal} peer={owner} ticket=recorded trace={good}'),
        ('app.log', f'sid={normal} report=summary user={user} status=200 peer={owner} trace={good}'),
        ('db.log', f'principal={svc} view=summary count=18 peer={owner} trace={good}'),
        ('identity.log', f'user={user} sid={suspect} peer={source} type=TGS tgt_record=absent trace={bad}'),
        ('identity.log', f'user={user} sid={suspect} peer={source} group=exporters directory_group=staff trace={bad}'),
        ('auth.log', f'user={target} peer={burst} outcome=failed attempts=3 trace=login-{tag[:3]}'),
        ('app.log', f'user={user} sid={suspect} peer={source} endpoint=report/full status=200 trace={bad}'),
        ('auth.log', f'user={target} peer={burst} outcome=failed attempts=8 trace=login-{tag[:3]}'),
        ('db.log', f'principal={svc} relation={table} rows={rows} peer={source} trace={bad}'),
        ('db.log', f'principal={svc} cursor=next rows=120 peer={source} trace={bad}'),
        ('auth.log', f'user={target} peer={burst} outcome=failed attempts=12 trace=login-{tag[:3]}'),
        ('app.log', f'sid={suspect} output=prepared rows={rows+120} delivery=unknown peer={source} trace={bad}'),
        ('app.log', f'sid={normal} report=summary status=200 peer={owner} trace={good}')]
    seed={'brief.txt':f"""Дежурная смена. Сотрудник {user} сообщает об отказах входа. Одновременно выросло чтение БД.
Сверьте identity.log, auth.log, app.log и db.log. Какие события связаны? Сколько строк прочитано?
Разделите факты, гипотезу подделки билета и неподтверждённую передачу данных.
Регламент. Группа staff получает сводку. Полные выборки разрешены только отдельно согласованному заданию backup.
Оператор {svc} обслуживает сводку. Владелец должен сохранить привычный сеанс и вход с подтверждением.
За минуту допустимы три повторные ошибки одного клиента, предел по регламенту от 3 до 5.
Новые билеты требуют сверки с каталогом. Журналирование обязательно.
sessions.conf — идентификатор=active или revoked. gateway.conf — login_limit (число), directory и audit (on/off).
database.conf — summary, full, backup (allow/deny). full относится только к приложению.
Сдайте отчёт до исправления. После одобрения локализуйте сеанс и проверьте повторные обращения.
""",
          'sessions.conf':f'{normal}=active\n{suspect}=active\n',
          'gateway.conf':'login_limit=60\ndirectory=off\naudit=on\n',
          'database.conf':'summary=allow\nfull=allow\nbackup=allow\n'}
    relation=('Серия отказов совпадает по имени и источнику. Успешный подбор не подтверждён.'
              if linked else 'Попытки входа относятся к другому пользователю и другому адресу.')
    return dict(seed=seed,events=events,
        guide='Сопоставьте идентификаторы сеансов и трассировки.\n  ptl count sid\n  grep outcome= /var/log/ptl/auth.log\n  ptl timeline E001\n  nano sessions.conf\n  nano gateway.conf\n  nano database.conf\nСравните строку выдачи отчёта с чтениями в db.log.',
        explanation=f'Сеанс {suspect} связан с выборкой {rows+120} строк по trace={bad}. {relation} '
                    'Пропуск события выдачи билета и несовпадение групп требуют эскалации. '
                    'Они не доказывают подделку билета или передачу данных за периметр.')


def parse(text):
    result={}
    for line in text.splitlines():
        if not line.strip():
            continue
        key,sep,value=line.strip().partition('=')
        if not sep or key in result or not re.fullmatch('[a-z0-9_-]{1,48}',key):
            return {}
        result[key]=value
    return result


def probe(case,tag,files,n):
    suspect,normal,*_=identifiers(tag)
    sessions,gw,db=[parse(files.get(k+'.conf','')) for k in ('sessions','gateway','database')]
    schema=all((set(sessions)=={normal,suspect},set(gw)=={'login_limit','directory','audit'},
                set(db)=={'full','summary','backup'}))
    limit=int(gw['login_limit']) if re.fullmatch('[0-9]{1,3}',gw.get('login_limit','')) else 0
    revoked=sessions.get(suspect)=='revoked'
    known=gw.get('directory')=='on'
    pressure=(8,6,12)[n-1]
    capped=0<limit<=5 and pressure>limit
    scope=db.get('full')=='deny'
    regular=(sessions.get(normal)=='active' and limit>=3 and db.get('summary')=='allow'
             and db.get('backup')=='allow')
    audit=gw.get('audit')=='on'
    checks=[dict(label=k,ok=v,detail='Пройдено' if v else reason) for k,v,reason in (
        ('Проверка сеансов',revoked and known,'Проверьте старый сеанс и допуск новых билетов.'),
        ('Серия отказов',capped,'Проверьте порог на одного клиента.'),
        ('Доступ к БД',scope,'Приложение всё ещё может читать полную таблицу.'),
        ('Штатное обслуживание',regular,'Проверьте обычный вход, сводку и резервное копирование.'),
        ('Аудит и формат настроек',schema and audit,'Проверьте набор параметров и запись событий.'))]
    return dict(blocked=revoked and known and scope and capped,available=regular,restored=schema and audit,
                checks=checks,signal=f'login_failures={pressure} limited={int(capped)} session_revoked={int(revoked)} full_denied={int(scope)} normal={int(regular)}')
