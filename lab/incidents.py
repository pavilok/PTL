"""Шесть расследований. Вариант фиксируется в назначении, оценка выполняется только сервером."""
from datetime import datetime, timedelta, timezone
from random import Random
import re
from time import sleep

from . import incident_identity, incident_services, incident_recovery
from .storage import now

CASES={
    'identity':(incident_identity,'Golden Ticket и чтение клиентской базы',90,'Credential Access','T1558.001',
        'T1558.001 · T1110.001 · T1213.006 · OWASP A07',
        'Сопоставьте билеты Kerberos, отказы входа и чтение БД. Разделите доказанные связи и гипотезы.'),
    'session':(incident_services,'Использование похищенного веб-сеанса',55,'Lateral Movement','T1550.004',
        'T1550.004 · OWASP A07',
        'Владелец продолжает работу, но в его профиле появились чужие действия. Определите границы компрометации.'),
    'archive':(incident_services,'Внеплановая выгрузка под служебной учётной записью',60,'Collection','T1560.001',
        'T1078 · T1560.001 · OWASP A01',
        'Выясните происхождение второго архива и сохраните плановое резервное копирование.'),
    'ddos':(incident_services,'DDoS на сервис формирования отчётов',60,'Impact','T1499.003',
        'T1499.003 · OWASP API4:2023',
        'Сравните распределённую нагрузку с обычными пиками. Восстановите обработку запросов и доступность сервиса.'),
    'payment':(incident_recovery,'Повторная подмена платёжных реквизитов',75,'Impact','T1565.001',
        'T1565.001 · OWASP A08',
        'После исправления платежа реквизиты меняются снова. Установите причину и проверьте очередной платёжный цикл.'),
    'recovery':(incident_recovery,'Восстановление данных после шифрования',90,'Impact','T1486',
        'T1486 · восстановление данных',
        'Определите затронутые наборы по следам инцидента и учебному коду. Восстановите данные до последней операции.')
}


EXAM_TITLES={
    'identity':'Обращения к клиентской базе',
    'session':'Оспоренная заявка покупателя',
    'archive':'Сверка заданий резервного копирования',
    'ddos':'Задержки при формировании отчётов',
    'payment':'Расхождение в платёжном реестре',
    'recovery':'Сбой при чтении таблиц'
}


def inventory():
    for key,(_,title,duration,_,_,tags,brief) in CASES.items():
        yield dict(id=key,family='incident',title=title,brief=brief,duration=duration,
                   source='ATT&CK · '+tags,revision=1)


def populate(f,ip,host):
    work=f['workshop']
    key,tag=work['case'],work['tag']
    engine,_,_,tactic,technique,_,_=CASES[key]
    pack=engine.build(key,tag)
    if f['learning']['mode']=='exam':
        work['source']='Журналы смены · '+tag
        work['neutral_title']=EXAM_TITLES[key]

    work.update(kind='incident',initial_files=pack['seed'],instructions=pack['guide'])
    f['template']['brief']+=' В отчёте сопоставьте события как минимум из двух разных журналов.'
    f['reference']=dict(tactic=tactic,technique=technique,explanation=pack['explanation'])
    rng=Random(int(tag,16))
    start=(datetime.now(timezone.utc)-timedelta(days=1)).replace(
        hour=rng.randrange(7,18),minute=rng.randrange(60),second=rng.randrange(60),microsecond=0)
    events=[]
    for i,(source,message) in enumerate(pack['events']):
        client=re.search(r'(?:^|\s)peer=([0-9.]+)',message)
        if 'trace=' not in message:
            found=re.search(r'(?:^| )(job|window|vendor|sid|sequence|batch|run)=([^ ]+)',message)
            message+=' trace='+('-'.join(found.groups()) if found else 'evt-'+tag[:5]+'-'+str(i+1))
        events.append((i*15+rng.randrange(1,9),source,message,client[1] if client else ip))
    for j,what in enumerate(rng.sample(['cache=refreshed','sync=ok','rotation=ok','queue=empty','health=ok','status=200'],4)):
        events.append((rng.randrange(1,len(events)*10),'system.log',
                       f'{what} trace=bg-{tag[:5]}{j} user=svc_{tag[-3:]}',f'10.77.1.{rng.randrange(2,250)}'))
    f['events']=[dict(id=f'E{idx:03d}',timestamp=(start+timedelta(seconds=delta)).isoformat(),host=host,
                      source=src,src_ip=address,message=msg)
                 for idx,(delta,src,msg,address) in enumerate(sorted(events),1)]
    return f


def guide(f,writable):
    w=f['workshop']
    text=['Регламент /etc/ptl/work/brief.txt','Журналы /var/log/ptl/',
          'Изменения разрешены в /etc/ptl/work.' if writable else 'Расследование. Рабочие файлы открыты для чтения.']
    if f['learning']['mode']=='training':
        text+=['','  cat brief.txt','  ptl logs','  ptl timeline',w['instructions']]
        if writable:
            text+=['Сверьте результат с исходным состоянием.','  ptl diff']
    if not writable and f['learning']['mode']=='training':
        text=[line for part in text for line in part.splitlines() if not line.lstrip().startswith(
              ('nano ','mv ','ptl restore ','cat ТАБЛИЦА.delta'))]
    return '\n'.join(text)


def checks(f,files,policy,unchanged):
    w=f['workshop']
    case,tag=w['case'],w['tag']
    engine=CASES[case][0]
    rounds=[]
    all_checks={}
    # Все три прогона должны пройти на одном и том же состоянии учебных файлов.
    for n in (1,2,3):
        if n>1:
            sleep(.4)
        unchanged()
        sample=engine.probe(case,tag,files,n)
        for check in sample['checks']:
            if not check['ok'] or check['label'] not in all_checks:
                all_checks[check['label']]=check
        round_ok=all(sample[k] is True for k in ('blocked','available','restored')) and bool(sample['checks']) and all(
            c['ok'] is True for c in sample['checks'])
        rounds.append(dict(number=n,time=now(),success=round_ok,log=sample['signal'],
                           **{k:sample[k] for k in ('blocked','available','restored')}))
    result=dict(rounds=rounds,checks=list(all_checks.values()),probe_source='ptl_incident',
                **{k:all(r[k] for r in rounds) for k in ('blocked','available','restored','success')})
    policy.update(mode='incident',case=case)
    if result['success']:
        w.pop('saved_files',None)
    else:
        w['saved_files']=files
    return policy,result,None
