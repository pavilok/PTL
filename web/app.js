'use strict';

const app = document.querySelector('#app');
const toast = document.querySelector('#toast');
const statusNames = {assigned:'Назначено', investigating:'Расследование', submitted:'На проверке', returned:'На доработке', approved:'Допуск к защите', completed:'Завершено', failed:'Не пройдено'};
const modeNames = {training:'Учебная практика', exam:'Контрольная практика'};
const safe = value => String(value ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
const roleName = role => role === 'teacher' ? 'Преподаватель' : 'Студент';
const brand = '<span class="monogram" aria-hidden="true">&gt;_</span><span><strong>PTL</strong><small>Учебный киберполигон</small></span>';
let user = null, setup = false, registering = false, currentRun = null, generation = 0, messageTimer;
let dashboard = {runs:[],cases:[],students:[]};
const drafts = new Map();

async function api(path, body) {
  const options = {credentials:'same-origin', cache:'no-store'};
  if (body !== undefined) Object.assign(options, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
  const res = await fetch('/api/' + path, options);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(typeof data.detail === 'string' ? data.detail : 'Не удалось выполнить запрос (' + res.status + ').');
    err.status = res.status;
    throw err;
  }
  return data;
}
function notify(text) {
  clearTimeout(messageTimer);
  toast.textContent = text;
  messageTimer = setTimeout(() => {toast.textContent = '';}, 5500);
}
function labelState(state) {
  const color = ({approved:'good',completed:'good',returned:'warn',submitted:'warn',failed:'bad',investigating:'info'})[state] || '';
  return '<span class="tag '+color+'">'+safe(statusNames[state]||state)+'</span>';
}
function link(path, label, cls='button secondary') {
  return '<a class="'+cls+'" href="#'+safe(path)+'">'+safe(label)+'</a>';
}
function panel(title, body) {
  return '<section class="panel"><h2>'+safe(title)+'</h2>'+body+'</section>';
}
function help(text) {return '<p class="empty">'+safe(text)+'</p>';}
function displayTime(raw) {
  const date = new Date(raw);
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleString('ru-RU',{dateStyle:'short',timeStyle:'short'});
}
function authPage() {
  const fresh = setup || registering;
  const title = setup ? 'Профиль преподавателя' : fresh ? 'Регистрация студента' : 'Вход в кабинет';
  app.innerHTML = '<main id="content" class="authpage"><section class="authcard"><div class="brand">'+brand+'</div><h1>'+title+'</h1>'+
    (setup ? '<p class="muted">Первый профиль получает права преподавателя. Студенты смогут зарегистрироваться после него.</p>' : '')+
    '<form data-form="auth" class="fields"><label>Логин<input name="name" autocomplete="username" required autofocus maxlength="80"></label>'+
    '<label>Пароль<input name="password" type="password" minlength="8" maxlength="256" placeholder="Не менее 8 символов" autocomplete="'+(fresh?'new-password':'current-password')+'" required></label>'+
    '<p class="error" role="alert"></p><button class="primary">'+(fresh?'Создать профиль':'Войти')+'</button></form>'+
    (setup?'':'<button type="button" class="textbutton" data-action="switch-auth">'+(fresh?'Войти в кабинет':'Регистрация студента')+'</button>')+'</section></main>';
}
function shell(tab, title, body, extra='') {
  const teacher = user.role==='teacher';
  const nav = teacher ? [['home','Обзор занятий','⌂'],['catalog','Сценарии','▤'],['gradebook','Журнал занятий','≡']] : [['home','Мои задания','▤']];
  app.innerHTML = '<div class="shell"><aside><a class="brand" href="#home">'+brand+'</a><nav aria-label="Разделы">'+
    nav.map(([path,text,icon])=>'<a href="#'+path+'" '+(tab===path?'class="active" aria-current="page"':'')+'><span class="navmark" aria-hidden="true">'+icon+'</span>'+text+'</a>').join('')+
    '</nav><div class="profile"><strong>'+safe(user.name)+'</strong><small>'+roleName(user.role)+'</small></div></aside><div><header class="topbar"><span>Кабинет '+(teacher?'преподавателя':'студента')+'</span><button class="secondary" type="button" data-action="logout">Выйти</button></header>'+
    '<main class="page" id="content"><div class="pagehead"><h1>'+safe(title)+'</h1>'+extra+'</div>'+body+'</main></div></div>';
  document.title = title+' · PTL';
}
function runTable(runs) {
  if (!runs.length) return help(user.role==='teacher'?'Занятий пока нет. Выберите сценарий и назначьте практику.':'Назначенных занятий пока нет.');
  return '<div class="tablewrap"><table><thead><tr><th>Занятие</th>'+(user.role==='teacher'?'<th>Студент</th>':'')+'<th>Режим</th><th>Этап</th><th>Балл</th><th>Проверок</th><th></th></tr></thead><tbody>'+
    runs.map(r=>'<tr><td>'+safe(r.title)+'</td>'+(user.role==='teacher'?'<td>'+safe(r.student)+'</td>':'')+'<td>'+safe(modeNames[r.mode]||r.mode)+'</td><td>'+labelState(r.state)+'</td><td>'+safe(r.score??'—')+'</td><td>'+safe(r.attempts??0)+'</td><td>'+link('run/'+encodeURIComponent(r.id),'Открыть')+'</td></tr>').join('')+'</tbody></table></div>';
}
function home(grade=false) {
  const list=dashboard.runs||[];
  const teacher=user.role==='teacher';
  const metrics=[['Всего занятий',list.length],['На проверке',list.filter(r=>r.state==='submitted').length],['Завершено',list.filter(r=>r.state==='completed').length]];
  const metricHtml='<div class="metrics">'+metrics.map(([k,v])=>'<div class="metric"><small>'+k+'</small><b>'+v+'</b></div>').join('')+'</div>';
  shell(grade?'gradebook':'home',grade?'Журнал занятий':teacher?'Обзор занятий':'Мои задания',
    metricHtml+panel(grade?'Ведомость':teacher?'Назначенные занятия':'Задания преподавателя',runTable(list)),
    grade?'<a class="button secondary" href="/api/gradebook.csv" download>Скачать CSV</a>':teacher?link('catalog','Назначить занятие','button'):'');
}
function catalog() {
  const cards=(dashboard.cases||[]).map(c=>'<article class="panel case"><div class="row"><span class="tag info">'+safe(c.source)+'</span>'+(c.duration?'<small>'+safe(c.duration)+' мин</small>':'')+'</div><h2>'+safe(c.title)+'</h2><p>'+safe(c.brief)+'</p><div class="actions">'+link('assign/'+encodeURIComponent(c.id),'Назначить','button')+'</div></article>').join('');
  shell('catalog','Сценарии','<div class="cards">'+(cards||help('Каталог пуст.'))+'</div>');
}
function assign(caseId) {
  const c=dashboard.cases.find(x=>String(x.id)===caseId);
  if (!c) return shell('catalog','Сценарий недоступен',link('catalog','К каталогу'));
  const students=dashboard.students||[];
  const f=students.length?'<form class="fields" data-form="assign"><label>Студент<select name="student" required>'+students.map(s=>'<option value="'+safe(s.id)+'">'+safe(s.name)+'</option>').join('')+'</select></label>'+
    '<div class="fieldrow"><label>Режим<select name="mode"><option value="training">Учебная практика — с подсказками</option><option value="exam">Контрольная практика — самостоятельно</option></select></label><label id="time-field" hidden>На отчёт, минут<input type="number" name="minutes" min="5" max="240" value="60" disabled></label></div>'+
    '<p class="error" role="alert"></p><div class="actions"><button>Назначить занятие</button>'+link('catalog','Отмена')+'</div></form>' : help('Для назначения нужен зарегистрированный студент.');
  shell('catalog','Назначение занятия',panel(c.title,'<p>'+safe(c.brief)+'</p>'+f),link('catalog','К каталогу'));
}
function reportHistory(items) {
  return [...items].map((r,i)=>'<details class="panel"'+(i===items.length-1?' open':'')+'><summary>Отчёт · версия '+(i+1)+'</summary><p class="prewrap">'+safe(r.text)+'</p>'+
    (r.evidence?.length?'<p class="evidence">События · '+safe(r.evidence.join(', '))+'</p>':'')+
    (r.decision?'<p>Решение · '+safe(({accepted:'Принят',approved:'Принят',returned:'На доработку',pending:'На проверке',submitted:'На проверке',rejected:'На доработку'})[r.decision]||r.decision)+'</p>':'')+
    (r.score!=null?'<p>Оценка · '+safe(r.score)+' / 100</p>':'')+(r.comment?'<p class="notice prewrap">'+safe(r.comment)+'</p>':'')+'</details>').join('');
}
function checkHistory(items) {
  return items.map((item,i)=>'<details class="panel"'+(i===items.length-1?' open':'')+'><summary>Проверка '+(i+1)+' · '+(item.success?'пройдена':'требуется доработка')+'</summary><ul class="checks">'+(item.checks||[]).map(c=>'<li><span class="tag '+(c.ok?'good':'warn')+'" aria-label="'+(c.ok?'Пройдено':'Ошибка')+'">'+(c.ok?'✓':'×')+'</span><div><strong>'+safe(c.label)+'</strong><p>'+safe(c.detail)+'</p></div></li>').join('')+'</ul></details>').join('');
}
function screenRun(r) {
  currentRun=r;
  const teacher=user.role==='teacher';
  const reports=r.reports||[], checks=r.checks||[];
  const writable=['investigating','returned'].includes(r.state);
  const canCheck=r.state==='approved';
  let body='<section class="panel"><div class="row">'+labelState(r.state)+'<span class="tag">'+safe(modeNames[r.mode]||r.mode)+'</span>'+(teacher?'<span class="tag">'+safe(r.student)+'</span>':'')+'</div><p class="prewrap">'+safe(r.brief)+'</p>'+
    (r.mode==='exam'&&r.deadline&&['investigating','returned'].includes(r.state)?'<p>Срок сдачи · <time datetime="'+safe(r.deadline)+'">'+safe(displayTime(r.deadline))+'</time></p>':'');
  if (!teacher) {
    if(r.state==='assigned') body+='<div class="actions"><button type="button" data-action="start">Начать расследование</button></div>';
    if(writable||canCheck||r.state==='submitted') body+='<div class="actions"><a class="button terminal-link" href="/terminal.html?id='+encodeURIComponent(r.id)+'"><b>&gt;_</b> Открыть терминал</a>'+
      (canCheck?'<button type="button" data-action="check">Проверить результат</button>':'')+'</div>';
    if(r.state==='submitted') body+='<p class="notice">Отчёт передан преподавателю.</p>';
    if(canCheck) body+='<p class="notice">Отчёт принят. Измените рабочие файлы в терминале и запустите проверку.</p>';
    if(r.state==='completed') body+='<p class="notice">Защита прошла проверку. Занятие завершено.</p>';
  }
  body+='</section>';
  if(!teacher && r.mode==='training' && r.guide && (writable||canCheck)) body+='<details class="panel"><summary>Подсказки к практике</summary><p class="prewrap">'+safe(r.guide)+'</p></details>';
  if(!teacher && writable) {
    const draft=drafts.get(String(r.id))||(r.state==='returned'?reports.at(-1):{})||{};
    body+=panel(r.state==='returned'?'Доработка отчёта':'Отчёт о расследовании','<form data-form="report" class="fields"><label>Ход расследования и меры защиты<textarea name="text" rows="7" minlength="20" maxlength="24000" required placeholder="Опишите хронологию, причину инцидента и предложенные меры защиты">'+safe(draft.text||'')+'</textarea></label>'+
      '<label>Номера событий из двух разных журналов<input name="evidence" required placeholder="Например, E003 E007" value="'+safe((draft.evidence||[]).join(' '))+'"></label><p class="error" role="alert"></p><div class="actions"><button>Отправить на проверку</button></div></form>');
  }
  body+=reportHistory(reports);
  if(teacher && r.state==='submitted') body+=panel('Проверка отчёта','<form data-form="review" class="fields"><div class="fieldrow"><label>Решение<select name="decision"><option value="accept">Одобрить и открыть реагирование</option><option value="return">Вернуть на доработку</option></select></label><label>Оценка, от 0 до 100<input type="number" name="score" min="0" max="100" step="1" required></label></div>'+
    '<label>Комментарий студенту<textarea name="comment" maxlength="4000" rows="3" placeholder="Что подтверждено и что нужно уточнить"></textarea></label><p class="error" role="alert"></p><div class="actions"><button>Сохранить решение</button></div></form>');
  if(teacher && r.events?.length) body+='<details class="panel"><summary>События задания · '+r.events.length+'</summary><div class="tablewrap"><table><thead><tr><th>Время</th><th>ID</th><th>Источник</th><th>Событие</th></tr></thead><tbody>'+r.events.map(e=>'<tr><td>'+safe(e.timestamp)+'</td><td>'+safe(e.id)+'</td><td>'+safe(e.source)+'</td><td>'+safe(e.message)+'</td></tr>').join('')+'</tbody></table></div></details>';
  body+=checkHistory(checks);
  shell(teacher?'gradebook':'home',r.title,body,'<div class="actions"><button type="button" class="secondary" data-action="refresh">Обновить</button>'+link(teacher?'gradebook':'home','К списку занятий')+'</div>');
}
async function render() {
  const request=++generation;
  if(!user){authPage();return;}
  const [page,rawId='']=location.hash.replace(/^#/,'').split('/');
  let id='';
  try {
    id=decodeURIComponent(rawId);
    if(page==='run' && /^\d+$/.test(id)) {
      const r=await api('runs/'+id);
      if(request===generation) screenRun(r);
      return;
    }
    const data=await api('dashboard');
    if(request!==generation)return;
    dashboard=data;
    currentRun=null;
    if(user.role==='teacher') {
      if(page==='catalog') return catalog();
      if(page==='gradebook') return home(true);
      if(page==='assign') return assign(id);
    }
    home();
  } catch(err) {
    if(request!==generation)return;
    if(err.status===401){user=null;drafts.clear();authPage();return;}
    shell('home','Не удалось открыть раздел',panel('Ошибка загрузки','<p>'+safe(err.message)+'</p><div class="actions"><button type="button" data-action="refresh">Повторить</button>'+link('home','В кабинет')+'</div>'));
  }
}
function go(path) {
  if(location.hash==='#'+path) return render();
  location.hash=path;
}
function evidenceIds(value) {return [...new Set(String(value).split(/[\s,;]+/).filter(Boolean))];}
app.addEventListener('input',event=>{
  const form=event.target.closest('form[data-form="report"]');
  if(form && currentRun) drafts.set(String(currentRun.id),{text:form.elements.text.value,evidence:evidenceIds(form.elements.evidence.value)});
});
app.addEventListener('change',event=>{
  const field=event.target;
  if(field.name==='mode'){
    const holder=document.querySelector('#time-field');
    if(holder){holder.hidden=field.value!=='exam';holder.querySelector('input').disabled=holder.hidden;}
  }
  if(field.name==='decision') field.form.elements.comment.required=field.value==='return';
});
app.addEventListener('click',async event=>{
  const b=event.target.closest('button[data-action]');
  if(!b || b.disabled)return;
  const a=b.dataset.action;
  if(a==='switch-auth'){registering=!registering;return authPage();}
  if(a==='refresh')return render();
  b.disabled=true;
  try {
    if(a==='logout') {
      await api('logout',{});
      user=null;registering=false;currentRun=null;drafts.clear();dashboard={runs:[],cases:[],students:[]};
      history.replaceState(null,'',location.pathname);
      return await init();
    }
    if(['start','check'].includes(a)&&currentRun){
      await api('runs/'+encodeURIComponent(currentRun.id)+'/'+a,{});
      await render();
      if(a==='check') document.querySelectorAll('details.panel').item(document.querySelectorAll('details.panel').length-1)?.scrollIntoView({block:'nearest'});
      return;
    }
  } catch(err){notify(err.message);} finally {b.disabled=false;}
});
app.addEventListener('submit',async event=>{
  const f=event.target.closest('form[data-form]');
  if(!f)return;
  event.preventDefault();
  const button=f.querySelector('button:not([type="button"])');
  if(button.disabled)return;
  button.disabled=true;
  const field=f.querySelector('.error');
  field.textContent='';
  const values=Object.fromEntries(new FormData(f));
  try{
    if(f.dataset.form==='auth') {
      const registration=setup||registering;
      const credentials={name:values.name.trim(),password:values.password};
      await api(registration?'register':'login',credentials);
      let me=await api('me');
      if(registration&&!me.user){await api('login',credentials);me=await api('me');}
      if(!me.user)throw new Error('Вход не выполнен. Проверьте логин и пароль.');
      user=me.user;setup=false;registering=false;
      return await go('home');
    }
    if(f.dataset.form==='assign'){
      const id=decodeURIComponent(location.hash.split('/')[1]||'');
      const chosen=dashboard.cases.find(c=>String(c.id)===id);
      if(!chosen)throw new Error('Сценарий недоступен. Откройте каталог заново.');
      const run=await api('assign',{case:chosen.id,student:Number(values.student),mode:values.mode,minutes:Number(values.minutes||60)});
      notify('Практика назначена.');
      return await go('run/'+encodeURIComponent(run.id));
    }
    const prefix='runs/'+encodeURIComponent(currentRun.id)+'/';
    if(f.dataset.form==='report'){
      await api(prefix+'report',{text:values.text.trim(),evidence:evidenceIds(values.evidence)});
      drafts.delete(String(currentRun.id));notify('Отчёт отправлен.');
    }
    if(f.dataset.form==='review'){
      await api(prefix+'review',{accept:values.decision==='accept',score:Number(values.score),comment:values.comment.trim()});
      notify('Решение сохранено.');
    }
    await render();
  } catch(err){field.textContent=err.message;} finally{button.disabled=false;}
});
async function init(){
  try{const me=await api('me');user=me.user;setup=me.setup;await render();}
  catch(err){app.innerHTML='<main class="authpage" id="content"><section class="authcard"><h1>PTL</h1><p class="error">'+safe(err.message)+'</p><a class="button secondary" href="/">Повторить</a></section></main>';}
}
// Обновляем допуск после решения преподавателя, сохраняя текст открытой формы.
document.addEventListener('visibilitychange',()=>{
  if(document.visibilityState==='visible' && user?.role==='student' && currentRun?.state==='submitted')render();
});
window.addEventListener('pageshow',event=>{if(event.persisted && user) render();});
window.addEventListener('hashchange',render);
init();
