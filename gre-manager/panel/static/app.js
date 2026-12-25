'use strict';
const $ = (q, root = document) => root.querySelector(q);
const $$ = (q, root = document) => [...root.querySelectorAll(q)];
const fa = new Intl.NumberFormat('fa-IR', {maximumFractionDigits: 1});
const latin = new Intl.NumberFormat('en-US', {maximumFractionDigits: 1});
const clock = new Intl.DateTimeFormat('fa-IR', {timeZone:'Asia/Tehran', hour:'2-digit', minute:'2-digit'});
const esc = x => String(x ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const icon = name => `<svg class="icon" aria-hidden="true"><use href="#i-${name}"/></svg>`;
let state, csrf = '', page = 'gre', toastTimer, activeJob = null;
const expanded = new Set();
const connectionPages = ['gre','direct'];
const errors = {
  auth:'اطلاعات ورود درست نیست یا نشست منقضی شده است.', csrf:'نشست صفحه تازه نیست؛ صفحه را دوباره بارگذاری کن.',
  rate_limit:'تعداد تلاش‌های ورود زیاد شده؛ پنج دقیقه دیگر تلاش کن.',
  overlap:'پورت‌های این اتصال با اتصال دیگری هم‌پوشانی دارند. ابتدا پورت را از اتصال قبلی جدا کن.',
  gre_exists:'برای این دو سرور یک GRE وجود دارد. پورت‌ها و مقصدهای جدید را به همان اتصال اضافه کن.',
  cleanup_pending:'تونل حذف شد؛ پاک‌سازی سمت خارج هنوز کامل نیست. در تنظیمات، اتصال سرور را بررسی و پاک‌سازی را دوباره انجام بده. اگر عامل قدیمی است، ابتدا اتصال SSH را ویرایش و دوباره متصل کن.',
  reserved:'یکی از پورت‌ها برای ورود پنل یا SSH محفوظ است. پورت دیگری انتخاب کن.',
  local_ip:'IP ورودی باید روی همین سرور ایران فعال باشد.', loop:'مقصد انتقال مستقیم نمی‌تواند خود سرور ورودی باشد.',
  dns:'دامنه مقصد به IPv4 معتبر تبدیل نشد. آدرس و DNS را بررسی کن.',
  server:'ابتدا یک سرور خارج را در پنل متصل و انتخاب کن.',
  ssh:'اتصال SSH یا آماده‌سازی خارج انجام نشد. آدرس، پورت و دسترسی root یا sudo را بررسی کن.',
  ssh_key:'کلید مدیریت این سرور موجود نیست؛ سرور خارج را دوباره اضافه کن و در اتصال انتخاب کن.',
  gre_probe:'پاسخ GRE دریافت نشد؛ دسترسی پروتکل ۴۷ و مسیر دو سرور را بررسی کن. تنظیم قبلی بازیابی می‌شود.',
  external_conflict:'یک انتقال خارج از مدیریت این پنل با پورت‌های انتخابی تداخل دارد. پیش از ادامه باید جداگانه منتقل شود.',
  device_conflict:'رابط هم‌نام متعلق به تنظیم دیگری است و تغییر داده نشد.', route_conflict:'آدرس داخلی GRE با یک مسیر موجود تداخل دارد.',
  recovering:'بازیابی تغییر قبلی هنوز تمام نشده است. کمی صبر کن.', busy:'عملیات دیگری در خارج در حال انجام است؛ کمی صبر کن.',
  port_in_use:'پورت انتخابی پنل در حال استفاده است.', in_use:'این سرور هنوز در یک اتصال GRE استفاده می‌شود.',
  certificate:'گواهی و کلید خصوصی با هم سازگار نیستند یا فایل‌ها معتبر نیستند.', password:'رمز جدید باید بین ۱۲ تا ۲۵۶ کاراکتر باشد.',
  unavailable:'سرویس مدیریت در حال راه‌اندازی مجدد است؛ چند لحظه دیگر تلاش می‌کنیم.', not_found:'این مورد دیگر موجود نیست.',
  storage:'فضای آزاد یا سقف بکاپ برای ساخت یک فایل قابل‌بازیابی کافی نیست.'
};

function bytes(value) {
  let n = Number(value) || 0, i = 0;
  const units = ['B','KB','MB','GB','TB'];
  while (n >= 1024 && i < 4) { n /= 1024; i++; }
  return `${latin.format(n)} ${units[i]}`;
}
function speed(value) { return latin.format((Number(value) || 0) / 1e6); }
function when(value) { return value ? clock.format(new Date(value * 1000)) : '—'; }
function failText(error) {
  if (errors[error.code]) return errors[error.code];
  const text = String(error.error || error.message || '');
  if (/port range|ports|port mapping|mapped input|Port translation/i.test(text)) return 'پورت‌های ورودی نباید تکراری باشند. برای هر مقصد متفاوت، یک ردیف با یک پورت ورودی بنویس؛ مقصد خالی یعنی همان شماره.';
  if (/hostname|IPv4|unicast|address/i.test(text)) return 'آدرس واردشده معتبر نیست. IP یا دامنه را بدون http و شماره پورت وارد کن.';
  if (/whole number|between|speed|number/i.test(text)) return 'مقدار عددی را در محدوده مجاز وارد کن.';
  if (/corrupt|backup|archive|telemetry/i.test(text)) return 'فایل پشتیبان معتبر نیست یا امکان بازیابی آن وجود ندارد.';
  if (/password/i.test(text)) return 'رمز عبور را بررسی کن؛ رمز جدید باید حداقل ۱۲ کاراکتر باشد.';
  if (/protocol/i.test(text)) return 'حداقل یکی از پروتکل‌های TCP و UDP را انتخاب کن.';
  return 'عملیات انجام نشد. وضعیت اتصال و مقادیر واردشده را بررسی کن.';
}
function eventText(message) {
  const pairs = [
    ['Existing GRE pairs imported','تونل‌های قبلی شناسایی شدند؛ مقدارهای فعلی حفظ شده‌اند.'],
    ['Network configuration saved','تنظیمات اتصال ذخیره و اعمال شد.'],
    ['Foreign server connected','سرور خارج با کلید مدیریت اختصاصی متصل شد.'],
    ['Previous network settings restored','تغییر ناموفق بود؛ تنظیمات قبلی بازیابی شد.'],
    ['Local rollback completed','تنظیمات ایران بازیابی شد؛ بازیابی خارج دوباره تلاش می‌شود.'],
    ['Owned GRE state refreshed','پس از سه بررسی ناموفق، تنظیمات GRE تازه‌سازی شد.'],
    ['Panel port change rolled back','ورود در پورت جدید تأیید نشد؛ پورت قبلی پنل بازیابی شد.'],
    ['Update scheduled','به‌روزرسانی برنامه زمان‌بندی شد.'],
    ['Foreign cleanup pending','تونل حذف شد؛ پاک‌سازی مقصد در انتظار اتصال دوباره است.'],
    ['Unused foreign management','اتصال مدیریت بدون استفاده از دو طرف پاک شد.'],
  ];
  for (const [prefix, copy] of pairs) if (message.startsWith(prefix)) return copy;
  return failText({message});
}
async function api(route, payload, options = {}) {
  const read = payload === undefined;
  let url = '/api/' + route;
  if (options.query) url += '?' + new URLSearchParams(options.query);
  const response = await fetch(url, {method:read ? 'GET':'POST', credentials:'same-origin',
    headers: read ? {} : {'Content-Type':'application/json','X-Gremgr-CSRF':csrf},
    body: read ? undefined : JSON.stringify(payload)});
  const data = await response.json();
  if (!response.ok) { const e = Object.assign(new Error(failText(data)), data); e.status = response.status; throw e; }
  return data;
}
function showToast(text) {
  clearTimeout(toastTimer); $('#toast').textContent = text; $('#toast').hidden = false;
  toastTimer = setTimeout(() => { $('#toast').hidden = true; }, 4200);
}
function showLogin() {
  $('#app').hidden = true; $('#login-view').hidden = false;
  nordReset();
  $('#v2-invite-form').reset(); $('#v2-pair-form').reset(); $('#v2-invite-output').hidden = true;
}
function setError(form, error) {
  $('.form-error', form).textContent = failText(error);
  $$('[aria-invalid]', form).forEach(x => x.removeAttribute('aria-invalid'));
  if (error.field && form.elements[error.field] instanceof HTMLElement) {
    form.elements[error.field].setAttribute('aria-invalid','true'); form.elements[error.field].focus();
  }
}
function setBusy(form, value) {
  const button = $('button[type=submit]', form);
  button.disabled = value;
  if (value) { button.dataset.label = button.textContent; button.textContent = 'در حال بررسی…'; }
  else if (button.dataset.label) button.textContent = button.dataset.label;
}

async function refresh(quiet = false) {
  try {
    state = await api('state'); csrf = state.csrf;
    $('#login-view').hidden = true; $('#app').hidden = false;
    $('#sync-state').classList.toggle('stale', !state.sampled_at || Date.now()/1000 - state.sampled_at > 20);
    $('#sync-state span').textContent = state.sampled_at ? 'به‌روز · ' + when(state.sampled_at) : 'آمار در حال آماده‌شدن';
    $('#recovery-alert').hidden = !state.recovering;
    $('#footer-sample').textContent = state.sampled_at ? 'آخرین نمونه: ' + when(state.sampled_at) : 'منتظر اولین نمونه آمار';
    render();
    if (!quiet) await api('web.confirm', {port: Number(location.port) || (location.protocol === 'https:' ? 443 : 80)});
  } catch (e) {
    if (e.status === 401) showLogin();
    else { $('#sync-state').classList.add('stale'); $('#sync-state span').textContent = 'ارتباط پنل قطع است'; if (!quiet) showToast(failText(e)); }
  }
}

function navigate() {
  const previous = page;
  page = [...connectionPages,'nord','groups','benchmark','settings'].includes(location.hash.slice(1)) ? location.hash.slice(1) : 'gre';
  if (previous !== page) window.scrollTo(0,0);
  $$('.tabs a').forEach(x => { if(x.dataset.page === page) x.setAttribute('aria-current','page'); else x.removeAttribute('aria-current'); });
  $('#connections-page').hidden = !connectionPages.includes(page);
  for (const name of ['nord','groups','benchmark','settings']) $('#' + name + '-page').hidden = page !== name;
  if (connectionPages.includes(page)) {
    const gre = page === 'gre';
    $('#page-title').textContent = gre ? 'تونل‌های GRE' : 'انتقال مستقیم';
    $('#page-eyebrow').textContent = gre ? 'اتصال بین دو سرور' : 'IPTABLES';
    $('#page-description').textContent = gre ? 'وضعیت مسیرها و ترافیک، در یک نگاه.' : 'انتقال پورت‌های ایران به IP یا دامنه مقصد.';
    $('#add-connection span').textContent = gre ? 'افزودن GRE' : 'افزودن انتقال';
  }
  if(page==='nord'&&previous!==page){ndHealthVisited=false;ndHealthPending=true;}
  if (state) render();
  if (page === 'benchmark') {
    benchJob ??= sessionStorage.getItem('gremgr-benchmark');
    if (benchJob) pollBenchmark(benchJob);
  }
}

function render() {
  $('#gre-count').textContent = fa.format(state.connections.filter(x=>x.kind==='gre').length);
  $('#direct-count').textContent = fa.format(state.connections.filter(x=>x.kind==='direct').length);
  $('#version').textContent = 'v' + state.version;
  if (page === 'settings') return renderSettings();
  if (page === 'nord') { nordInit(); ndRunPendingHealth(); return; }
  if (page === 'groups' || page === 'benchmark') {
    if (!v2Load && Date.now() - v2LoadedAt >= 5000) {
      v2Load = refreshGroups().catch(error => {
        if (page === 'groups') $('#v2-group-list').textContent = failText(error);
        else setError(benchForm,error);
      }).finally(() => { v2Load = null; });
    }
    return;
  }
  const items = state.connections.filter(x=>x.kind === page);
  const ids = new Set(items.map(x=>x.id));
  $('#metric-active').textContent = fa.format(items.filter(x=>x.enabled).length);
  $('#metric-total').textContent = 'از ' + fa.format(items.length) + ' اتصال ثبت‌شده';
  $('#metric-down').textContent = speed(items.reduce((n,x)=>n+x.rate.down,0));
  $('#metric-up').textContent = speed(items.reduce((n,x)=>n+x.rate.up,0));
  $('#metric-usage').textContent = bytes(state.stats.today.filter(x=>ids.has(x.identity)).reduce((n,x)=>n+x.up+x.down,0));
  renderConnections(items); renderChart(ids); renderEvents();
}

function statusFor(c) {
  if (!c.enabled) return ['paused','متوقف'];
  const value = c.kind === 'gre' ? c.health?.gre : c.health?.tcp;
  if (value === true) return ['','بررسی شد'];
  if (value === false) return ['error',c.kind === 'gre'?'بدون پاسخ GRE':'بدون پاسخ TCP'];
  return ['warning','فعال · بررسی نشده'];
}
function totalFor(id, port = 'all') { return state.stats.totals.find(x=>x.identity===id && x.port===String(port)) || {up:0,down:0}; }
function renderConnections(items) {
  const list = $('#connection-list');
  if (!items.length) {
    list.innerHTML = `<div class="empty"><div class="empty-icon">${icon(page==='gre'?'link':'route')}</div><h2>هنوز اتصالی اضافه نشده</h2><p>${page==='gre'?'سرور خارج را متصل کن و اولین تونل را بساز.':'مقصد و پورت‌ها را وارد کن؛ آماده‌سازی روی ایران انجام می‌شود.'}</p><button class="button secondary" data-action="add">${icon('plus')}افزودن اولین اتصال</button></div>`;
    return;
  }
  $('.empty',list)?.remove();
  $$('.connection',list).forEach(x=>{if(!items.some(c=>c.id===x.dataset.id))x.remove();});
  for (const c of items) {
    let row = $(`.connection[data-id="${c.id}"]`, list);
    if (!row) {row=document.createElement('article');row.className='connection';row.dataset.id=c.id;list.append(row);}
    const focusAction = row.contains(document.activeElement) ? document.activeElement.dataset.action : null;
    row.classList.toggle('paused',!c.enabled);
    const [style,status] = statusFor(c), total = totalFor(c.id);
    row.innerHTML = `<div class="connection-row"><div class="connection-title"><div class="connection-avatar">${icon(c.kind==='gre'?'link':'route')}</div><div><h3 class="connection-name">${esc(c.name)}</h3><div class="connection-meta"><span class="status ${style}"><i></i>${status}</span>${c.kind==='gre'?`<code dir="ltr">MTU ${esc(c.mtu)}</code>`:`<code dir="ltr">${c.protocols.map(x=>x.toUpperCase()).join(' + ')}</code>`}</div></div></div>
      <div class="destination"><div class="path-end" dir="ltr"><span>${esc(c.listen_ip)}</span></div><div class="path-end secondary-value" dir="ltr">${icon('arrow')}<span>${esc(c.target_host)}</span></div></div>
      <div class="ports-cell"><span class="data-label">پورت‌ها</span><span class="ports-badge" dir="ltr" title="${esc(c.ports)}">${c.ports==='all'?'همه پورت‌ها':esc(c.ports)}</span></div>
      <div class="speed-cell"><span class="data-label">دریافت / ارسال · Mbps</span><div class="speed-value"><span class="down">${speed(c.rate.down)}</span><span>/</span><span class="up">${speed(c.rate.up)}</span></div></div>
      <div class="usage-cell"><span class="data-label">مصرف کل</span><span class="data-value" dir="ltr">${bytes(total.up+total.down)}</span></div>
      <div class="row-actions"><button class="icon-button probe-button" data-action="probe" aria-label="تست اتصال ${esc(c.name)}" title="تست اتصال">${icon('refresh')}</button><button class="icon-button" data-action="edit" aria-label="ویرایش ${esc(c.name)}" title="ویرایش">${icon('edit')}</button><button class="icon-button" data-action="toggle" aria-label="${c.enabled?'توقف':'راه‌اندازی'} ${esc(c.name)}" title="${c.enabled?'توقف':'راه‌اندازی'}">${icon('power')}</button><button class="icon-button delete" data-action="delete" aria-label="حذف ${esc(c.name)}" title="حذف">${icon('trash')}</button><button class="icon-button expand-button" data-action="expand" aria-label="جزئیات ${esc(c.name)}" aria-expanded="${expanded.has(c.id)}">${icon('chevron')}</button></div></div>
      <div class="connection-details" ${expanded.has(c.id)?'':'hidden'}>${detailsFor(c)}</div>`;
    if (focusAction) row.querySelector(`[data-action="${focusAction}"]`)?.focus({preventScroll:true});
  }
}

function portRate(c, port, direction) { return c.port_rates?.[String(port)]?.[direction] || 0; }
function liveValue(c, port, direction) { return `<span data-live-port="${esc(port)}" data-direction="${direction}">${speed(port==='all'?c.rate[direction]:portRate(c,port,direction))}</span>`; }
function detailsFor(c) {
  const total=totalFor(c.id), limit=v=>v?`${latin.format(v)} Mbps`:'نامحدود';
  const health = value => value===true?'پاسخ دریافت شد':value===false?'بدون پاسخ':'بررسی نشده';
  const metrics = [['IP فعلی مقصد',c.resolved_ip],['سقف دریافت',limit(c.download_mbps)],['سقف ارسال',limit(c.upload_mbps)],['مصرف کل',bytes(total.up+total.down)],
    ...(c.kind==='gre'?[['پینگ GRE',c.health?.latency_ms!=null?latin.format(c.health.latency_ms)+' ms':'بررسی نشده'],['افت بسته',c.health?.loss_percent!=null?latin.format(c.health.loss_percent)+'%':'بررسی نشده']]:[]),['سرویس TCP',health(c.health?.tcp)],['سرویس UDP',health(c.health?.udp)]];
  let output = `<div class="detail-grid">${metrics.map(([label,value])=>`<div><span class="data-label">${esc(label)}</span><span class="detail-value">${esc(value)}</span></div>`).join('')}</div>`;
  const ports=[...new Set([...state.stats.totals.filter(x=>x.identity===c.id&&x.port!=='all').map(x=>x.port),...Object.keys(c.port_rates||{}),...Object.keys(c.port_map||{}),...(c.measured_ports||[]).map(String)])].sort((a,b)=>Number(a)-Number(b));
  if(ports.length) output+=`<div class="table-scroll"><table class="detail-table port-traffic"><thead><tr><th>ورودی ← مقصد</th><th>مصرف ارسال / دریافت</th><th>سرعت ارسال / دریافت · Mbps</th></tr></thead><tbody>${ports.map(p=>{const x=totalFor(c.id,p);return `<tr><td><bdi dir="ltr">${esc(p)} → ${esc(c.port_map?.[p]||c.target_port||p)}</bdi></td><td dir="ltr">${bytes(x.up)} / ${bytes(x.down)}</td><td class="live-rate" dir="ltr">${liveValue(c,p,'up')} / ${liveValue(c,p,'down')}</td></tr>`;}).join('')}</tbody></table></div>`;
  const map=Object.entries(c.port_map||{}); if(map.length)output+=`<p class="detail-note">نگاشت‌ها: <bdi dir="ltr">${map.map(([a,b])=>esc(a+':'+b)).join(' · ')}</bdi></p>`;
  output+=`<p class="detail-note">سرعت‌ها هر ثانیه تازه می‌شوند. در حالت «همه پورت‌ها»، نگاشت‌ها خودکار تفکیک می‌شوند؛ پورت‌های دیگر را در ویرایش اتصال برای آمار انتخاب کن. تست UDP به پاسخ واقعی سرویس نیاز دارد.</p><button class="button secondary compact" data-action="probe">${icon('refresh')}بررسی دوباره اتصال</button>`;
  return output;
}

function renderChart(ids) {
  const target=$('#traffic-chart');
  // State also includes per-connection points so the two pages never mix traffic.
  const selected=state.stats.series?.filter(x=>x.kind===page) || [];
  const grouped=new Map();
  for(const p of selected){const x=grouped.get(p.at)||{at:p.at,up:0,down:0};x.up+=p.up;x.down+=p.down;grouped.set(p.at,x);}
  const points=[...grouped.values()].sort((a,b)=>a.at-b.at);
  if(points.length<2){target.innerHTML='<div class="chart-empty">پس از ثبت نمونه‌های مصرف، نمودار اینجا نمایش داده می‌شود.</div>';return;}
  const W=Math.max(320,target.clientWidth),H=160,left=65,right=12,top=8,bottom=26,max=Math.max(1024,...points.map(x=>Math.max(x.up,x.down)));
  const start=Date.now()/1000-86400,end=Date.now()/1000;
  const x=t=>left+(t-start)/(end-start)*(W-left-right),y=n=>top+(1-n/max)*(H-top-bottom);
  const line=key=>points.map((p,i)=>(i?'L':'M')+x(p.at).toFixed(1)+','+y(p[key]).toFixed(1)).join(' ');
  const ticks=[0,.5,1].map(f=>`<line x1="${left}" x2="${W-right}" y1="${y(max*f)}" y2="${y(max*f)}" stroke="#2b3830" stroke-dasharray="3 5"/><text x="${left-9}" y="${y(max*f)+3}" text-anchor="end">${esc(bytes(max*f))}</text>`).join('');
  const times=[0,.25,.5,.75,1].map(f=>`<text x="${x(start+(end-start)*f)}" y="${H-2}" text-anchor="${f===0?'start':f===1?'end':'middle'}">${esc(when(start+(end-start)*f))}</text>`).join('');
  target.innerHTML=`<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="نمودار حجم ارسال و دریافت در ۲۴ ساعت گذشته؛ واحد بایت در هر پنج دقیقه" preserveAspectRatio="none">${ticks}<path d="${line('down')}" fill="none" stroke="#9ce0c4" stroke-width="1.8" vector-effect="non-scaling-stroke"/><path d="${line('up')}" fill="none" stroke="#9baed1" stroke-width="1.5" vector-effect="non-scaling-stroke"/>${times}</svg>`;
}
function renderEvents() {
  $('#events-list').innerHTML=state.events.length?state.events.slice(0,5).map(x=>`<div class="event ${esc(x.kind)}"><i class="dot"></i><span class="event-message">${esc(eventText(x.message))}</span><time>${when(x.at)}</time></div>`).join(''):'<p class="empty-line">رویداد تازه‌ای ثبت نشده است.</p>';
}
function renderSettings() {
  const form=$('#settings-form');
  const storage=state.storage;
  if(storage){
    const usage=(used,limit)=>`${latin.format(used/1048576)} از ${latin.format(limit/1048576)} MiB`;
    $('#storage-status').textContent=`تله‌متری ${usage(storage.telemetry_bytes,storage.telemetry_limit)} · بکاپ‌ها ${usage(storage.backup_bytes,storage.backup_limit)} · فضای آزاد ${bytes(storage.free_bytes)}`;
  }
  if (!form.dataset.dirty) {
    form.elements.v2_limit_up.value = state.settings.v2_limits?.up ?? '';
    form.elements.v2_limit_down.value = state.settings.v2_limits?.down ?? '';
    form.elements.v2_conntrack_high.value = state.settings.v2_conntrack_guard?.high ?? '';
    form.elements.v2_conntrack_low.value = state.settings.v2_conntrack_guard?.low ?? '';
  }
  const cert=state.certificate||{},labels={ready:'گواهی معتبر IP · تمدید خودکار فعال',pending:'صدور گواهی خودکار در انتظار اجرا',renewing:'در حال بررسی و تمدید گواهی',error:'صدور یا تمدید گواهی نیاز به بررسی دارد',manual:'گواهی دستی · تمدید خودکار غیرفعال'};
  $('#certificate-status').textContent=(labels[cert.status]||labels.manual)+(cert.expires_at?' · اعتبار تا '+new Date(cert.expires_at*1000).toLocaleDateString('fa-IR'):'')+(cert.error?' · '+cert.error:'');
  if(!form.dataset.dirty && !form.contains(document.activeElement))for(const [key,value]of Object.entries(state.settings)){const el=form.elements[key];if(!el)continue;if(el.type==='checkbox')el.checked=value;else el.value=Array.isArray(value)?value.join(','):value;}
  $('#server-list').innerHTML=state.servers.length?state.servers.map(s=>`<div class="server-item" data-server="${s.id}"><div class="connection-avatar">${icon('server')}</div><div class="server-info"><strong>${esc(s.name)}</strong><small dir="ltr">${esc(s.host)}:${esc(s.port)} · ${esc(s.username)}</small><span class="status ${s.cleanup_pending||!s.key_ready?'warning':''}"><i></i>${s.cleanup_pending?'پاک‌سازی مقصد در انتظار تلاش دوباره':s.key_ready?'کلید مدیریت آماده است':'نیاز به اتصال مجدد'}</span><details><summary>اثر انگشت سرور</summary><bdi dir="ltr">${(s.fingerprints||[]).map(esc).join('<br>')}</bdi></details></div><button class="icon-button" data-action="edit-server" aria-label="ویرایش اتصال سرور ${esc(s.name)}">${icon('edit')}</button><button class="icon-button" data-action="delete-server" aria-label="حذف سرور ${esc(s.name)}">${icon('trash')}</button></div>`).join(''):'<p class="empty-line">سروری برای مدیریت GRE اضافه نشده است.</p>';
  $('#backup-list').innerHTML=state.backups.length?state.backups.map(name=>`<div class="backup-row"><code dir="ltr">${esc(name)}</code><a class="button compact secondary" href="/api/backup.download?filename=${encodeURIComponent(name)}" download>${icon('down')}دانلود</a></div>`).join(''):'<p class="empty-line">بکاپ‌ها پس از اولین ثبت یا پشتیبان‌گیری روزانه اینجا نمایش داده می‌شوند.</p>';
}

function fillServers(selected='') {
  const select=$('#connection-form').elements.server_id;
  select.innerHTML='<option value="">انتخاب سرور خارج</option>'+state.servers.map(s=>`<option value="${s.id}">${esc(s.name)} · ${esc(s.host)}</option>`).join('');
  select.value=selected;
}
function portLimitRow(port='',up=0,down=0) {
  const row=document.createElement('div');row.className='port-limit-row';
  row.innerHTML=`<label>پورت<input data-limit="port" type="number" min="1" max="65535" dir="ltr" value="${esc(port)}" required></label><label>ارسال · Mbps<input data-limit="up" type="number" min="0" step="0.001" dir="ltr" value="${esc(up)}"></label><label>دریافت · Mbps<input data-limit="down" type="number" min="0" step="0.001" dir="ltr" value="${esc(down)}"></label><button type="button" class="icon-button" data-action="remove-limit" aria-label="حذف محدودیت پورت">${icon('trash')}</button>`;
  $('#port-limit-rows').append(row);
}
function portRow(source='', target='') {
  const row=document.createElement('div');row.className='port-map-row';
  row.innerHTML=`<label>پورت ورودی یا بازه<input data-port-source dir="ltr" inputmode="text" placeholder="5100 یا 5000-5010" value="${esc(source)}"></label><span class="port-map-arrow" aria-hidden="true">←</span><label>پورت مقصد<input data-port-target type="number" min="1" max="65535" inputmode="numeric" dir="ltr" placeholder="همان شماره" value="${esc(target)}"></label><button type="button" class="icon-button" data-action="remove-port-row" aria-label="حذف ردیف پورت">${icon('trash')}</button>`;
  $('#port-rows').append(row);togglePortInputs();return row;
}
function sourceRanges(text) {
  return text.split(',').filter(Boolean).map(x=>{const parts=x.trim().split('-').map(Number);return [parts[0],parts.at(-1)];});
}
function remainingPorts(text, mapped) {
  const out=[];
  for(const [lo,hi]of sourceRanges(text)){let start=lo;for(const p of mapped){if(p<start||p>hi)continue;if(start<p)out.push(start===p-1?String(start):`${start}-${p-1}`);start=p+1;}if(start<=hi)out.push(start===hi?String(start):`${start}-${hi}`);}
  return out.join(',');
}
function openConnection(c) {
  const form=$('#connection-form');form.reset();$('.form-error',form).textContent='';
  const kind=c?.kind || page; form.elements.kind.value=kind;form.elements.id.value=c?.id||'';
  $('#connection-title').textContent=c?'ویرایش اتصال':kind==='gre'?'افزودن GRE':'افزودن انتقال مستقیم';
  $('#connection-kicker').textContent=c?c.name:'اتصال جدید';
  $$('.gre-only',form).forEach(el=>{el.hidden=kind!=='gre';$$('input,select',el).forEach(x=>x.disabled=kind!=='gre');});
  const addresses=Object.keys(state.addresses);
  for(const field of ['listen_ip','outer_local'])form.elements[field].innerHTML=addresses.map(ip=>`<option value="${esc(ip)}">${esc(ip)} · ${esc(state.addresses[ip])}</option>`).join('');
  fillServers(c?.server_id||'');
  for(const key of ['name','target_host','upload_mbps','download_mbps','mtu_mode','service_ip'])if(c?.[key]!=null)form.elements[key].value=c[key];
  form.elements.listen_ip.value=c?.listen_ip||addresses[0]||'';
  form.elements.outer_local.value=c?.outer_local||c?.listen_ip||addresses[0]||'';
  form.elements.mtu.value=c?.mtu||state.settings.mtu;
  form.elements.mtu_mode.value=c?.mtu_mode||'auto';
  form.elements.upload_mbps.value=c?.upload_mbps||0;form.elements.download_mbps.value=c?.download_mbps||0;
  form.elements.proto_tcp.checked=c?c.protocols.includes('tcp'):true;form.elements.proto_udp.checked=c?c.protocols.includes('udp'):true;
  form.elements.port_mode.value=(!c||c.ports==='all')?'all':'selected';
  $('#port-rows').replaceChildren();
  const mappings=Object.entries(c?.port_map||{}).sort((a,b)=>Number(a[0])-Number(b[0]));
  for(const [source,target]of mappings)portRow(source,target);
  if(c&&c.ports!=='all'){const remaining=remainingPorts(c.ports,mappings.map(x=>Number(x[0])));if(remaining)portRow(remaining,c.target_port||'');}
  if(!$('#port-rows').children.length)portRow();
  form.elements.exclude_ports.value=(c?.exclude_ports||[]).join(',');form.elements.monitor_ports.value=(c?.monitor_ports||[]).join(',');
  $('#port-limit-rows').replaceChildren();for(const [p,v]of Object.entries(c?.port_limits||{}))portLimitRow(p,v.up,v.down);
  $('details',form).open=false;
  $('#protected-hint').textContent='پورت‌های محفوظ: '+[...new Set([22,state.settings.port,...state.settings.ssh_ports,...state.settings.reserved_ports])].join('، ');
  $('#target-label').textContent=kind==='gre'?'IP یا دامنه انتهای GRE':'IP یا دامنه مقصد';
  form.elements.server_id.required=kind==='gre'&&!c?.adopted;
  togglePortInputs();$('#connection-dialog').showModal();
}
function togglePortInputs(){const all=$('#connection-form').elements.port_mode.value==='all';$('#port-rows-title').textContent=all?'تغییر مقصد پورت‌ها · اختیاری':'پورت‌های انتخابی';$('#port-rows-hint').textContent=all?'پورت‌های دیگر با همان شماره منتقل می‌شوند.':'مقصد خالی یعنی همان پورت ورودی. برای تغییر مقصد، هر پورت را در یک ردیف بنویس.';$$('.port-map-row').forEach((row,i)=>{const source=$('[data-port-source]',row),target=$('[data-port-target]',row);source.required=!all;if(i===0){source.name='ports';target.name='target_port';}else{source.removeAttribute('name');target.removeAttribute('name');}});}
async function confirmAction(title,text,button='تأیید',danger=true){
  const dialog=$('#confirm-dialog');$('#confirm-title').textContent=title;$('#confirm-text').textContent=text;$('#confirm-submit').textContent=button;$('#confirm-submit').className='button '+(danger?'danger':'primary');dialog.returnValue='';dialog.showModal();
  return new Promise(resolve=>dialog.addEventListener('close',()=>resolve(dialog.returnValue==='ok'),{once:true}));
}
async function runJob(route,payload,form,dialog) {
  if(form)setBusy(form,true);
  try{
    const reply=await api(route,payload);
    if(dialog)dialog.close();if(form)$('.form-error',form).textContent='';
    activeJob=reply.job;sessionStorage.setItem('gremgr_job',activeJob);pollJob(activeJob);
    return reply.job;
  }catch(e){if(form)setError(form,e);else showToast(failText(e));return null;}
  finally{if(form)setBusy(form,false);}
}
const jobMessages={'Queued':'در صف انجام','Checking configuration':'بررسی تنظیمات و تداخل پورت‌ها','Checking SSH host keys and credentials':'بررسی SSH و آماده‌سازی سرور خارج','Preparing foreign servers':'آماده‌سازی سمت خارج','Applying scoped network rules':'اعمال تنظیمات اتصال','Checking GRE and MTU':'بررسی ارتباط GRE و MTU','Committing both endpoints':'ذخیره نهایی در هر دو سرور','Cleaning unused foreign helper':'پاک‌سازی امن اتصال بدون استفاده در خارج'};
async function pollJob(identity){
  $('#job-status').hidden=false;$('#job-dismiss').hidden=true;$('#job-status').classList.remove('failed');
  try{
    const job=await api('job',undefined,{query:{id:identity}});$('#job-progress').value=job.progress;
    if(['done','failed','interrupted'].includes(job.status)){
      sessionStorage.removeItem('gremgr_job');activeJob=null;$('#job-dismiss').hidden=false;
      $('#job-title').textContent=job.status==='done'?'تغییرات انجام شد':'عملیات کامل نشد';
      $('#job-status').classList.toggle('failed',job.status!=='done');
      $('#job-message').textContent=job.status==='done'?'تنظیمات ثبت شد.':failText({error:job.message,code:job.result?.code});
      $('.job-debug',$('#job-status'))?.remove();
      if(job.status!=='done'){
        const debug=document.createElement('details');debug.className='job-debug';
        const summary=document.createElement('summary');summary.textContent='جزئیات خطا';
        const pre=document.createElement('pre');pre.dir='ltr';pre.textContent=job.message;
        debug.append(summary,pre);$('#job-message').after(debug);
      }
      await refresh(true);
      if(job.result?.server){fillServers(job.result.server);const s=state.servers.find(x=>x.id===job.result.server);if(s&&$('#connection-dialog').open)$('#connection-form').elements.target_host.value=s.host;}
      if(job.result?.reconnect){const url=new URL(location.href);url.port=job.result.port;$('#job-message').replaceChildren(document.createTextNode('برای تأیید ورود، پورت جدید را باز کن: '));const a=document.createElement('a');a.href=url.href;a.textContent='ورود به پنل';a.className='button compact secondary';$('#job-message').append(a);}
      if(job.result?.paused_gre)showToast('اتصال‌های GRE فاقد کلید مدیریت، متوقف بازیابی شدند؛ سرور خارج را دوباره متصل کن.');
      if(job.status==='done'&&!job.result?.reconnect)setTimeout(()=>{if(!activeJob)$('#job-status').hidden=true;},6500);
      return;
    }
    $('#job-title').textContent='در حال اعمال تغییرات';$('#job-message').textContent=jobMessages[job.message]||'عملیات در پس‌زمینه ادامه دارد؛ بستن صفحه آن را متوقف نمی‌کند.';
  }catch(e){$('#job-message').textContent='منتظر اتصال دوباره به سرویس مدیریت…';}
  setTimeout(()=>{if(activeJob===identity)pollJob(identity);},1500);
}

$('#login-form').addEventListener('submit',async e=>{e.preventDefault();const form=e.currentTarget;setBusy(form,true);try{const reply=await api('login',Object.fromEntries(new FormData(form)));csrf=reply.csrf;form.elements.password.value='';$('#login-error').textContent='';await refresh();}catch(error){$('#login-error').textContent=failText(error);}finally{setBusy(form,false);}});
$('#logout').addEventListener('click',async()=>{await api('logout',{});csrf='';state=null;showLogin();});
$('#refresh').addEventListener('click',()=>refresh());
$('#add-connection').addEventListener('click',()=>openConnection());
$('#add-port-limit').addEventListener('click',()=>portLimitRow());
$('#add-port-row').addEventListener('click',()=>{$('[data-port-source]',portRow()).focus();});
$('#connection-form').addEventListener('change',e=>{
  const form=e.currentTarget;if(e.target.name==='port_mode')togglePortInputs();
  if(e.target.name==='server_id'){const s=state.servers.find(x=>x.id===e.target.value);if(s)form.elements.target_host.value=s.host;}
  if(e.target.name==='listen_ip'&&!form.elements.id.value)form.elements.outer_local.value=e.target.value;
});
$('#connection-form').addEventListener('submit',async e=>{
  e.preventDefault();const form=e.currentTarget,p=Object.fromEntries(new FormData(form));
  if(!p.id)delete p.id;p.enabled=state.connections.find(x=>x.id===p.id)?.enabled??true;
  p.protocols=[...(form.elements.proto_tcp.checked?['tcp']:[]),...(form.elements.proto_udp.checked?['udp']:[])];
  const sources=[];p.port_map={};p.target_port=null;
  for(const row of $$('.port-map-row',form)){const source=$('[data-port-source]',row).value.trim(),target=$('[data-port-target]',row).value.trim();if(!source&&!target)continue;if(!source||(target&&!/^\d+$/.test(source))){setError(form,{message:'ports'});$('[data-port-source]',row).focus();return;}sources.push(source);if(target){const key=String(Number(source));if(Object.hasOwn(p.port_map,key)){setError(form,{message:'Duplicate mapped input port'});return;}p.port_map[key]=Number(target);}}
  p.ports=p.port_mode==='all'?'all':sources.join(',');p.exclude_ports=p.exclude_ports.split(',').map(x=>x.trim()).filter(Boolean);p.monitor_ports=p.monitor_ports.split(',').map(x=>x.trim()).filter(Boolean);
  p.port_limits={};for(const row of $$('.port-limit-row',form)){const port=$('[data-limit=port]',row).value;if(p.port_limits[port]){setError(form,{message:'ports'});return;}p.port_limits[port]={up:$('[data-limit=up]',row).value,down:$('[data-limit=down]',row).value};}
  await runJob('connection.save',p,form,$('#connection-dialog'));
});
$('#server-form').addEventListener('submit',async e=>{e.preventDefault();const form=e.currentTarget;const id=await runJob('server.connect',Object.fromEntries(new FormData(form)),form,$('#server-dialog'));if(id){form.elements.password.value='';form.elements.private_key.value='';}});
$('#settings-form').addEventListener('input',e=>e.currentTarget.dataset.dirty='true');
$('#settings-form').addEventListener('submit',async event=>{
  event.preventDefault();
  const form = event.currentTarget, payload = Object.fromEntries(new FormData(form));
  payload.watchdog = form.elements.watchdog.checked;
  payload.v2_limits = {up:payload.v2_limit_up, down:payload.v2_limit_down};
  payload.v2_conntrack_guard = payload.v2_conntrack_high === '' && payload.v2_conntrack_low === '' ? null :
    {high:payload.v2_conntrack_high, low:payload.v2_conntrack_low};
  const id = await runJob('settings.save', payload, form);
  if (id) delete form.dataset.dirty;
});

async function refreshV2Peers() {
  const list = $('#v2-peer-list');
  try {
    const {peers, node_id} = await api('v2/peers');
    $('#v2-local-node').value = node_id;
    list.innerHTML = peers.length ? peers.map(peer => {
      const directions = [peer.outbound ? 'مدیریت مقصد' : '', peer.inbound.length ? 'دسترسی ورودی' : ''].filter(Boolean);
      return `<div class="server-item"><div class="server-info"><strong dir="ltr">${esc(peer.hostname || peer.id)}</strong>
        <small>${directions.join(' · ')}</small></div><button type="button" class="button secondary compact"
        data-action="v2-revoke" data-node="${esc(peer.id)}">لغو دسترسی</button></div>`;
    }).join('') : '<p class="empty-line">همتایی ثبت نشده است.</p>';
  } catch (error) { list.textContent = failText(error); }
}

$('#v2-peers-refresh').addEventListener('click', refreshV2Peers);
$('#v2-invite-form').addEventListener('submit', async event => {
  event.preventDefault();
  const form = event.currentTarget;
  setBusy(form, true);
  try {
    const invite = await api('v2/pairing.invite', {host: form.elements.host.value.trim(), owner: form.elements.owner.value.trim()});
    form.elements.invitation.value = JSON.stringify(invite);
    $('#v2-invite-output').hidden = false;
  } catch (error) { setError(form, error); }
  finally { setBusy(form, false); }
});
$('#v2-pair-form').addEventListener('submit', async event => {
  event.preventDefault();
  const form = event.currentTarget;
  setBusy(form, true);
  try {
    let invite;
    try { invite = JSON.parse(form.elements.invitation.value); }
    catch { throw new Error('متن دعوت را کامل وارد کن.'); }
    await api('v2/pairing.connect', invite);
    form.reset();
    showToast('پنل مقابل جفت شد.');
    await refreshV2Peers();
  } catch (error) { setError(form, error); }
  finally { setBusy(form, false); }
});

const topologyId = () => crypto.randomUUID().replaceAll('-', '');
const groupForm = $('#v2-group-form');
const groupOutput = $('#v2-group-result');
let v2Nodes = [], v2Groups = [], v2Local, groupDraft, groupPlan, groupEdit = 0;
let v2Load, v2LoadedAt = 0;
function nodeOptions(selected, unmanaged = false) {
  return (unmanaged ? '<option value="">مقصد مستقیم بدون مدیریت</option>' : '') +
    v2Nodes.map(node => `<option value="${esc(node.id)}" ${node.id === selected ? 'selected' : ''}>${esc(node.name)}</option>`).join('');
}
function rateFields(limits = {}, visibility = '') {
  return ['up','down'].map((direction,index) => `<label ${visibility}>سقف ${index ? 'دریافت' : 'ارسال'} (Mbps)
    <input data-value="rate-${direction}" type="number" dir="ltr" min="0" max="100000" step="0.001" placeholder="ارث‌بری" value="${esc(limits[direction])}"></label>`).join('');
}
function readRateFields(row) {
  return Object.fromEntries(['up','down'].map(direction => [direction,$(`[data-value="rate-${direction}"]`,row).value]).filter(([,value]) => value !== ''));
}
function memberForm(parent, member = {}) {
  const row = document.createElement('div');
  row.className = 'form-grid topology-member';
  row.dataset.v2Member = member.id || topologyId();
  row.dataset.unmanaged = member.managed === false ? member.node_id : topologyId();
  const sideFields = (side, title) => {
    const options = member.link_settings?.[side] || {};
    const modes = {mtu:'از MTU',pmtu:'از PMTU',manual:'دستی',off:'خاموش'};
    return `<label>MTU ${title}<input data-value="${side}-mtu" type="number" min="576" max="1476" value="${esc(options.mtu)}"></label>
      <label>MSS ${title}<select data-value="${side}-mode">${Object.entries(modes).map(([mode,label]) =>
        `<option value="${mode}" ${options.mss_mode === mode ? 'selected' : ''}>${label}</option>`).join('')}</select></label>
      <label>عدد MSS ${title}<input data-value="${side}-mss" type="number" min="64" max="1436" value="${esc(options.mss)}"></label>`;
  };
  const wgFields = (side, title) => `<label>کلید عمومی ${title}<input data-value="${side}-wg-key" dir="ltr" maxlength="44"
    value="${esc(member.wireguard?.[side]?.public_key)}"></label>
    <label>پورت UDP ${title}<input data-value="${side}-wg-port" type="number" min="1024" max="65535" value="${esc(member.wireguard?.[side]?.port)}"></label>`;
  const pppFields = (side, title) => `<label>پورت UDP ${title}<input data-value="${side}-ppp-port" dir="ltr" type="number" min="1024" max="65535"
    value="${esc(member.l2tpv2?.[side]?.port)}" required></label>
    <label>مرجع اعتبارنامهٔ ${title}<input data-value="${side}-ppp-credential" dir="ltr" maxlength="48" pattern="[A-Za-z0-9_\\-]+"
    value="${esc(member.l2tpv2?.[side]?.credential)}" required></label>`;
  const l2tpFields = (side, title) => [['tunnel_id','شناسهٔ تونل',4294967295],['session_id','شناسهٔ نشست',4294967295],['port','پورت UDP',65535]].map(
    ([key,label,max]) => `<label>${label} ${title}<input data-value="${side}-l2tp-${key}" type="number" dir="ltr" min="1" max="${max}"
      value="${esc(member.l2tpv3?.[side]?.[key])}"></label>`).join('');
  row.innerHTML = `<label>سرور مقصد<select data-value="node">${nodeOptions(member.node_id, true)}</select></label>
    <label>روش<select data-value="method"><option value="direct">Direct</option><option value="gre" ${member.method === 'gre' ? 'selected' : ''}>GRE</option>
      <option value="ipip" ${member.method === 'ipip' ? 'selected' : ''}>IPIP</option>
      <option value="wireguard" ${member.method === 'wireguard' ? 'selected' : ''}>WireGuard</option>
      <option value="vxlan" ${member.method === 'vxlan' ? 'selected' : ''}>VXLAN</option>
      <option value="gretap" ${member.method === 'gretap' ? 'selected' : ''}>GRETAP</option>
      <option value="eoip" ${member.method === 'eoip' ? 'selected' : ''}>EoIP</option>
      <option value="l2tpv2" ${member.method === 'l2tpv2' ? 'selected' : ''}>L2TPv2 / PPP</option>
      <option value="geneve" ${member.method === 'geneve' ? 'selected' : ''}>GENEVE</option>
      <option value="l2tpv3" ${member.method === 'l2tpv3' ? 'selected' : ''}>L2TPv3</option>
      <option value="sit" ${member.method === 'sit' ? 'selected' : ''}>SIT / 6in4</option></select></label>
    <label data-method="direct gre ipip wireguard vxlan gretap eoip geneve l2tpv3 l2tpv2">IP سرویس<input data-value="service" dir="ltr" required value="${esc(member.service_ip)}"></label>
    <label data-method="gre ipip wireguard vxlan gretap eoip geneve l2tpv3 l2tpv2 sit">IP بیرونی تونل<input data-value="outer" dir="ltr" value="${esc(member.outer_ip)}"></label>
    <label data-method="gre ipip wireguard vxlan gretap eoip geneve l2tpv3 l2tpv2 sit">MTU تونل<input data-value="mtu" dir="ltr" type="number" min="576" max="1476" value="${member.mtu || 1280}" required></label>
    <label data-method="ipip">TTL در IPIP<input data-value="ttl" dir="ltr" type="number" min="0" max="255" value="${esc(member.ttl ?? 64)}" required></label>
    <label data-sit-excluded>وزن<input data-value="weight" type="number" min="1" max="1000" value="${member.weight || 1}" required></label>
    <label data-sit-excluded>اولویت<input data-value="priority" type="number" min="0" max="1000" value="${member.priority || 0}" required></label>
    ${rateFields(member.limits,'data-sit-excluded')}
    <label>وضعیت<select data-value="state"><option value="on">فعال</option><option value="drain" ${member.draining ? 'selected' : ''}>در حال تخلیه</option>
      <option value="off" ${member.enabled === false ? 'selected' : ''}>متوقف</option></select></label>
    <details data-method="vxlan" ${member.method === 'vxlan' ? 'open' : ''}><summary>تنظیمات VXLAN</summary><div class="form-grid">
      <label>شناسهٔ VNI<input data-value="vxlan-vni" type="number" min="1" max="16777215" dir="ltr" value="${esc(member.vxlan?.vni)}"></label>
      <label>پورت UDP هر دو سر<input data-value="vxlan-port" type="number" min="1" max="65535" dir="ltr" value="${esc(member.vxlan?.port ?? 4789)}"></label>
    </div></details>
    <details data-method="gre ipip wireguard vxlan gretap eoip geneve l2tpv3 l2tpv2"><summary>MTU و MSS دو سر تونل</summary><div class="form-grid">
      ${sideFields('ingress','ورودی')}${sideFields('destination','مقصد')}</div></details>
    <details data-method="wireguard" ${member.method === 'wireguard' ? 'open' : ''}><summary>تنظیمات WireGuard</summary><div class="form-grid">
      ${wgFields('ingress','ورودی')}${wgFields('destination','مقصد')}
      <label>Keepalive (ثانیه)<input data-value="keepalive" type="number" min="0" max="65535" value="${esc(member.wireguard?.keepalive ?? 25)}"></label>
      </div><small>کلید عمومی هر نود را از <code>sudo gremgr wireguard-key</code> بگیرید.</small></details>
    <details data-method="gretap" ${member.method === 'gretap' ? 'open' : ''}><summary>تنظیمات GRETAP</summary><label>کلید GRETAP (اختیاری)<input
      data-value="gretap-key" type="number" min="1" max="4294967295" dir="ltr" value="${esc(member.gretap?.key)}"></label></details>
    <details data-method="eoip"><summary>تنظیمات EoIP</summary><label>شناسهٔ تونل EoIP<input data-value="eoip-id" type="number" min="1" max="65535" dir="ltr"
      value="${esc(member.eoip?.tunnel_id)}" required></label></details>
    <details data-method="l2tpv2"><summary>تنظیمات L2TPv2 / PPP</summary><div class="form-grid">
      <label>نقش LAC<select data-value="ppp-lac"><option value="ingress">ورودی</option>
        <option value="destination" ${member.l2tpv2?.lac === 'destination' ? 'selected' : ''}>مقصد</option></select></label>
      ${pppFields('ingress','ورودی')}${pppFields('destination','مقصد')}
    </div></details>
    <details data-method="l2tpv3" ${member.method === 'l2tpv3' ? 'open' : ''}><summary>تنظیمات L2TPv3 دو سر</summary><div class="form-grid">
      ${l2tpFields('ingress','ورودی')}${l2tpFields('destination','مقصد')}</div></details>

    <details data-method="geneve"><summary>تنظیمات GENEVE</summary><div class="form-grid">
      <label>شناسهٔ VNI<input data-value="geneve-vni" type="number" min="1" max="16777215" dir="ltr" value="${esc(member.geneve?.vni)}"></label>
      <label>پورت UDP هر دو سر<input data-value="geneve-port" type="number" min="1" max="65535" dir="ltr" value="${esc(member.geneve?.port ?? 6081)}"></label>
    </div></details>
    <details data-method="sit"><summary>آدرس‌های داخلی SIT</summary><div class="form-grid">
      <label>IPv6 ورودی با پیشوند<input data-value="ingress-sit-ip" dir="ltr" required placeholder="fd00:1234::1/64" value="${esc(member.sit?.ingress)}"></label>
      <label>IPv6 مقصد با پیشوند<input data-value="destination-sit-ip" dir="ltr" required placeholder="fd00:1234::2/64" value="${esc(member.sit?.destination)}"></label>
    </div></details>
    <button type="button" class="button secondary" data-v2-edit="remove">حذف مقصد</button>`;
  parent.append(row);
  syncMemberMethod(row);
  decorateFields(row,'member');
}
function syncMemberMethod(row) {
  const method = $('[data-value="method"]', row).value;
  const ipv6 = method === 'sit';
  $('[data-value="mtu"]',row).min = ipv6 ? 1280 : 576;
  $('[data-value="outer"]',row).required = ipv6;
  const state = $('[data-value="state"]',row);
  const drain = $('option[value="drain"]',state);
  if (ipv6 && state.value === 'drain') state.value = 'on';
  drain.hidden = drain.disabled = ipv6;
  for (const field of $$('[data-method],[data-sit-excluded]',row)) {
    const visible = field.dataset.method ? field.dataset.method.split(' ').includes(method) : !ipv6;
    field.hidden = !visible;
    const wrapper = field.closest('.field-with-help');
    if (wrapper) wrapper.hidden = !visible;
    for (const input of $$('input,select,textarea',field)) input.disabled = !visible;
    if (visible && field.tagName === 'DETAILS' && field.dataset.method === method) field.open = true;
  }
}
function sitOnly(row) {
  const members = $$('[data-value="method"]',row);
  return members.length > 0 && members.every(field => field.value === 'sit');
}
function syncListenerMethod(row) {
  const ipv6 = sitOnly(row);
  for (const field of $$('[data-forwarding]',row)) {
    field.hidden = ipv6;
    const wrapper = field.closest('.field-with-help');
    if (wrapper) wrapper.hidden = ipv6;
    for (const control of $$('input,select,textarea',field)) control.disabled = ipv6;
  }
}
function listenerForm(listener = {}) {
  const section = document.createElement('fieldset');
  section.dataset.v2Listener = listener.id || topologyId();
  const portMap = Object.entries(listener.port_map || {}).map(([from,to]) => from + ':' + to).join(',') ||
    (listener.target_port ? listener.ports + ':' + listener.target_port : '');
  section.innerHTML = `<legend>ورودی</legend><div class="form-grid">
    <label>سرور ورودی<select data-value="node">${nodeOptions(listener.node_id || v2Local)}</select></label>
    <label>IP شنونده<input data-value="ip" dir="ltr" required value="${esc(listener.ip)}"></label>
    <label>IP بیرونی تونل<input data-value="outer" dir="ltr" value="${esc(listener.outer_ip)}"></label>
    <label data-forwarding>پورت‌ها<input data-value="ports" dir="ltr" required placeholder="5100,3300 یا all" value="${esc(listener.ports)}"></label>
    <label data-forwarding>نگاشت پورت<input data-value="map" dir="ltr" placeholder="5100:5000,3300:3000" value="${esc(portMap)}"></label>
    <label data-forwarding>استثناها<input data-value="excluded" dir="ltr" value="${esc((listener.exclude_ports || []).join(','))}"></label>
    <label data-forwarding>سقف هر پورت<input data-value="port-rates" dir="ltr" placeholder="5100:20:10" value="${esc(
      Object.entries(listener.port_limits || {}).map(([port,limits]) => [port,limits.up,limits.down].join(':')).join(','))}"></label>
    <label data-forwarding>پروتکل<select data-value="protocol"><option value="both">TCP + UDP</option><option value="tcp" ${listener.protocols?.join() === 'tcp' ? 'selected' : ''}>TCP</option>
      <option value="udp" ${listener.protocols?.join() === 'udp' ? 'selected' : ''}>UDP</option></select></label>${rateFields(listener.limits,'data-forwarding')}</div>
    <details data-forwarding ${listener.probe ? 'open' : ''}><summary>سنجش سلامت سرویس</summary><div class="form-grid">
      <label><input data-value="watch-link" type="checkbox" ${(listener.watch_link ?? !listener.id) ? 'checked' : ''}> پذیرش بر اساس سلامت لینک تونل</label>
      <label>روش سنجش<select data-value="probe-protocol"><option value="">تنظیم نشده</option>
        <option value="tcp" ${listener.probe?.protocol === 'tcp' ? 'selected' : ''}>TCP</option>
        <option value="udp" ${listener.probe?.protocol === 'udp' ? 'selected' : ''}>UDP</option></select></label>
      <label>پورت ورودی سنجش<input data-value="probe-port" type="number" min="1" max="65535" value="${esc(listener.probe?.port)}"></label>
      <label>متن درخواست<textarea data-value="probe-request" dir="ltr" maxlength="512">${esc(listener.probe?.request)}</textarea></label>
      <label>پاسخ موردانتظار<textarea data-value="probe-response" dir="ltr" maxlength="512">${esc(listener.probe?.response)}</textarea></label>
    </div></details>
    <div data-v2-members></div><div class="button-row"><button type="button" class="button secondary" data-v2-edit="add">افزودن مقصد</button>
    <button type="button" class="button secondary" data-v2-edit="remove-listener">حذف ورودی</button></div>`;
  for (const member of listener.members || [{}]) memberForm($('[data-v2-members]', section), member);
  $('#v2-listener-list').append(section);
  decorateFields(section,'listener');
  syncListenerMethod(section);
}
function resetGroupPlan() {
  groupEdit++;
  groupPlan = undefined;
  $('#v2-apply-group').disabled = true;
  groupOutput.textContent = '';
}
function openGroup(record) {
  groupForm.hidden = false;
  groupDraft = {id: record?.id || topologyId(), revision: record?.revision || 0};
  groupForm.elements.name.value = record?.group.name || '';
  groupForm.elements.selection.value = record?.group.selection || 'weighted';
  groupForm.elements.enabled.checked = record?.group.enabled ?? true;
  $('#v2-group-limits').innerHTML = rateFields(record?.group.limits);
  decorateFields(groupForm,'group');
  $('#v2-listener-list').replaceChildren();
  for (const listener of record?.group.listeners || [{}]) listenerForm(listener);
  resetGroupPlan();
}
async function refreshGroups() {
  const [topology, groups, metrics] = await Promise.all([api('v2/topology'), api('v2/groups'), api('v2/metrics').catch(() => ({}))]);
  const pressure = metrics?.conntrack;
  $('#v2-host-resources').textContent = pressure?.percent == null ? '' :
    `conntrack این سرور ${fa.format(Math.round(pressure.percent))}٪ · فضای آزاد ${fa.format(Math.round(metrics.disk_free_bytes / 1048576))} MiB`;
  v2Local = topology.local_node_id;
  v2Nodes = [{id:v2Local,name:'این پنل'}, ...topology.paired_nodes.map(node => ({id:node.id,name:node.hostname})),
    ...state.servers.filter(node => node.v2_node_id && node.key_ready).map(node => ({id:node.v2_node_id,name:node.name}))];
  benchNodeOptions();
  v2Groups = groups;
  v2LoadedAt = Date.now();
  const status = value => value === true ? 'سالم' : value === false ? 'قطع' : 'نامشخص';
  const evidence = record => record.group.listeners.flatMap(listener => listener.members.filter(member => member.enabled).map(member => {
    const sample = record.health?.[member.id] || {};
    const issues = {wireguard_key:'نیاز به کلید WireGuard روی این سرور',geneve_route:'مسیر بیرونی GENEVE آماده نیست',ipv6_disabled:'IPv6 روی این سرور یا رابط‌های تازه غیرفعال است',ppp_requirements:'نیاز به xl2tpd و PPP روی میزبان',ppp_credential:'مرجع اعتبارنامهٔ PPP پیدا نشد'};
    const summary = issues[record.driver_issues?.[member.id]] ||
      `مدیریت ${status(sample.management)} · لینک ${status(sample.link)} · سرویس ${status(sample.service)} · ICMP ${status(sample.icmp)}`;
    const checked = sample.checked ? ' · ' + new Date(sample.checked * 1000).toLocaleTimeString('fa-IR') : '';
    return `<small><bdi>${esc(member.sit?.destination || member.service_ip)}</bdi> ${esc(summary + checked)}</small>`;
  })).join('');
  const activity = record => {
    if (!record.group.enabled) return {rank:3, label:'متوقف'};
    const recent = Object.values(record.health || {}).filter(sample => sample.checked && Date.now()/1000 - sample.checked <= 300);
    if (Object.keys(record.driver_issues || {}).length || recent.some(sample => [sample.service,sample.link,sample.management].includes(false)))
      return {rank:0, label:'نیاز به بررسی'};
    if (!recent.length) return {rank:1, label:'دادهٔ تازه در دسترس نیست'};
    return {rank:2, label:'پایش فعال'};
  };
  const existing = $('#v2-group-list');
  const opened = new Set($$('details[open][data-group-detail]',existing).map(item => item.dataset.groupDetail));
  const cards = groups.map(record => ({record,...activity(record)})).sort((a,b) => a.rank-b.rank);
  existing.innerHTML = cards.length ? cards.map(({record,rank,label}) => {
    const methods = [...new Set(record.group.listeners.flatMap(listener => listener.members.map(member => member.method.toUpperCase())))];
    const rates = record.rates ? `رفت ${speed(record.rates.up)} · برگشت ${speed(record.rates.down)} Mbps` : 'سرعت —';
    return `<article class="topology-card" data-state="${rank}"><div class="topology-card-header"><div><h2>${esc(record.group.name)}</h2>
      <p><span class="topology-status">${esc(label)}</span><bdi dir="ltr">${esc(methods.join(' · '))}</bdi></p></div>${record.owner === v2Local ?
      `<button class="button secondary" type="button" data-group-id="${esc(record.id)}">ویرایش</button>` : ''}</div>
      <p class="muted small">${fa.format(record.group.listeners.length)} ورودی · ${esc(rates)}</p>
      <details data-group-detail="${esc(record.id)}" ${opened.has(record.id) ? 'open' : ''}><summary>وضعیت مقصدها</summary>${evidence(record) || '<small>مقصد فعال ندارد</small>'}</details></article>`;
  }).join('') : '<p class="empty-line">هنوز گروهی ثبت نشده است.</p>';
}
const benchForm = $('#v2-bench-form');
const benchStart = $('#v2-bench-start');
const benchCancel = $('#v2-bench-cancel');
let benchPreview, benchJob, benchPoll, benchEdit = 0;

function benchNodeOptions() {
  for (const side of ['first','second']) {
    const select = benchForm.elements[side + '_node'];
    const nodes = [{name:'انتخاب سرور', id:''},...v2Nodes];
    if (select.options.length === nodes.length && nodes.every((node,i) => select.options[i].value === node.id && select.options[i].text === node.name)) continue;
    const selected = select.value;
    select.replaceChildren(...nodes.map(node => new Option(node.name, node.id)));
    if (v2Nodes.some(node => node.id === selected)) select.value = selected;
  }
}
function resetBenchmark() {
  benchEdit++;
  benchPreview = undefined;
  benchStart.disabled = true;
  $('#v2-bench-estimate').textContent = '';
}
async function benchAddresses(side, node) {
  const select = benchForm.elements[side];
  select.replaceChildren();
  if (!node) return;
  const result = await api('v2/benchmark.capabilities', {node_id:node});
  if (benchForm.elements[side + '_node'].value !== node) return;
  select.replaceChildren(...result.addresses.map(address => new Option(address,address)));
  benchForm.elements.duration_s.setAttribute('aria-describedby', 'v2-bench-estimate');
  $('#v2-bench-estimate').textContent = `حداکثر مدت روی این سرور ${fa.format(result.max_seconds)} ثانیه است.`;
}
function benchmarkSeconds(value) {
  const plain = value.trim().replace(/[۰-۹]/g, digit => digit.charCodeAt(0) - 1776)
    .replace(/[٠-٩]/g, digit => digit.charCodeAt(0) - 1632);
  if (!/^\d+$/.test(plain)) throw new Error('مدت تست باید به ثانیه و عدد صحیح باشد.');
  return Number(plain);
}
function benchNumbers(row) {
  const volume = row?.received_bytes == null ? '—' : `${fa.format(row.received_bytes / 1000000)} MB`;
  const rate = row?.peak_mbps == null ? '—' : `${fa.format(row.peak_mbps)} Mbps (${row.peak_direction === 'inbound' ? 'برگشت' : 'رفت'})`;
  return `${volume} · اوج ${rate}`;
}
function renderBenchmark(job) {
  const names = {queued:'در صف',running:'در حال سنجش',cancelling:'در حال لغو',cancelled:'لغو شد',done:'پایان یافت',partial:'ناتمام',interrupted:'پس از راه‌اندازی دوباره متوقف شد'};
  const reasons = {byte_budget:'سقف حجم پر شد',connection_lost:'جریان TCP قطع شد',receiver_unavailable:'گیرنده آماده نشد',
    no_peer:'داده‌ای از سرور مقابل دریافت نشد',device_conflict:'تداخل با رابط موجود',transport:'ارتباط مدیریت قطع شد',cancelled:'لغو شد'};
  const active = ['queued','running','cancelling'].includes(job.phase);
  benchCancel.hidden = !active;
  const result = $('#v2-bench-result');
  const rows = job.plan.methods.map(method => {
    const row = job.results?.[method.method];
    const details = ['outbound','inbound'].map((name,index) => {
      const sample = row?.directions?.[name];
      const duration = sample ? fa.format(sample.elapsed_ns / 1000000000) : '—';
      const bytes = sample ? `${fa.format(sample.received_bytes / 1000000)} MB` : '—';
      const peak = sample?.peak_second_bytes == null ? '—' : `${fa.format(sample.peak_second_bytes * 8 / 1000000)} Mbps`;
      const reason = reasons[sample?.reason || row?.reasons?.[index]];
      return `<div>${index ? 'برگشت' : 'رفت'} · ${duration} از ${fa.format(method.directions[index])} ثانیه · <bdi>${bytes}</bdi> · اوج <bdi>${peak}</bdi>${reason ? ' · ' + reason : ''}</div>`;
    }).join('');
    return `<details><summary><bdi>${esc(method.method.toUpperCase())}</bdi> · ${benchNumbers(row)}${!active && !row?.finished ? ' · ناتمام' : ''}</summary>${details}</details>`;
  }).join('');
  result.innerHTML = `<p>${esc(names[job.phase] || job.phase)}${job.plan.request.parallel ? ' · پهنای باند مشترک' : ''}</p>${rows}`;
  return active;
}
async function pollBenchmark(id) {
  clearTimeout(benchPoll);
  if (benchJob !== id) return;
  try {
    const job = await api('v2/benchmark.status', undefined, {query:{id}});
    if (benchJob === id && renderBenchmark(job)) benchPoll = setTimeout(() => pollBenchmark(id), 1000);
  } catch (error) {
    if (benchJob === id && error.status !== 401 && error.status !== 404) benchPoll = setTimeout(() => pollBenchmark(id), 2000);
  }
}
decorateFields(benchForm,'benchmark');
decorateFields($('#settings-form'),'settings');
benchForm.addEventListener('input', resetBenchmark);
benchForm.addEventListener('change', event => {
  for (const side of ['first','second']) if (event.target.name === side + '_node')
    benchAddresses(side, event.target.value).catch(error => setError(benchForm,error));
});
benchForm.addEventListener('submit', async event => {
  event.preventDefault();
  resetBenchmark();
  const version = benchEdit;
  $('.form-error', benchForm).textContent = '';
  setBusy(benchForm, true);
  try {
    const fields = benchForm.elements;
    const duration_s = benchmarkSeconds(fields.duration_s.value);
    const methods = ['gre','ipip','sit'].filter(method => fields[method].checked).map(method => ({method,
      duration_s:fields[method + '_time'].value.trim() ? benchmarkSeconds(fields[method + '_time'].value) : duration_s}));
    const requested = {nodes:[fields.first_node.value,fields.second_node.value], first:fields.first.value, second:fields.second.value,
      methods, duration_s, parallel:fields.parallel.checked};
    const plan = await api('v2/benchmark.plan', requested);
    if (version !== benchEdit) return;
    benchPreview = {...requested, id:topologyId(), digest:plan.digest};
    $('#v2-bench-estimate').textContent = `انتقال ${fa.format(plan.transfer_seconds)} ثانیه · سقف هر روش ${fa.format(plan.max_seconds)} ثانیه · ${fa.format(plan.rate * 8 / 1000000)} Mbps · حداکثر ${fa.format(plan.estimated_bytes / 1000000)} MB`;
    benchStart.disabled = false;
  } catch (error) { setError(benchForm,error); }
  finally { setBusy(benchForm,false); }
});
benchStart.addEventListener('click', async () => {
  if (!benchPreview) return;
  const preview = benchPreview;
  benchStart.disabled = true;
  try {
    const job = await api('v2/benchmark.start', preview);
    benchJob = job.id;
    sessionStorage.setItem('gremgr-benchmark', benchJob);
    renderBenchmark(job);
    pollBenchmark(benchJob);
  } catch (error) { setError(benchForm,error); if (benchPreview === preview) benchStart.disabled = false; }
});
benchCancel.addEventListener('click', async () => {
  try { renderBenchmark(await api('v2/benchmark.cancel', {id:benchJob})); }
  catch (error) { setError(benchForm,error); }
});
$('#v2-groups-refresh').addEventListener('click', () => refreshGroups().catch(error => showToast(failText(error))));
$('#v2-group-new').addEventListener('click', async () => {
  try {
    if (!v2Nodes.length) await (v2Load || refreshGroups());
    openGroup();
    groupForm.elements.name.focus();
  } catch (error) { showToast(failText(error)); }
});
$('#v2-group-list').addEventListener('click', event => {
  const button = event.target.closest('[data-group-id]');
  if (button) openGroup(v2Groups.find(record => record.id === button.dataset.groupId));
});
$('#v2-add-listener').addEventListener('click', () => { listenerForm(); resetGroupPlan(); });
groupForm.addEventListener('input', resetGroupPlan);
groupForm.addEventListener('change', event => {
  if (event.target.dataset.value === 'method') {
    syncMemberMethod(event.target.closest('[data-v2-member]'));
    syncListenerMethod(event.target.closest('[data-v2-listener]'));
  }
});
groupForm.addEventListener('click', event => {
  const button = event.target.closest('[data-v2-edit]');
  if (!button) return;
  const listener = button.closest('[data-v2-listener]');
  if (button.dataset.v2Edit === 'add') memberForm($('[data-v2-members]', listener));
  else if (button.dataset.v2Edit === 'remove') button.closest('[data-v2-member]').remove();
  else listener.remove();
  syncListenerMethod(listener);
  resetGroupPlan();
});
function groupRequest() {
  const value = (row, field) => $(`[data-value="${field}"]`, row).value.trim();
  function portLimits(raw) {
    const result = {};
    for (const row of raw.split(',').filter(Boolean)) {
      const [port,up,down,...extra] = row.split(':').map(token => token.trim());
      if (!/^\d+$/.test(port) || result[port] || !up || !down || extra.length || !Number.isFinite(+up) || !Number.isFinite(+down))
        throw new Error('سقف پورت را به شکل پورت:ارسال:دریافت وارد کنید.');
      result[port] = {up,down};
    }
    return result;
  }
  const linkSettings = member => Object.fromEntries(['ingress','destination'].flatMap(side => {
    const mtu = value(member,side+'-mtu'), mss = value(member,side+'-mss'), mss_mode = value(member,side+'-mode');
    return mtu || mss_mode !== 'mtu' ? [[side,{mss_mode,...(mtu && {mtu}),...(mss_mode === 'manual' && {mss})}]] : [];
  }));
  const wireguard = member => ({keepalive:Number(value(member,'keepalive')),
    ...Object.fromEntries(['ingress','destination'].map(side => [side,
      {public_key:value(member,side+'-wg-key'),port:Number(value(member,side+'-wg-port'))}]))});
  const l2tpv2 = member => ({lac:value(member,'ppp-lac'),
    ...Object.fromEntries(['ingress','destination'].map(side => [side,
      {credential:value(member,side+'-ppp-credential'),port:Number(value(member,side+'-ppp-port'))}]))});
  const l2tpv3 = member => Object.fromEntries(['ingress','destination'].map(side => [side,Object.fromEntries(
    ['tunnel_id','session_id','port'].map(key => [key,Number(value(member,side+'-l2tp-'+key))]))]));
  const listeners = $$('[data-v2-listener]', groupForm).map(row => ({
    id:row.dataset.v2Listener, node_id:value(row,'node'), ip:value(row,'ip'), outer_ip:value(row,'outer'),
    ...(sitOnly(row) ? {ports:'all',protocols:[]} : {
      ports:value(row,'ports'), port_map:value(row,'map'), exclude_ports:value(row,'excluded'),
      protocols:value(row,'protocol') === 'both' ? ['tcp','udp'] : [value(row,'protocol')], limits:readRateFields(row),
      port_limits:portLimits(value(row,'port-rates')), watch_link:$('[data-value="watch-link"]', row).checked,
      ...(value(row,'probe-protocol') && {probe:{protocol:value(row,'probe-protocol'), port:Number(value(row,'probe-port')),
        request:$('[data-value="probe-request"]', row).value, response:$('[data-value="probe-response"]', row).value}}),
    }),
    members:$$('[data-v2-member]', row).map(member => ({
      id:member.dataset.v2Member, node_id:value(member,'node') || member.dataset.unmanaged, managed:!!value(member,'node'),
      method:value(member,'method'), service_ip:value(member,'service'), outer_ip:value(member,'outer'),
      mtu:Number(value(member,'mtu')),
      ...(value(member,'method') !== 'direct' && {link_settings:linkSettings(member)}),
      ...(value(member,'method') === 'ipip' && {ttl:Number(value(member,'ttl'))}),
      ...(value(member,'method') === 'vxlan' && {vxlan:{vni:Number(value(member,'vxlan-vni')), port:Number(value(member,'vxlan-port'))}}),
      ...(value(member,'method') === 'wireguard' && {wireguard:wireguard(member)}),
      ...(value(member,'method') === 'gretap' && {gretap:value(member,'gretap-key') ? {key:Number(value(member,'gretap-key'))} : {}}),
      ...(value(member,'method') === 'eoip' && {eoip:{tunnel_id:Number(value(member,'eoip-id'))}}),
      ...(value(member,'method') === 'l2tpv2' && {l2tpv2:l2tpv2(member)}),
      ...(value(member,'method') === 'l2tpv3' && {l2tpv3:l2tpv3(member)}),
      ...(value(member,'method') === 'geneve' && {geneve:{vni:Number(value(member,'geneve-vni')), port:Number(value(member,'geneve-port'))}}),
      ...(value(member,'method') === 'sit' && {sit:{ingress:value(member,'ingress-sit-ip'), destination:value(member,'destination-sit-ip')}}),
      ...(value(member,'method') !== 'sit' && {
        weight:Number(value(member,'weight')), priority:Number(value(member,'priority')), limits:readRateFields(member),
      }),
      enabled:value(member,'state') !== 'off', draining:value(member,'state') === 'drain',
    })),
  }));
  return {id:topologyId(), group_id:groupDraft.id, expected_revision:groupDraft.revision,
    group:{id:groupDraft.id, name:groupForm.elements.name.value, selection:groupForm.elements.selection.value,
      enabled:groupForm.elements.enabled.checked, limits:readRateFields($('#v2-group-limits')), listeners}};
}
async function topologyJob(id, phase, showProgress = () => {}) {
  for (let attempt = 0; attempt < 160; attempt++) {
    const result = await api('v2/jobs', undefined, {query:{id}});
    showProgress(result);
    if (phase(result)) return result;
    await new Promise(resolve => setTimeout(resolve, 500));
  }
  throw new Error('عملیات در سرور ادامه دارد.');
}
groupForm.addEventListener('submit', async event => {
  event.preventDefault();
  setBusy(groupForm, true);
  resetGroupPlan();
  const edit = groupEdit;
  try {
    const request = groupRequest();
    const {job} = await api('v2/plan', request);
    const result = await topologyJob(job, item => !['queued','running'].includes(item.status));
    if (edit !== groupEdit) return;
    if (result.status !== 'done') throw result;
    groupPlan = {...request, digest:result.result.digest};
    const changes = request.group.listeners.flatMap(listener => listener.members.map(member =>
      ({node:listener.node_id, peer:member.node_id, source:listener.ip, target:member.service_ip, method:member.method.toUpperCase()})));
    groupOutput.innerHTML = `<div class="table-scroll"><table class="detail-table topology-preview"><thead><tr><th>سرور</th><th>تغییر</th><th>نتیجه</th></tr></thead><tbody>${
      result.result.participants.map(node => {
        const name = v2Nodes.find(row => row.id === node)?.name || node;
        const related = changes.filter(change => [change.node,change.peer].includes(node));
        const paths = related.map(change => `<bdi dir="ltr">${esc(change.source)} → ${esc(change.target)} · ${esc(change.method)}</bdi>`).join('<br>');
        return `<tr><td>${esc(name)}</td><td>${paths || 'هماهنگی گروه'}</td><td>پیش‌نمایش تأیید شد</td></tr>`;
      }).join('')}</tbody></table></div>`;
  } catch (error) {setError(groupForm,error);}
  finally {setBusy(groupForm,false);$('#v2-apply-group').disabled = !groupPlan;}
});
$('#v2-apply-group').addEventListener('click', async () => {
  if (!groupPlan) return;
  setBusy(groupForm,true);
  try {
    const job = await api('v2/apply',groupPlan);
    const completed = await topologyJob(job.id,item=>['committed','aborted'].includes(item.phase),item=>{
      const count = Object.values(item.participants).filter(node=>node.phase==='committed').length;
      groupOutput.textContent = `${fa.format(count)} از ${fa.format(item.total)} میزبان اعمال شد`;
    });
    if (completed.phase === 'aborted') throw new Error('اعمال لغو شد. اتصال همتاها را بررسی کن.');
    await refreshGroups();
    const applied = v2Groups.find(record => record.id === completed.group_id);
    if (applied) openGroup(applied);
    groupOutput.textContent = 'گروه ذخیره و اعمال شد.';
  } catch (error) {setError(groupForm,error);}
  finally {setBusy(groupForm,false);$('#v2-apply-group').disabled = !groupPlan;}
});
$('#password-form').addEventListener('submit',async e=>{e.preventDefault();const form=e.currentTarget;setBusy(form,true);try{await api('password',Object.fromEntries(new FormData(form)));form.reset();$('#password-dialog').close();showLogin();showToast('رمز تغییر کرد؛ دوباره وارد شو.');}catch(error){setError(form,error);}finally{setBusy(form,false);}});
$('#tls-form').addEventListener('submit',async e=>{e.preventDefault();const form=e.currentTarget;const certificate=await form.elements.certificate.files[0].text(),key=await form.elements.key.files[0].text();await runJob('tls.save',{certificate,key},form,$('#tls-dialog'));form.reset();});
$('#job-dismiss').addEventListener('click',()=>$('#job-status').hidden=true);

document.addEventListener('click',async e=>{
  const close=e.target.closest('[data-close]');if(close){close.closest('dialog').close();return;}
  const action=e.target.closest('[data-action]');if(!action)return;
  const row=action.closest('[data-id]'),c=row?state.connections.find(x=>x.id===row.dataset.id):null;
  switch(action.dataset.action){
    case 'v2-revoke':
      if(await confirmAction('لغو دسترسی همتا','برای مدیریت دوباره باید یک دعوت تازه ساخته شود.','لغو دسترسی')){
        try { await api('v2/pairing.revoke',{node_id:action.dataset.node}); await refreshV2Peers(); }
        catch(error){showToast(failText(error));}
      }
      break;
    case 'add':openConnection();break;
    case 'edit':openConnection(c);break;
    case 'expand':expanded.has(c.id)?expanded.delete(c.id):expanded.add(c.id);action.setAttribute('aria-expanded',expanded.has(c.id));$('.connection-details',row).hidden=!expanded.has(c.id);break;
    case 'probe':await runJob('connection.probe',{id:c.id});break;
    case 'toggle':if(!c.enabled||await confirmAction('توقف اتصال',`اتصال «${c.name}» متوقف شود؟ تنظیمات و آمار آن باقی می‌مانند.`,'توقف'))await runJob('connection.toggle',{id:c.id});break;
    case 'delete':if(await confirmAction('حذف اتصال',c.kind==='gre'?`تونل «${c.name}» و تنظیمات اختصاصی آن از هر دو طرف حذف شوند؟ اتصال مدیریتِ بدون استفاده هم پاک می‌شود؛ تونل‌های دیگر حفظ می‌شوند.`:`اتصال «${c.name}» و قوانین متعلق به آن حذف شوند؟`,'حذف اتصال'))await runJob('connection.delete',{id:c.id});break;
    case 'add-server':$('#server-form').reset();$('#server-dialog h2').textContent='اتصال سرور';$('.form-error',$('#server-form')).textContent='';$('#server-dialog').showModal();break;
    case 'edit-server':{const server=state.servers.find(s=>s.id===action.closest('[data-server]').dataset.server);const form=$('#server-form');form.reset();for(const key of ['id','name','host','port','username'])form.elements[key].value=server[key];$('#server-dialog h2').textContent='ویرایش اتصال SSH';$('.form-error',form).textContent='';$('#server-dialog').showModal();break;}
    case 'delete-server':{const id=action.closest('[data-server]').dataset.server;if(await confirmAction('پاک‌سازی اتصال سرور','کلید مدیریت حذف می‌شود. اگر ابزار سمت خارج هیچ استفاده‌کنندهٔ دیگری نداشته باشد، آن هم پاک می‌شود. ابتدا تونل‌های وابسته را حذف یا منتقل کن.','پاک‌سازی'))await runJob('server.delete',{id});break;}
    case 'remove-port-row':action.closest('.port-map-row').remove();if(!$('#port-rows').children.length)portRow();togglePortInputs();break;
    case 'remove-limit':action.closest('.port-limit-row').remove();break;
    case 'backup':await runJob('backup.create',{});break;
    case 'restore':$('#backup-file').click();break;
    case 'password':$('#password-form').reset();$('.form-error',$('#password-form')).textContent='';$('#password-dialog').showModal();break;
    case 'tls':$('#tls-dialog').showModal();break;
    case 'tls-auto':await runJob('tls.auto',{});break;
    case 'update':if(await confirmAction('به‌روزرسانی برنامه','فایل‌های نسخه جدید بررسی و نصب می‌شوند. پنل برای مدت کوتاهی دوباره راه‌اندازی می‌شود.','نصب نسخه جدید',false))await runJob('update',{});break;
  }
});
$('#backup-file').addEventListener('change',async e=>{
  const file=e.target.files[0];if(!file)return;
  try{
    if(file.size>32*1024*1024)throw new Error('backup');
    const data=new Uint8Array(await file.arrayBuffer());let text='';for(let i=0;i<data.length;i+=8192)text+=String.fromCharCode(...data.subarray(i,i+8192));const content=btoa(text);
    const preview=await api('backup.preview',{content});
    const decision=confirmAction('بازیابی بکاپ',`${fa.format(preview.connections)} اتصال و ${fa.format(preview.servers)} سرور بازیابی می‌شوند. IP ورودی هر اتصال را با این سرور تطبیق بده. از تنظیمات فعلی بکاپ گرفته می‌شود.`,'بازیابی',false);
    const mapping=document.createElement('div');mapping.id='restore-addresses';
    mapping.innerHTML=preview.addresses.map(ip=>`<label>IP ورودی <bdi dir="ltr">${esc(ip)}</bdi><select data-source-ip="${esc(ip)}" dir="ltr">${Object.keys(state.addresses).map(local=>`<option value="${esc(local)}" ${local===ip?'selected':''}>${esc(local)}</option>`).join('')}</select></label>`).join('');
    $('#confirm-text').after(mapping);
    const accepted=await decision,address_map=Object.fromEntries($$('select',mapping).map(x=>[x.dataset.sourceIp,x.value]));mapping.remove();
    if(accepted)await runJob('backup.restore',{content,address_map});
  }catch(error){showToast(failText(error));}finally{e.target.value='';}
});
const nordAuth = $('#nord-auth-form'), nordForm = $('#nord-test-form');
let ndXray=null,ndXrayBusy=false;
function ndRenderXray(data){
  if(data)ndXray=data;
  const row=$('#nd-xray-row'),btn=$('#nd-xray-install'),status=$('#nd-xray-status');
  row.hidden=!ndXray;
  if(!ndXray)return;
  btn.hidden=!!ndXray.installed;
  btn.disabled=ndXrayBusy||ndXray.busy||!ndXray.bundled||!ndXray.supported;
  btn.textContent=ndXrayBusy||ndXray.busy?'در حال نصب…':'نصب Xray';
  status.textContent=ndXray.installed?'Xray '+ndXray.version+' · آماده':!ndXray.supported?'معماری پشتیبانی نمی‌شود':!ndXray.bundled?'بسته Xray موجود نیست':'برای ساخت اتصال، Xray را نصب کن';
}
$('#nd-xray-install').onclick=async()=>{
  if(ndXrayBusy||!ndXray?.bundled||ndXray.installed)return;
  if(!await confirmAction('نصب Xray','فقط بسته موجود نصب می‌شود؛ هیچ اتصال یا پورت جدیدی فعال نخواهد شد.','نصب',false))return;
  ndXrayBusy=true;$('#nd-xray-error').textContent='';ndRenderXray();
  try{ndRenderXray(await api('nord.xrayInstall',{confirm:true}));}
  catch(e){$('#nd-xray-error').textContent=nordMessage(e);}
  finally{ndXrayBusy=false;ndRenderXray();nordEnable();}
};

let ndItems=[],ndConnections=[],ndTestTab='quality',ndLinkBusy=false;
let nordReady = false, nordConfigured = false, nordRows = [], nordBusy = false, nordGeneration = 0, nordInfo = null;
let nordCountryList=[], nordCountryQuality=new Map(), nordServerQuality=new Map(), nordQualityBusy=false, nordQualityStop=false, nordQualityMode='countries';
const nordPickedCountries=new Set();
const nordCountryNames=new Intl.DisplayNames(['fa'],{type:'region'});
const ndQualityStorage='gremgr_nord_quality_v1';
let ndHealthPending=false, ndHealthVisited=false, ndLoading=false;
let ndQuickQuality=new Map(),ndScanBusy=false,ndScanToken=0,ndScanQueue=Promise.resolve(),ndManualServer=false,ndMonitorBusy=false;
function ndLiveQuality(id){
  const q=ndQuickQuality.get(id),d=nordServerQuality.get(id);
  return q&&(!d||q.at>=d.at)?q:d;
}
function ndPreviewScore(r){
  if(!r||r.status!=='ok'||r.sent!==5||r.p95==null||r.loss==null)return null;
  return ndQualityScore({...r,sent:20});
}
function ndScanCancel(){
  ndScanToken++;ndScanBusy=false;ndQuickQuality.clear();ndManualServer=false;
  $('#nd-live-scan').hidden=true;
}
function ndStartScan(country,rows,generation){
  const token=++ndScanToken,previous=ndScanQueue;
  ndQuickQuality.clear();ndManualServer=false;ndScanBusy=true;
  const panel=$('#nd-live-scan'),progress=$('#nd-scan-progress'),status=$('#nd-scan-status');
  panel.hidden=false;progress.max=rows.length;progress.value=0;
  $('#nd-scan-stop').hidden=false;$('#nd-scan-retry').hidden=true;
  status.textContent='بررسی سریع '+fa.format(rows.length)+' سرور…';
  nordServers();
  const valid=()=>token===ndScanToken&&generation===nordGeneration&&Number(nordForm.elements.country.value)===country;
  ndScanQueue=(async()=>{
    await previous.catch(()=>{});
    let done=0,failed=0;
    try{
      for(let i=0;i<rows.length;i+=12){
        if(!valid())return;
        const batch=rows.slice(i,i+12);
        try{
          const out=await api('nord.probeServers',{country,ids:batch.map(r=>r.id),quick:true});
          if(!valid())return;
          for(const r of out)ndQuickQuality.set(r.id,r);
        }catch(e){
          if(!valid())return;
          if(e.status===401)throw e;
          if(String(e.error||e.message).includes('already running')){
            await new Promise(resolve=>setTimeout(resolve,1500));
            if(!valid())return;
            try{const out=await api('nord.probeServers',{country,ids:batch.map(r=>r.id),quick:true});if(!valid())return;for(const r of out)ndQuickQuality.set(r.id,r);}
            catch(e2){if(e2.status===401)throw e2;failed+=batch.length;}
          }else failed+=batch.length;
        }
        done+=batch.length;progress.value=done;
        status.textContent='بررسی '+fa.format(done)+' از '+fa.format(rows.length)+' سرور';
        nordServers();
      }
      if(valid())status.textContent='بررسی سریع: '+fa.format(ndQuickQuality.size)+' از '+fa.format(rows.length)+' سرور'+(failed?' · '+fa.format(failed)+' بررسی ناموفق':'');
    }catch(e){if(valid())status.textContent=nordMessage(e);}
    finally{if(valid()){ndScanBusy=false;$('#nd-scan-stop').hidden=true;$('#nd-scan-retry').hidden=false;nordServers();ndRunPendingHealth();}}
  })();
}
let ndPolicyBusy=false;
function ndRenderPolicy(){
  const p=nordInfo?.policy||{mode:'manual'},stable=p.mode==='stable',candidate=p.candidate;
  const target=ndTarget(),row=nordRows.find(x=>x.id===target.server);
  const manual=$('#nd-policy-manual'),auto=$('#nd-policy-stable');
  manual.setAttribute('aria-pressed',String(!stable));auto.setAttribute('aria-pressed',String(stable));
  manual.disabled=ndPolicyBusy||!nordInfo?.id||!stable;
  auto.disabled=ndPolicyBusy||!nordInfo?.id||!row||ndScanBusy||nordBusy||(stable&&p.country===target.country&&p.server===target.server);
  $('#nd-policy-summary').hidden=!stable;
  const elapsed=p.bad_since?Math.max(0,Math.floor(((p.last?.at||p.bad_since)-p.bad_since)/3600)):0;
  const label=({waiting:'در انتظار اولین بررسی',healthy:'کیفیت اولیه پایدار',unknown:'داده کافی نیست',degraded:'افت کیفیت '+fa.format(elapsed)+' ساعت از ۶ ساعت',candidate_due:'در حال بررسی جایگزین',candidate_ready:'جایگزین پیشنهادی آماده بررسی اتصال',no_candidate:'جایگزین مناسب پیدا نشد'})[p.state]||'در انتظار بررسی';
  $('#nd-policy-state').textContent=stable?(p.hostname||'')+' · '+label+(p.last?.at?' · '+when(p.last.at):''):'';
  $('#nd-policy-candidate').hidden=!candidate;
  $('#nd-policy-candidate').textContent=candidate?candidate.hostname+' · '+(candidate.city||'')+' · '+latin.format(candidate.ping)+' ms · تست اتصال واقعی تأیید نشده':'';
  $('#nd-policy-adopt').hidden=!candidate||p.country!==target.country||!nordRows.some(x=>x.id===candidate.server);
  $('#nd-policy-adopt').disabled=ndScanBusy||nordBusy;
}
async function ndSetPolicy(mode){
  if(ndPolicyBusy||!nordInfo?.id)return;
  const target=ndTarget(),id=target.account,gen=nordGeneration;
  if(mode==='stable'&&!nordRows.some(x=>x.id===target.server))return;
  ndPolicyBusy=true;$('#nd-policy-error').textContent='';ndRenderPolicy();
  try{
    const p=await api('nord.policy',{mode,country:target.country,server:target.server,account:id});
    if(gen===nordGeneration&&nordInfo?.id===id){nordInfo.policy=p;const item=ndItems.find(x=>x.id===id);if(item)item.policy=p;}
  }catch(e){if(gen===nordGeneration)$('#nd-policy-error').textContent=nordMessage(e);}
  finally{ndPolicyBusy=false;ndRenderPolicy();}
}
function ndRenderMonitor(m){
  m=m||{};
  const last=m.last;
  $('#nd-monitor-state').textContent=m.running?'در حال بررسی':m.enabled?'فعال':'غیرفعال';
  $('#nd-monitor-avg').textContent=last?.avg_ms!=null?latin.format(last.avg_ms)+' ms':'—';
  $('#nd-monitor-avg').hidden=!last;$('#nd-monitor-success').hidden=!last;
  $('#nd-monitor-success').textContent=last?.attempts?fa.format(last.success)+' از '+fa.format(last.attempts):'—';
  $('#nd-monitor-last').textContent=last?.at?when(last.at):'—';
  $('#nd-monitor-target').textContent=m.enabled?(m.hostname||'سرور تست')+(m.next?' · نوبت بعد: '+when(m.next):''):'یک سرور جدا از اتصال‌های کاربران را برای بررسی ساعتی انتخاب کن.';
  $('#nd-monitor-details').hidden=!m.enabled;
  $('#nd-monitor-on').hidden=true;
  $('#nd-monitor-off').hidden=!m.enabled;
  $('#nd-monitor-on').disabled=ndMonitorBusy||ndScanBusy||!nordInfo?.id||!Number(nordForm.elements.server.value);
  $('#nd-monitor-off').disabled=ndMonitorBusy;
}
async function ndRefreshMonitor(){
  if(page!=='nord'||!nordInfo?.id||ndMonitorBusy||nordBusy||document.hidden)return;
  const id=nordInfo.id,gen=nordGeneration;
  try{
    const data=await api('nord.status',{account:id});
    if(gen!==nordGeneration||nordInfo?.id!==id||data.account_info?.id!==id)return;
    ndRenderXray(data.xray);
    ndItems=data.accounts||ndItems;
    if(Array.isArray(data.connections))ndConnections=data.connections;
    nordInfo={...nordInfo,...data.account_info};
    for(const option of $('#nd-user').options){
      const item=ndItems.find(x=>x.id===option.value);
      if(item)option.textContent=item.name+' · '+ndHealthLabel(item)+(item.days==null?'':item.days<0?' · موعد گذشته':' · '+fa.format(item.days)+' روز');
    }
    ndRenderMonitor(nordInfo.monitor);
    ndAccountHealth(nordInfo);ndRenderPolicy();
  }catch(e){}
}
async function ndConfigureMonitor(enabled){
  const id=nordInfo?.id,target=ndTarget(),row=nordRows.find(s=>s.id===target.server);
  if(!id||ndMonitorBusy||enabled&&!row)return;
  if(enabled&&!await confirmAction('فعال‌سازی بررسی ساعتی','این مقصد ('+row.hostname+') باید فقط برای تست همین حساب باشد و با همین حساب در هیچ اتصال فعالی استفاده نشود. بررسی هر ساعت سه بار انجام می‌شود. این مقصد برای خروجی این حساب رزرو خواهد شد.','فعال‌سازی',false))return;
  if(nordInfo?.id!==id)return;
  ndMonitorBusy=true;ndRenderMonitor(nordInfo.monitor);
  try{
    const m=await api('nord.monitor',{account:id,enabled,country:target.country,server:target.server,reserved:enabled});
    if(nordInfo?.id===id){nordInfo.monitor=m;ndRenderMonitor(m);}
  }catch(e){$('#nord-account-error').textContent=nordMessage(e);}
  finally{ndMonitorBusy=false;if(nordInfo)nordEnable();}
}

function ndQualityScore(r){
  if(!r||r.status!=='ok'||r.sent!==20||r.p95==null||r.loss==null)return null;
  return Math.round(Math.max(0,100-Math.min(100,r.loss*2.5)-Math.min(45,r.p95/5)-Math.min(20,(r.jitter??20)*1.5)-Math.min(15,(r.load??100)*0.15)));
}
function ndRestoreQuality(){
  try{
    const data=JSON.parse(sessionStorage.getItem(ndQualityStorage)||'null');
    if(!data||!Number.isFinite(data.at)||Date.now()-data.at>86400000)return;
    for(const [id,q] of data.countries||[])if(Number.isInteger(id)&&q&&typeof q.status==='string')nordCountryQuality.set(id,q);
    for(const [id,q] of data.servers||[])if(Number.isInteger(id)&&q&&typeof q.status==='string')nordServerQuality.set(id,q);
  }catch(e){}
}
function ndSaveQuality(){
  try{sessionStorage.setItem(ndQualityStorage,JSON.stringify({at:Date.now(),countries:[...nordCountryQuality],servers:[...nordServerQuality].slice(-1500)}));}catch(e){}
}
function ndShowCurrentQuality(){
  const id=Number(nordForm.elements.server.value),r=ndLiveQuality(id);
  const score=ndQualityScore(r)??ndPreviewScore(r);
  $('#nd-current-ping').textContent=r?.ping==null?'—':latin.format(r.ping)+' ms';
  $('#nd-ping-detail').disabled=!id;
  $('#nd-current-score').textContent=score==null?'—':fa.format(score)+' از ۱۰۰'+(r?.sent===5?' · سریع':'');
  $('#nd-current-tested').textContent=r?.at?when(r.at):'تست نشده';
}
function ndQueueHealth(){
  ndHealthPending=true;
  ndRunPendingHealth();
}
function ndRunPendingHealth(){
  if(!ndHealthPending||ndLoading||page!=='nord'||nordBusy||!nordReady||!nordInfo?.id||!nordAuth.hidden||!$('#nord-info-form').hidden)return;
  ndHealthPending=false;ndRefreshMonitor();
}

function nordReset() {
  $('#nd-dialog').close();$('#nd-account-popup').close();$('#nd-quality-detail').close();$('#nd-link-dialog').close();ndSelectTestTab('quality');$('.nd-check').hidden=true;$('#nd-report').textContent='';
  ndHealthPending=false;ndHealthVisited=false;ndScanCancel();try{sessionStorage.removeItem(ndQualityStorage);}catch(e){}
  ndXray=null;ndRenderXray();
  ndItems=[];ndConnections=[];ndActiveOverview();$('#nd-user').replaceChildren();$('#nd-select').hidden=$('#nd-add').hidden=true;
  $('#nd-route').textContent='';
  $('#nord-result-title').textContent='نتیجه تست';
  nordGeneration++; nordReady=false; nordConfigured=false; nordRows=[];
  nordQualityStop=true; nordCountryList=[]; nordCountryQuality.clear(); nordServerQuality.clear(); nordPickedCountries.clear(); nordCountryPicker(false); nordQualityRender(); nordCountryPickerRender();
  nordAuth.reset(); nordForm.reset(); nordForm.elements.city.disabled=true; nordForm.elements.server.disabled=true;
  nordOptions(nordForm.elements.country,[], 'انتخاب کشور');
  nordOptions(nordForm.elements.city,[], 'همه شهرها');
  nordOptions(nordForm.elements.server,[], 'انتخاب سرور');
  ndHeaderAccount(null); $('#nord-clear').hidden=true; nordInfo=null;
  $('#nord-account-summary').hidden=true; $('#nord-info-form').hidden=true; $('#nord-edit-info').hidden=true; nordAuth.hidden=false;
  for(const id of ['server','ip','time','handshake']) $('#nord-result-'+id).textContent='—';
  $('#nord-result-status').textContent='تستی انجام نشده';
  $('#nord-auth-error').textContent=''; $('#nord-test-error').textContent='';
  nordEnable();
}
function nordOptions(select,items,placeholder) {
  select.replaceChildren(new Option(placeholder,''));
  for(const item of items) select.add(new Option(item.label,String(item.value)));
}
function nordMessage(error) {
  const x=String(error.error || error.message || '');
  if(error.status===401) return 'نشست منقضی شده است؛ دوباره وارد پنل شو.';
  if(x.includes('Invalid WireGuard key')) return 'کلید خصوصی WireGuard معتبر نیست.';
  if(x.includes('HTTP 401')||x.includes('HTTP 403')) return 'توکن NordVPN معتبر نیست یا دسترسی ندارد.';
  if(x.includes('No HTTPS test target available'))return 'مقصدهای عمومی تست در دسترس نیستند؛ وضعیت تونل مشخص نیست.';
  if(x.includes('HTTPS failed'))return 'تونل متصل شد ولی اینترنت خروجی پاسخ نداد.';
  if(x.includes('handshake')) return 'سرور به درخواست اتصال پاسخ نداد.';
  if(x.includes('Test already')) return 'تست دیگری در حال اجراست.';
  if(x.includes('Duplicate key'))return 'این حساب قبلاً ثبت شده است.';
  if(x.includes('Duplicate name'))return 'نام دیگری برای حساب انتخاب کن.';
  if(x.includes('Select account'))return 'حساب پیدا نشد. صفحه را تازه‌سازی کن.';
  if(x.includes('Invalid account name')) return 'نام حساب را وارد کن.';
  if(x.includes('Token does not match account'))return 'این توکن متعلق به حساب انتخابی نیست.';
  if(x.includes('Xray bundle'))return 'بسته Xray موجود نیست یا صحت آن تأیید نشد.';
  if(x.includes('Insufficient disk space'))return 'فضای دیسک برای نصب Xray کافی نیست.';
  if(x.includes('Xray installation already'))return 'نصب Xray در حال انجام است.';
  if(x.includes('Install Xray first'))return 'ابتدا Xray را نصب کن.';
  if(x.includes('Invalid output address'))return 'دامنه یا IP معتبر وارد کن.';
  if(x.includes('Invalid output port'))return 'پورت باید بین ۱۰۲۴ تا ۶۵۵۳۵ باشد.';
  if(x.includes('Output port already used'))return 'این پورت قبلاً استفاده شده است.';
  if(x.includes('Account server already used'))return 'این حساب روی همین سرور یک اتصال دارد.';
  if(x.includes('Account has connections'))return 'ابتدا اتصال‌های این حساب را حذف کن.';
  if(x.includes('connection limit reached'))return 'سقف اتصال‌های تحت مدیریت پر شده است.';
  if(x.includes('Insufficient memory'))return 'حافظه آزاد برای ساخت اتصال کافی نیست.';
  if(x.includes('Xray configuration rejected'))return 'کانفیگ Xray معتبر نیست.';
  if(x.includes('Connection service')||x.includes('Connection listener'))return 'راه‌اندازی یا توقف سرویس ناموفق بود.';
  if(x.includes('Invalid expiry date')) return 'تاریخ انقضا معتبر نیست.';
  if(x.includes('Reserved monitoring server'))return 'این سرور برای بررسی ساعتی رزرو شده است. سرور دیگری انتخاب کن.';
  return 'عملیات انجام نشد. دوباره تلاش کن.';
}
function ndTarget(){
  return {account:nordInfo?.id,country:Number(nordForm.elements.country.value),server:Number(nordForm.elements.server.value)};
}
function nordEnable(){
  const target=ndTarget(),row=nordRows.find(x=>x.id===target.server);
  $('#nd-route').textContent=!target.account?'حساب انتخاب نشده':row?.hostname||'سرور انتخاب نشده';
  $('#nord-test').disabled=nordBusy||ndScanBusy||!target.account||!row||!nordAuth.hidden||!$('#nord-info-form').hidden;
  $('#nd-tunnel-hint').textContent=row?row.hostname:'ابتدا سرور را انتخاب کن';

  const m=nordInfo?.monitor;
  $('#nd-export').disabled=$('#nord-test').disabled||(m?.enabled&&m.country===target.country&&m.server===target.server);
  $('#nd-link-new').disabled=$('#nd-export').disabled||!ndXray?.installed||ndLinkBusy;

  ndRenderMonitor(m);ndRenderPolicy();
  $('#nd-user').disabled=nordBusy;
  for(const id of ['nd-add','nord-edit-info','nord-clear'])document.getElementById(id).disabled=nordBusy;
}
function ndAdding(open){
  nordAuth.hidden=!open;
  $('#nd-cancel').hidden=false;
  $('#nd-empty').hidden=nordConfigured;
  if(open)$('#nd-dialog').showModal();else $('#nd-dialog').close();
  $('#nd-add').hidden=open;
  $('#nd-select').hidden=!nordConfigured||open;
  $('#nord-account-summary').hidden=open||!nordConfigured;
  $('#nord-info-form').hidden=true;
  $('#nord-auth-error').textContent='';
  nordAuth.reset();nordAuth.elements.mode.dispatchEvent(new Event('change'));
  nordEnable();if(open)nordAuth.elements.alias.focus();
}
$('#nord-status').onclick=()=>{const dialog=$('#nd-account-popup');if(!dialog.open)dialog.showModal();};
$('#nd-account-close').onclick=()=>$('#nd-account-popup').close();
$('#nd-account-popup').addEventListener('close',()=>{
  if(!$('#nord-info-form').hidden){$('#nord-info-form').reset();$('#nord-info-form').hidden=true;$('#nord-account-summary').hidden=!nordConfigured;nordEnable();}
});
$('#nd-dialog').oncancel=e=>{e.preventDefault();ndAdding(false);};
$('#nd-add').onclick=()=>ndAdding(true);
$('#nd-cancel').onclick=()=>ndAdding(false);
$('#nd-user').onchange=e=>{nordSetStatus({configured:true,accounts:ndItems,account_info:ndItems.find(x=>x.id===e.target.value)});ndQueueHealth();};
let ndSubscriptionBusy=false;
function ndSubscriptionPending(sub){
  return !!(sub?.configured&&(!sub.last||(sub.next!=null&&sub.next<=Date.now()/1000)));
}
function ndHealthLabel(info){
  const sub=info?.subscription,last=sub?.last;
  if(!sub?.configured)return 'نیاز به توکن';
  if(ndSubscriptionPending(sub))return 'در حال بررسی';
  if(!last)return 'در انتظار بررسی';
  if(Date.now()/1000-last.at>7200)return 'نیاز به بررسی مجدد';
  return ({active:'اشتراک فعال',expired:'اشتراک منقضی',no_subscription:'بدون اشتراک VPN',token_invalid:'توکن نامعتبر',access_denied:'دسترسی محدود',unavailable:'بررسی ناموفق'})[last.state]||'نامشخص';
}
function ndDownloadOutput(out){
  const link=document.createElement('a');
  link.href=URL.createObjectURL(new Blob([JSON.stringify(out,null,2)],{type:'application/json'}));
  link.download=out.tag+'.json';document.body.append(link);link.click();link.remove();
  setTimeout(()=>URL.revokeObjectURL(link.href),30000);
}
function ndActiveOverview(){
  const entries=ndConnections||[],count=entries.filter(x=>x.state==='active').length;
  $('#nd-active-count').textContent=fa.format(count)+' سرویس فعال';
  const list=$('#nd-active-list');list.replaceChildren();
  if(!entries.length){list.textContent='اتصال دائمی ثبت نشده';return;}
  for(const item of entries){
    const row=document.createElement('div');row.className='nd-link-row';
    const meta=document.createElement('div'),name=document.createElement('bdi'),info=document.createElement('small');
    name.textContent=item.hostname;info.textContent=(ndItems.find(x=>x.id===item.account)?.name||'حساب')+' · '+item.protocol.toUpperCase()+' · '+item.port+' · '+(item.state==='active'?'سرویس فعال':'سرویس غیرفعال');
    meta.append(name,info);
    const actions=document.createElement('div');actions.className='nd-account-actions';
    const download=document.createElement('button');download.type='button';download.className='button secondary compact';download.textContent='JSON';
    download.onclick=async()=>{try{ndDownloadOutput(await api('nord.linkExport',{account:item.account,connection:item.id}));}catch(e){$('#nd-xray-error').textContent=nordMessage(e);}};
    const del=document.createElement('button');del.type='button';del.className='button secondary compact';del.textContent='حذف';
    del.onclick=async()=>{if(!await confirmAction('حذف اتصال',item.hostname+' · '+item.port,'حذف'))return;try{nordSetStatus(await api('nord.linkDelete',{account:item.account,connection:item.id,confirm:true}));}catch(e){$('#nd-xray-error').textContent=nordMessage(e);}};
    actions.append(download,del);row.append(meta,actions);list.append(row);
  }
}
function ndHeaderModel(info){
  if(!info)return {label:'حساب نورد',state:'unknown',title:'مدیریت حساب‌ها'};
  const sub=info.subscription,last=sub?.last,health=ndHealthLabel(info);
  const state=ndSubscriptionPending(sub)||!last||Date.now()/1000-last.at>7200?'unknown':
    last.state==='active'?'active':['expired','no_subscription','token_invalid'].includes(last.state)?'error':'warning';
  const days=info.days==null?'نامشخص':info.days<0?'منقضی':fa.format(info.days)+' روز';
  return {label:'حساب: '+info.name+' | تایم اشتراک: '+days,state,title:health+(info.expiry_stale?' · تاریخ آخرین استعلام موفق':'')};
}
function ndHeaderAccount(info){
  const button=$('#nord-status'),model=ndHeaderModel(info);
  button.textContent=model.label;
  button.dataset.state=model.state;
  button.title=model.title;
  button.setAttribute('aria-label',model.label+' · '+model.title+' · مدیریت حساب‌ها');
}
function ndAccountHealth(info){
  ndHeaderAccount(info);
  const sub=info?.subscription,last=sub?.last, fresh=last&&Date.now()/1000-last.at<=7200;
  const usage=$('#nd-account-usage');
  usage.textContent='پنل: '+fa.format(info?.persistent_connections??0)+' / '+fa.format(info?.official_limit??10);
  usage.title='کل اتصال‌های حساب نامشخص است؛ تحت مدیریت این پنل: '+(Number.isInteger(info?.persistent_connections)?fa.format(info.persistent_connections):'نامشخص');
  ndActiveOverview();
  const st=$('#nord-account-state');
  st.className='status'+(fresh&&last.state==='active'?'':fresh&&['expired','no_subscription','token_invalid'].includes(last.state)?' warning':' paused');
  $('span',st).textContent=ndHealthLabel(info);
  const pending=ndSubscriptionPending(sub),retry=$('#nd-subscription-retry');
  retry.hidden=!sub?.configured;
  retry.disabled=ndSubscriptionBusy||pending;
  retry.textContent=pending?'در حال بررسی…':'بررسی مجدد';
  if(pending)st.className='status paused';

  $('#nd-account-online').textContent=last?'آخرین بررسی: '+when(last.at):sub?.configured?'بررسی خودکار':'';
  const expires=info?.expires,days=info?.days;
  $('#nd-expiry-label').textContent=info?.expiry_stale?'آخرین انقضای تأییدشده:':info?.expiry_source==='manual'?'انقضای دستی:':'انقضا:';
  $('#nd-expiry-caption').title=info?.expiry_source==='api'?'تاریخ دریافت‌شده از NordVPN':'';
  $('#nord-account-days').textContent=days==null?(sub?.configured&&pending?'در انتظار انقضا':'تاریخ انقضا نامشخص'):days<0?'گذشته از موعد':days===0?'امروز موعد تمدید':fa.format(days)+' روز تا تمدید';
  $('#nord-account-expiry').textContent=expires||'—';
  $('#nd-expiry-caption').hidden=!expires;
  const report=$('#nd-report');
  report.textContent=last?.state==='access_denied'?'دسترسی به اطلاعات اشتراک محدود است.':last?.state==='unavailable'?'ارتباط با نورد ناموفق است.':last?.state==='token_invalid'?'توکن را در ویرایش حساب اصلاح کن.':'';
  if(last?.state==='unavailable'){
    const diagnostic=last.http_status?'HTTP '+last.http_status:({network_or_tls:'خطای شبکه/TLS',timeout:'پایان مهلت پاسخ',invalid_response:'پاسخ نامعتبر',internal_error:'خطای داخلی'})[last.diagnostic];
    if(diagnostic)report.textContent='بررسی اشتراک: '+diagnostic;
  }
  if(pending)report.textContent='';
  report.hidden=!report.textContent;
  const alert=$('#nord-account-alert');alert.hidden=days==null||days>7;
  alert.textContent=days<0?'تاریخ تمدید گذشته است.':days===0?'امروز موعد تمدید است.':days!=null?fa.format(days)+' روز تا موعد تمدید مانده است.':'';
}
function nordSetStatus(data) {
  if(nordInfo?.id!==data.account_info?.id){$('.nd-check').hidden=true;$('#nd-monitor-details').open=false;$('#nord-test-error').textContent='';}
  $('#nd-report').textContent='';
  ndRenderXray(data.xray);
  nordConfigured=!!data.configured;
  nordInfo=data.account_info||null;
  ndItems=data.accounts||[];if(Array.isArray(data.connections))ndConnections=data.connections;ndActiveOverview();
  $('#nd-user').replaceChildren(...ndItems.map(x=>new Option(x.name+' · '+ndHealthLabel(x)+(x.days==null?'':x.days<0?' · موعد گذشته':' · '+fa.format(x.days)+' روز'),x.id)));
  $('#nd-user').value=nordInfo?.id||'';
  ndHeaderAccount(nordInfo);
  $('#nord-account-error').textContent='';
  ndAdding(false);
  $('#nord-account-summary').hidden=!nordConfigured;
  $('#nord-edit-info').hidden=!nordConfigured;
  $('#nord-clear').hidden=!nordConfigured;
  $('#nord-info-form').hidden=true;
  if(nordConfigured){
    const info=nordInfo||{},last=info.last_test;
    $('#nord-account-name').textContent=info.name||'حساب ۱';
    ndAccountHealth(info);

  }
  nordEnable();
}
$('#nd-subscription-retry').addEventListener('click',async()=>{
  if(ndSubscriptionBusy||!nordInfo?.subscription?.configured)return;
  const id=nordInfo.id,gen=nordGeneration;
  ndSubscriptionBusy=true;ndAccountHealth(nordInfo);
  try{
    const data=await api('nord.subscriptionRetry',{account:id});
    if(gen!==nordGeneration||nordInfo?.id!==id)return;
    ndRenderXray(data.xray);
    ndItems=data.accounts||ndItems;
    if(Array.isArray(data.connections))ndConnections=data.connections;
    nordInfo={...nordInfo,...data.account_info};
    ndAccountHealth(nordInfo);
  }catch(e){if(gen===nordGeneration)$('#nord-account-error').textContent=nordMessage(e);}
  finally{ndSubscriptionBusy=false;if(gen===nordGeneration&&nordInfo?.id===id)ndAccountHealth(nordInfo);}
});
function ndEditExpiryVisibility(){
  const form=$('#nord-info-form');
  const manual=!nordInfo?.subscription?.configured&&!form.elements.access_token.value.trim();
  $('#nd-edit-expiry').hidden=!manual;
  form.elements.expires.disabled=!manual;
}
$('#nord-info-form').elements.access_token.addEventListener('input',ndEditExpiryVisibility);
$('#nord-edit-info').addEventListener('click',()=>{
  const form=$('#nord-info-form');
  form.elements.name.value=nordInfo?.name||'حساب ۱';
  form.elements.expires.value=nordInfo?.expires||'';
  form.elements.access_token.value='';
  ndEditExpiryVisibility();
  $('#nord-info-error').textContent='';
  $('#nord-account-summary').hidden=true;
  form.hidden=false;nordEnable();
});
$('#nord-cancel-info').addEventListener('click',()=>{
  $('#nord-info-form').hidden=true;$('#nord-account-summary').hidden=false;nordEnable();
});
$('#nord-info-form').addEventListener('submit',async e=>{
  e.preventDefault();const form=e.currentTarget,button=$('button[type=submit]',form);button.disabled=true;
  try{nordSetStatus(await api('nord.accountInfo',{account:nordInfo.id,name:form.elements.name.value.trim(),...(form.elements.expires.disabled?{}:{expires:form.elements.expires.value}),access_token:form.elements.access_token.value.trim()}));}
  catch(err){$('#nord-info-error').textContent=nordMessage(err);}
  finally{form.elements.access_token.value='';button.disabled=false;}
});

async function nordCountries(){
  const generation=nordGeneration;
  const list=await api('nord.countries',{});
  if(generation!==nordGeneration)return;
  nordCountryList=list; for(const id of nordPickedCountries)if(!list.some(c=>c.id===id))nordPickedCountries.delete(id); nordRankCountries(); nordCountryPickerRender();
  nordRows=[];nordCities();
  if(nordForm.elements.country.value)nordForm.elements.country.dispatchEvent(new Event('change'));
}
function ndFitDashboard(){
  const page=$('#nord-page'),grid=$('.nd-dashboard-grid',page);
  if(!grid||page.hidden||!grid.getClientRects().length)return;
  const footer=$('footer'),bottom=footer?Math.ceil(footer.getBoundingClientRect().height):0;
  grid.style.setProperty('--nd-grid-top',Math.max(0,Math.ceil(grid.getBoundingClientRect().top+window.scrollY))+'px');
  grid.style.setProperty('--nd-footer-height',bottom+'px');
}
window.addEventListener('resize',ndFitDashboard,{passive:true});
if(typeof ResizeObserver==='function'){
  const observer=new ResizeObserver(ndFitDashboard);
  for(const el of [$('.topbar'),$('.tabs'),$('#nord-page .page-heading'),$('#recovery-alert'),$('footer')])if(el)observer.observe(el);
}
async function nordInit(){
  requestAnimationFrame(ndFitDashboard);
  if(!csrf)return;
  if(nordReady){if(!ndHealthVisited){ndHealthVisited=true;ndQueueHealth();}return;}
  nordReady=true;ndHealthVisited=true;ndLoading=true;
  const generation=nordGeneration;
  try {
    const data=await api('nord.status',{account:nordInfo?.id});
    if(generation!==nordGeneration)return;
    nordSetStatus(data);ndRestoreQuality();await nordCountries();nordQualityRender();nordCountryPicker(false);ndHealthPending=true;
  } catch(e) { if(generation===nordGeneration){$('#nord-test-error').textContent=nordMessage(e);} }
  finally{ndLoading=false;ndRunPendingHealth();}
}
function nordCities(){
  const cities=[...new Set(nordRows.map(s=>s.city).filter(Boolean))].sort();
  nordOptions(nordForm.elements.city,cities.map(x=>({value:x,label:x})),'همه شهرها');
  nordForm.elements.city.disabled=!cities.length; nordServers();
}
function nordServers(){
  const city=nordForm.elements.city.value;
  const selected=nordForm.elements.server.value;
  const list=nordRows.filter(s=>!city||s.city===city).sort((a,b)=>nordCompare(ndLiveQuality(a.id),ndLiveQuality(b.id))||a.load-b.load||a.id-b.id);
  nordOptions(nordForm.elements.server,list.map(s=>({value:s.id,label:s.name+' · '+s.city+' · '+'شلوغی '+latin.format(s.load)+'%'+nordQualityLabel(ndLiveQuality(s.id))+(ndQualityScore(ndLiveQuality(s.id))!=null?' · کیفیت '+fa.format(ndQualityScore(ndLiveQuality(s.id))):ndPreviewScore(ndLiveQuality(s.id))!=null?' · کیفیت تقریبی '+fa.format(ndPreviewScore(ndLiveQuality(s.id))):'')})),'انتخاب سرور');
  nordForm.elements.server.disabled=!list.length;
  if(list.length)nordForm.elements.server.value=ndManualServer&&list.some(s=>String(s.id)===selected)?selected:String(list[0].id);
  nordMeta();
}
function nordMeta(){
  const row=nordRows.find(s=>String(s.id)===nordForm.elements.server.value);
  $('#nord-server-meta').textContent=row?row.hostname+' · '+row.endpoint+' · شلوغی '+latin.format(row.load)+'%':'سرورها به ترتیب کمترین بار نمایش داده می‌شوند.';
  ndShowCurrentQuality();nordEnable();
}
nordAuth.elements.mode.addEventListener('change',()=>{
  const input=nordAuth.elements.value; input.value='';
  $('#nd-token').hidden=nordAuth.elements.mode.value!=='token';
  const manual=nordAuth.elements.mode.value==='key';
  $('#nd-add-expiry').hidden=!manual;nordAuth.elements.expires.disabled=!manual;
  $('#nord-secret-label').firstChild.textContent=nordAuth.elements.mode.value==='token'?'توکن دسترسی':'کلید خصوصی';
});
nordAuth.addEventListener('submit',async e=>{
  e.preventDefault();const generation=nordGeneration;const button=$('button[type=submit]',nordAuth);
  button.disabled=true;$('#nord-auth-error').textContent='';
  const value=nordAuth.elements.value.value.trim();nordAuth.elements.value.value='';
  try {const data=await api('nord.credentials',{name:nordAuth.elements.alias.value,...(nordAuth.elements.expires.disabled?{}:{expires:nordAuth.elements.expires.value}),mode:nordAuth.elements.mode.value,value});if(generation===nordGeneration){nordSetStatus(data);ndQueueHealth();}}
  catch(error){if(generation===nordGeneration)$('#nord-auth-error').textContent=nordMessage(error);}
  finally{button.disabled=false;}
});
$('#nord-clear').addEventListener('click',async()=>{
  const account=nordInfo.id;
  if(!await confirmAction('حذف حساب '+nordInfo.name,'کلید خصوصی ذخیره‌شده روی این سرور حذف شود؟','حذف حساب'))return;
  try {nordSetStatus(await api('nord.clear',{account}));}catch(e){$('#nord-account-error').textContent=nordMessage(e);}
});
$('#nord-reload').addEventListener('click',async()=>{
  try {await nordCountries();ndQueueHealth();}catch(e){$('#nord-test-error').textContent=nordMessage(e);}
});
nordForm.elements.country.addEventListener('change',async()=>{
  const country=nordForm.elements.country.value,generation=nordGeneration;
  ndScanCancel();$('.nd-check').hidden=true; nordRows=[];nordCities();$('#nord-test-error').textContent='';
  if(!country)return;
  try{const rows=await api('nord.servers',{country:Number(country)});if(generation===nordGeneration&&nordForm.elements.country.value===country){nordRows=rows;nordCities();if(!rows.length)$('#nord-test-error').textContent='سرور فعال پیدا نشد.';else ndStartScan(Number(country),rows,generation);}}
  catch(e){if(generation===nordGeneration)$('#nord-test-error').textContent=nordMessage(e);}
});
nordForm.elements.city.addEventListener('change',()=>{ndManualServer=false;nordServers();});
nordForm.elements.server.addEventListener('change',()=>{ndManualServer=true;nordMeta();});
nordForm.addEventListener('submit',async e=>{
  e.preventDefault();if(nordBusy||ndScanBusy||!nordConfigured||!nordAuth.hidden||!$('#nord-info-form').hidden)return;
  const generation=nordGeneration;nordBusy=true;nordEnable();$('#nord-test-error').textContent='';
  $('.nd-check').hidden=false;
  $('#nord-result-title').textContent='نتیجه تست · '+$('#nd-route').textContent;
  $('#nord-result-status').textContent='در حال تست اتصال…';
  for(const id of ['server','ip','time','handshake'])$('#nord-result-'+id).textContent='—';
  try {
    const result=await api('nord.test',ndTarget());
    if(generation!==nordGeneration)return;
    $('#nord-result-status').textContent='اتصال موفق';
    $('#nord-result-server').textContent=result.server;
    $('#nord-result-ip').textContent=result.exit_ip;
    $('#nord-result-time').textContent=latin.format(result.elapsed_ms)+' ms';
    $('#nord-result-handshake').textContent=when(result.handshake);
  }catch(error){if(generation===nordGeneration){$('#nord-result-status').textContent='تست ناموفق';$('#nord-test-error').textContent=nordMessage(error);}}
  finally{nordBusy=false;if(generation===nordGeneration){try{nordSetStatus(await api('nord.status',{account:nordInfo?.id}));}catch(e){}}nordEnable();ndRunPendingHealth();}
});
function nordTuple(r) {
  return r?.status==='ok'?[0,r.loss??101,r.p95??1e9,r.jitter??1e9,r.load??100]:r?[2,101,1e9,1e9,100]:[1,101,1e9,1e9,100];
}
function nordCompare(a,b){const x=nordTuple(a),y=nordTuple(b);for(let i=0;i<x.length;i++){if(x[i]!==y[i])return x[i]-y[i];}return 0;}
function nordQualityLabel(r){if(!r)return '';if(r.status==='no_reply')return ' · بدون پاسخ';if(r.ping==null)return ' · نامشخص';return ' · '+latin.format(r.ping)+' ms · '+latin.format(r.loss)+'% افت';}
function nordCountryRank(id){const q=nordCountryQuality.get(id);return q?(q.best||{status:q.status}):undefined;}
function nordRankCountries(){
  const select=nordForm.elements.country,selected=select.value;
  const list=[...nordCountryList].sort((a,b)=>nordCompare(nordCountryRank(a.id),nordCountryRank(b.id))||a.name.localeCompare(b.name));
  nordOptions(select,list.map(c=>({value:c.id,label:c.name+' ('+c.code+')'+nordQualityLabel(nordCountryRank(c.id))})),'انتخاب کشور');
  if(list.some(x=>String(x.id)===selected))select.value=selected;
}
function ndSelectTestTab(tab){
  ndTestTab=tab;
  for(const name of ['quality','tunnel']){
    $('#nd-tab-'+name).setAttribute('aria-pressed',String(name===tab));
    $('#nd-'+name+'-view').hidden=name!==tab;
  }
  if(tab==='tunnel')nordCountryPicker(false);
  nordQualityRender();
}
let ndHistorySeq=0;
async function ndLoadHistory(country,sid){
  const seq=++ndHistorySeq,box=$('#nd-history'),grid=$('#nd-history-grid'),status=$('#nd-history-state');
  box.hidden=!sid;grid.replaceChildren();$('#nd-history-note').textContent='';
  if(!sid)return;
  status.textContent='در حال دریافت تاریخچه…';
  try{
    const data=await api('nord.qualityHistory',{country,server:sid,track:true});
    if(seq!==ndHistorySeq)return;
    for(const [key,label] of [['hour','۱ ساعت اخیر'],['day','۲۴ ساعت اخیر']]){
      const r=data[key]||{},group=document.createElement('div'),heading=document.createElement('strong');
      group.className='nd-history-window';heading.textContent=label;group.append(heading);
      for(const [name,value] of [['پینگ میانگین',r.ping==null?'—':latin.format(r.ping)+' ms'],['امتیاز کیفیت',r.score==null?'—':fa.format(r.score)+' / ۱۰۰'],['افت بسته',r.loss==null?'—':latin.format(r.loss)+'%'],['نوسان',r.jitter==null?'—':latin.format(r.jitter)+' ms'],['تعداد نمونه',fa.format(r.samples||0)]]){
        const row=document.createElement('div'),l=document.createElement('span'),v=document.createElement('bdi');row.className='nd-account-row';l.textContent=name;v.textContent=value;row.append(l,v);group.append(row);
      }
      grid.append(group);
    }
    $('#nd-history-note').textContent='ICMP';
    status.textContent=data.day?.samples?'میانگین نمونه‌های موجود · پایش ۵ دقیقه‌ای تا ۲۴ ساعت':'هنوز داده کافی ثبت نشده است · پایش آغاز شد';
  }catch(e){if(seq===ndHistorySeq)status.textContent=nordMessage(e);}
}
$('#nd-ping-detail').onclick=()=>{
  const id=Number(nordForm.elements.server.value),country=Number(nordForm.elements.country.value),row=nordRows.find(s=>s.id===id);
  if(!row)return;
  ndOpenQualityDetail({id,country,label:row.hostname,r:ndLiveQuality(id),status:ndLiveQuality(id)?.status},'servers',true);
};
function ndOpenQualityDetail(item,mode,onlyDetail=false){
  const r=item.r,ms=v=>v==null?'—':latin.format(v)+' ms';
  const score=ndQualityScore(r);
  $('#nd-detail-title').textContent=item.label;
  const list=$('#nd-detail-metrics');list.replaceChildren();
  const values=[['امتیاز',score==null?'—':fa.format(score)+' / ۱۰۰'],['پینگ',ms(r?.ping)],['P95',ms(r?.p95)],['نوسان',ms(r?.jitter)],['افت بسته',r?.loss==null?'—':latin.format(r.loss)+'%'],['شلوغی',r?.load==null?'—':latin.format(r.load)+'%'],['پاسخ',r?r.received+'/'+r.sent:'—'],['آخرین تست',r?.at?when(r.at):'—']];
  if(item.summary)values.push(['نمونه‌ها',item.summary]);
  for(const [label,value] of values){const row=document.createElement('div');row.className='nd-account-row';const l=document.createElement('span'),v=document.createElement('bdi');l.textContent=label;v.textContent=value;row.append(l,v);list.append(row);}
  const dialog=$('#nd-quality-detail'),btn=$('#nd-detail-select');
  btn.textContent=mode==='countries'?'انتخاب کشور':'انتخاب سرور';btn.disabled=nordQualityBusy;
  btn.hidden=onlyDetail;
  btn.onclick=()=>{
    if(nordQualityBusy)return;
    if(mode==='countries'){nordForm.elements.country.value=String(item.country);nordForm.elements.country.dispatchEvent(new Event('change'));}
    else if(Number(nordForm.elements.country.value)===item.country){nordForm.elements.city.value='';nordServers();nordForm.elements.server.value=String(item.id);ndManualServer=true;nordMeta();}
    dialog.close();
  };
  if(!dialog.open)dialog.showModal();
  ndLoadHistory(item.country,mode==='countries'?r?.id:item.id);
}
function nordQualityRender(){
  const body=$('#nord-quality-rows'),mode=nordQualityMode;
  let rows=[];
  if(mode==='countries'){
    rows=[...nordCountryQuality.entries()].map(([id,q])=>{const c=nordCountryList.find(c=>c.id===id);return {id,country:id,label:c?nordCountryName(c):String(id),r:q.best,summary:q.reachable+'/'+q.sampled+' سرور',status:q.status};}).sort((a,b)=>nordCompare(a.r||{status:a.status},b.r||{status:b.status})||a.label.localeCompare(b.label));
  }else{
    const country=Number(nordForm.elements.country.value);
    rows=nordRows.filter(s=>nordServerQuality.has(s.id)).map(s=>({id:s.id,country,label:s.hostname,r:nordServerQuality.get(s.id),summary:'',status:nordServerQuality.get(s.id).status})).sort((a,b)=>nordCompare(a.r,b.r));
  }
  $('#nd-results').hidden=ndTestTab!=='quality'||!rows.length;
  $('#nd-result-count').textContent=fa.format(rows.length)+' نتیجه';
  body.replaceChildren();
  const fragment=document.createDocumentFragment();
  for(const item of rows){
    const r=item.r,score=ndQualityScore(r),btn=document.createElement('button');
    btn.type='button';btn.className='nd-result-row';btn.dataset.state=item.status==='ok'?(r?.loss===0?'ok':'loss'):item.status==='no_reply'?'down':'unknown';
    for(const [i,value] of [item.label,r?.ping==null?'—':latin.format(r.ping)+' ms',score==null?'—':fa.format(score)].entries()){
      const el=document.createElement('bdi');el.textContent=value;el.className=i===0?'nd-result-name':'nd-result-number';btn.append(el);
    }
    btn.onclick=()=>ndOpenQualityDetail(item,mode);fragment.append(btn);
  }
  body.append(fragment);
}
$('#nd-detail-close').onclick=()=>$('#nd-quality-detail').close();
$('#nd-tab-quality').onclick=()=>ndSelectTestTab('quality');
$('#nd-tab-tunnel').onclick=()=>ndSelectTestTab('tunnel');
$('#nd-test-scope').onchange=()=>{nordCountryPicker(false);nordQualityControls();};
$('#nd-test-start').onclick=()=>{
  const scope=$('#nd-test-scope').value;
  if(scope==='countries'){nordCountryPicker(true);$('#nord-country-search').focus();}
  else nordQualityRun('servers',scope==='all');
};
function nordCountryName(c){
  try{return nordCountryNames.of(c.code)||c.name;}catch(e){return c.name;}
}
function nordCountryPicker(open){
  $('#nord-country-picker').hidden=!open;
  $('#nord-open-countries').setAttribute('aria-expanded',String(open));
  if(open){nordCountryPickerRender();if(document.activeElement===$('#nord-open-countries'))$('#nord-country-search').focus();}
}
function nordPickedControls(){
  const all=$('#nord-select-all-countries'),count=nordPickedCountries.size;
  const use=$('#nd-use'),one=nordCountryList.find(c=>nordPickedCountries.has(c.id));
  use.hidden=count!==1||!one;use.disabled=nordQualityBusy;
  if(count===1&&one)use.textContent='استفاده از '+nordCountryName(one);
  all.checked=!!nordCountryList.length&&count===nordCountryList.length;
  all.indeterminate=count>0&&count<nordCountryList.length;
  all.disabled=nordQualityBusy||!nordCountryList.length;
  $('#nord-test-picked').disabled=nordQualityBusy||ndScanBusy||!count;
  $('#nord-picked-count').textContent=fa.format(count)+' از '+fa.format(nordCountryList.length)+' کشور انتخاب شده';
  $('#nord-test-picked').textContent=count?'تست '+fa.format(count)+' کشور':'تست کشورهای انتخابی';
}
function nordCountryPickerRender(){
  const body=$('#nord-country-choices'),search=$('#nord-country-search').value.trim().toLocaleLowerCase();
  const list=nordCountryList.filter(c=>[c.name,c.code,nordCountryName(c)].some(x=>x.toLocaleLowerCase().includes(search)))
    .sort((a,b)=>(nordQualityBusy?0:nordCompare(nordCountryRank(a.id),nordCountryRank(b.id)))||nordCountryName(a).localeCompare(nordCountryName(b),'fa'));
  const fragment=document.createDocumentFragment();
  for(const c of list){
    const q=nordCountryQuality.get(c.id),r=q?.best,name=nordCountryName(c);
    const button=document.createElement('button');
    button.type='button';button.className='nd-tile';button.disabled=nordQualityBusy;
    button.dataset.state=!q?'idle':q.status==='ok'?(r?.loss===0?'ok':'loss'):q.status==='no_reply'?'down':'unknown';
    const note=!q?'تست نشده':q.status==='ok'?(r?.loss===0?'بدون افت':fa.format(r.loss)+'٪ افت'):q.status==='no_reply'?'بی‌پاسخ':q.status==='no_servers'?'بدون سرور':'خطای تست';
    button.title=name+' · '+note+(q?' · '+fa.format(q.reachable??0)+' از '+fa.format(q.sampled??0)+' سرور':'');
    button.setAttribute('aria-label',button.title+(r?.ping!=null?' · '+fa.format(r.ping)+' میلی‌ثانیه':''));
    button.setAttribute('aria-pressed',String(nordPickedCountries.has(c.id)));
    const label=document.createElement('span');label.textContent=name;button.append(label);
    const metric=document.createElement('small'),score=ndQualityScore(r);
    metric.className='nd-tile-metric';
    metric.textContent=r?.ping!=null?latin.format(r.ping)+' ms':'— ms';
    const rating=document.createElement('small');rating.className='nd-tile-rating';
    rating.textContent=score==null?'کیفیت: —':'کیفیت: '+fa.format(score)+' / ۱۰۰';
    if(q&&q.status!=='ok')rating.textContent=note;
    button.append(metric,rating);
    button.title+=' · '+rating.textContent+(r?.at?' · '+when(r.at):'');
    button.setAttribute('aria-label',button.title);

    button.onclick=()=>{
      if(nordPickedCountries.has(c.id))nordPickedCountries.delete(c.id);else nordPickedCountries.add(c.id);
      button.setAttribute('aria-pressed',String(nordPickedCountries.has(c.id)));nordPickedControls();
    };
    fragment.append(button);
  }
  if(!list.length)fragment.append(nordCountryList.length?'کشوری پیدا نشد':'در حال دریافت فهرست…');
  body.replaceChildren(fragment);nordPickedControls();
}
$('#nord-open-countries').addEventListener('click',()=>nordCountryPicker($('#nord-country-picker').hidden));
$('#nord-close-countries').addEventListener('click',()=>{nordCountryPicker(false);$('#nord-open-countries').focus();});
$('#nord-country-search').addEventListener('input',nordCountryPickerRender);
$('#nord-select-all-countries').addEventListener('change',e=>{nordPickedCountries.clear();if(e.currentTarget.checked)for(const c of nordCountryList)nordPickedCountries.add(c.id);nordCountryPickerRender();});
$('#nord-test-picked').addEventListener('click',()=>nordQualityRun('countries',[...nordPickedCountries]));
function nordQualityControls(){
  const country=!!nordForm.elements.country.value,server=!!nordForm.elements.server.value;
  $('#nord-open-countries').disabled=!nordCountryList.length;
  nordPickedControls();
  $('#nord-all-servers').disabled=nordQualityBusy||ndScanBusy||!nordRows.length;
  $('#nord-one-server').disabled=nordQualityBusy||ndScanBusy||!server;
  nordForm.elements.country.disabled=nordQualityBusy;
  $('#nord-reload').disabled=nordQualityBusy||ndScanBusy;
  $('#nord-stop-quality').hidden=!nordQualityBusy;
  $('#nord-stop-quality').disabled=nordQualityStop;
  const scope=$('#nd-test-scope').value;
  $('#nd-test-scope').disabled=nordQualityBusy;
  $('#nd-test-start').disabled=nordQualityBusy||ndScanBusy||(scope==='countries'?!nordCountryList.length:scope==='all'?!nordRows.length:!server);
  $('#nd-test-start').textContent=scope==='countries'?'انتخاب کشورها':'شروع تست';

}
async function nordQualityRun(mode,all){
  if(nordQualityBusy||ndScanBusy)return;
  const generation=nordGeneration,country=Number(nordForm.elements.country.value);
  const ids=mode==='countries'?(Array.isArray(all)?all.filter(id=>nordCountryList.some(c=>c.id===id)):[country]):(all?nordRows.map(s=>s.id):[Number(nordForm.elements.server.value)]);
  if(!ids.length||ids.some(x=>!x))return;
  nordQualityBusy=true;nordQualityStop=false;nordQualityMode=mode;
  const progress=$('#nord-quality-progress'),status=$('#nord-quality-status');
  progress.hidden=false;progress.max=ids.length;progress.value=0;
  nordQualityControls();nordQualityRender();nordCountryPickerRender();
  const size=mode==='countries'?2:6;
  let done=0,failed=0;
  try{
    for(let i=0;i<ids.length;i+=size){
      if(nordQualityStop||generation!==nordGeneration)break;
      const batch=ids.slice(i,i+size);
      status.textContent='در حال تست '+latin.format(done)+' از '+latin.format(ids.length);
      try{
        const out=await api(mode==='countries'?'nord.probeCountries':'nord.probeServers',mode==='countries'?{ids:batch}:{country,ids:batch});
        if(generation!==nordGeneration)break;
        for(const row of out){
          if(mode==='countries'){nordCountryQuality.set(row.country,row);for(const q of row.measurements||[])nordServerQuality.set(q.id,q);}
          else nordServerQuality.set(row.id,row);
        }
      }catch(e){if(e.status===401)throw e;failed+=batch.length;}
      done+=batch.length;progress.value=done;
      ndSaveQuality();nordRankCountries();nordServers();nordQualityRender();nordCountryPickerRender();
      await new Promise(resolve=>setTimeout(resolve,150));
    }
    if(generation===nordGeneration)status.textContent=(nordQualityStop?'متوقف شد':'تست تمام شد')+' · '+latin.format(done)+' از '+latin.format(ids.length)+(failed?' · خطای درخواست: '+latin.format(failed):'');
  }catch(e){if(generation===nordGeneration)status.textContent=nordMessage(e);}
  finally{nordQualityBusy=false;nordQualityControls();nordCountryPickerRender();ndRunPendingHealth();}
}
$('#nord-all-servers').addEventListener('click',()=>nordQualityRun('servers',true));
$('#nord-one-server').addEventListener('click',()=>nordQualityRun('servers',false));
$('#nord-stop-quality').addEventListener('click',()=>{nordQualityStop=true;nordQualityControls();$('#nord-quality-status').textContent='توقف پس از پایان دسته فعلی…';});
nordForm.elements.country.addEventListener('change',()=>{nordQualityControls();nordQualityRender();});
nordForm.elements.server.addEventListener('change',nordQualityControls);
const nordOldMeta=nordMeta;
nordMeta=function(){nordOldMeta();nordQualityControls();if(nordQualityMode==='servers')nordQualityRender();};
$('#nd-scan-stop').onclick=()=>{ndScanToken++;ndScanBusy=false;$('#nd-scan-status').textContent='متوقف شد · '+fa.format(ndQuickQuality.size)+' نتیجه';$('#nd-scan-stop').hidden=true;$('#nd-scan-retry').hidden=false;nordServers();};
$('#nd-scan-retry').onclick=()=>{if(!ndScanBusy&&!nordQualityBusy&&nordRows.length)ndStartScan(Number(nordForm.elements.country.value),nordRows,nordGeneration);};
$('#nd-policy-manual').onclick=()=>ndSetPolicy('manual');
$('#nd-policy-stable').onclick=()=>ndSetPolicy('stable');
$('#nd-policy-adopt').onclick=()=>{
  const p=nordInfo?.policy,c=p?.candidate;
  if(!c||p.country!==Number(nordForm.elements.country.value)||ndScanBusy||nordBusy)return;
  nordForm.elements.city.value='';ndManualServer=false;nordServers();
  nordForm.elements.server.value=String(c.server);ndManualServer=true;nordMeta();$('#nd-manual').open=true;
};
$('#nd-monitor-on').onclick=()=>ndConfigureMonitor(true);
$('#nd-monitor-off').onclick=()=>ndConfigureMonitor(false);
setInterval(ndRefreshMonitor,20000);
nordQualityControls();
window.addEventListener('hashchange',navigate);navigate();refresh();
let chartResizeFrame;
window.addEventListener('resize',()=>{cancelAnimationFrame(chartResizeFrame);chartResizeFrame=requestAnimationFrame(()=>{if(state&&connectionPages.includes(page))renderChart();});});
setInterval(()=>{if(!document.hidden)refresh(true);},5000);
let liveBusy=false;
async function refreshLive(){
  if(liveBusy||document.hidden||!state||$('#app').hidden)return;
  liveBusy=true;
  try{
    const live=await api('live');state.sampled_at=live.sampled_at;
    for(const value of live.connections){const c=state.connections.find(x=>x.id===value.id);if(!c)continue;c.rate=value.rate;c.port_rates=value.port_rates;const row=$(`.connection[data-id="${c.id}"]`);if(!row)continue;const up=$('.speed-value .up',row),down=$('.speed-value .down',row);if(up)up.textContent=speed(c.rate.up);if(down)down.textContent=speed(c.rate.down);for(const el of $$('[data-live-port]',row))el.textContent=speed(portRate(c,el.dataset.livePort,el.dataset.direction));}
    if(connectionPages.includes(page)){const items=state.connections.filter(x=>x.kind===page);$('#metric-up').textContent=speed(items.reduce((n,x)=>n+x.rate.up,0));$('#metric-down').textContent=speed(items.reduce((n,x)=>n+x.rate.down,0));}
  }catch(error){if(error.status===401){state=null;showLogin();}}
  finally{liveBusy=false;}
}
setInterval(refreshLive,1000);
const saved=sessionStorage.getItem('gremgr_job');if(saved){activeJob=saved;setTimeout(()=>pollJob(saved),1000);}

$('#nd-link-new').onclick=()=>{
  const target=ndTarget();if(!ndXray?.installed||!target.account||!target.server)return;
  const form=$('#nd-link-form');form.reset();$('#nd-link-error').textContent='';
  $('#nd-link-target').textContent=$('#nd-route').textContent;
  $('#nd-link-dialog').showModal();form.elements.domain.focus();
};
$('#nd-link-cancel').onclick=()=>$('#nd-link-dialog').close();
$('#nd-link-form').onsubmit=async e=>{
  e.preventDefault();if(ndLinkBusy)return;
  const form=e.currentTarget,target=ndTarget(),gen=nordGeneration;
  ndLinkBusy=true;const btn=$('button[type=submit]',form);btn.disabled=true;$('#nd-link-cancel').disabled=true;
  $('#nd-link-error').textContent='';nordEnable();
  try{
    const out=await api('nord.linkCreate',{...target,domain:form.elements.domain.value.trim(),port:Number(form.elements.port.value),protocol:form.elements.protocol.value,confirm:form.elements.confirm.checked});
    if(gen!==nordGeneration)return;
    ndDownloadOutput(out);$('#nd-link-dialog').close();
    nordSetStatus(await api('nord.status',{account:target.account}));
  }catch(e){$('#nd-link-error').textContent=nordMessage(e);}
  finally{ndLinkBusy=false;btn.disabled=false;$('#nd-link-cancel').disabled=false;nordEnable();}
};
$('#nd-export').onclick=async()=>{
  const target=ndTarget(),generation=nordGeneration;
  if(!await confirmAction('دانلود خروجی مرزبان',$('#nd-route').textContent+' — این فایل شامل کلید خصوصی حساب است. فقط روی دستگاه امن ذخیره کن.','دانلود JSON',false))return;
  if(generation!==nordGeneration)return;
  $('#nord-test-error').textContent='';
  try{
    const out=await api('nord.export',{...target,confirm:true});
    if(generation!==nordGeneration)return;
    const link=document.createElement('a');
    link.href=URL.createObjectURL(new Blob([JSON.stringify(out,null,2)],{type:'application/json'}));
    link.download=out.tag+'.json';document.body.append(link);link.click();link.remove();
    setTimeout(()=>URL.revokeObjectURL(link.href),30000);
  }catch(e){$('#nord-test-error').textContent=nordMessage(e);}
};


$('#nd-use').onclick=()=>{
  if(nordPickedCountries.size!==1||nordQualityBusy)return;
  nordForm.elements.country.value=String([...nordPickedCountries][0]);
  nordForm.elements.country.dispatchEvent(new Event('change'));
  nordCountryPicker(false);nordForm.elements.country.focus();
};
