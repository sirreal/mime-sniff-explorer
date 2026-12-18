'use strict';
const $ = id => document.getElementById(id);
const encoder = new TextEncoder();
const samples = [
  ['WebP served as JPEG','image/jpeg','524946461c0000005745425056503820','browsing'],
  ['Mixed case HTML','','  <HtMl>\n<title>Hello</title>','browsing',true],
  ['HTML with no-sniff','','<p>Hello</p>','browsing',true,true],
  ['PNG served as plain text','text/plain','89504e470d0a1a0a0000','browsing'],
  ['Truncated PNG','','89504e470d0a','browsing'],
  ['UTF-8 byte order mark','','efbbbf3c68746d6c3e','browsing'],
  ['MP4 compatible brand','','000000146674797069736f6d000000006d703432','media'],
  ['ZIP archive','','504b0304140006','browsing'],
  ['WOFF2 font','application/octet-stream','774f463200010000','font'],
  ['Header parameters','TeXT/HTML; Charset="UTF-8"; charset=ascii','hello','browsing',true]
];
const pack = b => Array.from(b,Mime.hex).join(' ');
const unpack = s => Uint8Array.from(s.match(/../g) || [], x => parseInt(x,16));
function utf8(b) {
  try {
    const text = new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b);
    return text.includes('\r') ? null : text;
  } catch { return null; }
}
let bytes, textMode, result, revision = 0;
function notice(s) {
  $('notice').textContent = s;
  $('notice').hidden = !s;
}
function edit() {
  revision++;
  notice('');
  $('samples').value = '';
  $('name').textContent = 'or drop a file anywhere';
}
function mode(text) {
  textMode = text;
  $('source').value = text ? utf8(bytes) : pack(bytes);
  $('hex').setAttribute('aria-pressed',String(!text));
  $('text').setAttribute('aria-pressed',String(text));
}
function load(b,text = false,limit = b.length) {
  bytes = b;
  $('limit').max = b.length;
  $('limit').value = limit;
  mode(text);
  render();
}
function choose(i) {
  edit();
  const [,raw,data,context,text,noSniff] = samples[i];
  $('samples').value = i;
  $('header').value = raw;
  $('context').value = context;
  $('nosniff').checked = !!noSniff;
  load(text ? encoder.encode(data) : unpack(data),text);
}
function cell(parent,tag,label,style) {
  const el = document.createElement(tag);
  el.textContent = label;
  if (style) el.className = style;
  parent.append(el);
  return el;
}
function draw() {
  const check = result.checks[$('patterns').value];
  $('detail').textContent = check ?
    check.type + ' · ' + check.detail + (check.start ? ' Skipped ' + check.start + ' leading whitespace bytes.' : '') :
    result.position >= 0 ? 'First binary byte highlighted.' : 'No signature checks for this result.';
  $('legend').hidden = !check;
  const grid = $('grid');
  grid.replaceChildren();
  const start = check?.start ?? Math.max(0,result.position);
  const end = Math.max(result.count,start + (check?.pattern.length ?? 0));
  const row = name => {
    const r = cell(grid,'tr','');
    cell(r,'th',name).scope = 'row';
    return r;
  };
  const offset = row('Offset'), ascii = row('ASCII'), input = row('Input');
  const mask = check && row('Mask'), masked = check && row('Input & mask'), expected = check && row('Pattern');
  const fmt = n => n === undefined ? '·' : n === 'TT' ? n : Mime.hex(n);
  for (let i=0; i<end; i++) {
    const k = i-start;
    const x = i < result.count ? bytes[i] : undefined;
    const m = check?.mask[k], y = check?.pattern[k];
    const z = m !== undefined && x !== undefined ? x & m : undefined;
    const state = m === undefined ? (i === result.position ? 'no' : '') :
      x === undefined ? 'no' : m === 0 ? 'ignored' : (y === 'TT' ? x===32 || x===62 : y===z) ? 'yes' : 'no';
    cell(offset,'td',i);
    cell(ascii,'td',x === 32 ? '␣' : x>=33 && x<=126 ? String.fromCharCode(x) : '·');
    cell(input,'td',fmt(x),state);
    if (check) {
      cell(mask,'td',fmt(m));
      cell(masked,'td',fmt(z),state);
      cell(expected,'td',fmt(y));
    }
  }
  $('scroll').scrollLeft = Math.max(0,start-1) * (input.cells[1]?.offsetWidth || 0);
}
function render() {
  const context = $('context').value;
  $('nosniff').disabled = context !== 'browsing';
  $('count').textContent = $('limit').value + ' / ' + bytes.length;
  $('share').disabled = $('hex').disabled = $('limit').disabled = false;
  $('text').disabled = utf8(bytes) === null;
  $('error').hidden = true;
  $('inspect').hidden = false;
  $('trace').replaceChildren();
  result = Mime.sniff(bytes.subarray(0,+$('limit').value),$('header').value,context,$('nosniff').checked);
  $('type').textContent = result.type ?? 'Undefined';
  $('parsed').textContent = result.record?.essence ?? ($('header').value ? 'Invalid type' : 'No supplied type');
  for (const step of result.steps) {
    const li = cell($('trace'),'li','');
    cell(li,'span','§ ' + step.section);
    cell(li,'h3',step.label);
    cell(li,'p',step.detail);
  }
  const select = $('patterns');
  select.replaceChildren();
  result.checks.forEach((r,i) => select.add(new Option((r.ok ? '✓ ' : '× ') + r.name,i)));
  select.hidden = !result.checks.length;
  const best = result.checks.reduce((a,r,i) => r.ok || r.mismatch > result.checks[a].mismatch ? i : a,0);
  select.value = best;
  draw();
}
function invalid(message) {
  $('error').hidden = false;
  $('error').textContent = message;
  $('inspect').hidden = true;
  $('trace').replaceChildren();
  $('type').textContent = 'Waiting for valid bytes';
  $('parsed').textContent = $('count').textContent = '';
  $('share').disabled = $('hex').disabled = $('text').disabled = $('limit').disabled = true;
}
$('source').oninput = () => {
  edit();
  const s = $('source').value;
  const clean = s.replace(/\s/g,'');
  if (!textMode && (!/^[0-9a-f]*$/i.test(clean) || clean.length % 2)) return invalid('Enter complete hexadecimal pairs, e.g. 89 50 4E 47.');
  if ((textMode ? s.length : clean.length/2) > 1445) return invalid('Enter up to 1,445 bytes.');
  bytes = textMode ? encoder.encode(s) : unpack(clean);
  if (bytes.length > 1445) return invalid('Enter up to 1,445 bytes.');
  $('limit').max = $('limit').value = bytes.length;
  $('limit').value = bytes.length;
  render();
};
for (const id of ['limit','header','context','nosniff']) $(id).oninput = () => {
  $('samples').value = '';
  if ($('error').hidden) render();
};
$('patterns').onchange = draw;
$('hex').onclick = () => mode(false);
$('text').onclick = () => mode(true);
samples.forEach(([label],i) => $('samples').add(new Option(label,i)));
$('samples').onchange = () => { if ($('samples').value) choose(+$('samples').value); };
async function file(f) {
  if (!f) return;
  edit();
  const ticket = revision;
  try {
    const data = await f.slice(0,1445).arrayBuffer();
    if (revision !== ticket) return;
    $('name').textContent = f.name + ' · ' + f.size.toLocaleString() + ' bytes';
    $('header').value = '';
    load(new Uint8Array(data));
  } catch { notice('Could not read this file.'); }
}
$('file').onchange = () => { file($('file').files[0]); $('file').value = ''; };
$('open').onclick = () => $('file').click();
window.ondragover = e => { e.preventDefault(); document.body.classList.add('drag'); };
window.ondragleave = e => { if (!e.relatedTarget) document.body.classList.remove('drag'); };
window.ondrop = e => { e.preventDefault(); document.body.classList.remove('drag'); file(e.dataTransfer.files[0]); };
$('share').onclick = async () => {
  const data = [pack(bytes),textMode,$('header').value,$('context').value,$('nosniff').checked,+$('limit').value];
  const url = location.href.split('#')[0] + '#' + encodeURIComponent(JSON.stringify(data));
  try { await navigator.clipboard.writeText(url); notice('Link copied. It contains all input bytes.'); }
  catch { window.prompt('Copy this link, including the input bytes',url); }
};
function restore() {
  if (!location.hash) return choose(0);
  try {
    const [hex,asText,raw,context,flag,limit] = JSON.parse(decodeURIComponent(location.hash.slice(1)));
    if (typeof hex !== 'string' || hex.length > 4335 || !/^(?:[A-F0-9]{2} ?)*$/.test(hex) ||
        typeof raw !== 'string' || !Number.isInteger(limit)) throw Error();
    const b = unpack(hex.replace(/ /g,''));
    $('context').value = context;
    if (!$('context').value || b.length > 1445 || limit < 0 || limit > b.length) throw Error();
    edit();
    $('header').value = raw;
    $('nosniff').checked = !!flag;
    load(b,asText && utf8(b) !== null,limit);
  } catch { choose(0); notice('Invalid link. Showing the first example.'); }
}
// Keep the shared example in the fragment when moving focus.
document.querySelector('a.skip').onclick = event => {
  event.preventDefault();
  $('main').focus();
};
window.onhashchange = restore;
restore();
