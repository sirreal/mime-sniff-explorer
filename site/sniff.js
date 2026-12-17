'use strict';
const Mime = (() => {
  const token = /^[!#$%&'*+.^_`|~\w-]+$/;
  const tail = /[\t\n\r ]+$/;
  const apache = new Set(['text/plain', ...['ISO-8859-1', 'iso-8859-1', 'UTF-8'].map(c => 'text/plain; charset=' + c)]);
  function parseType(raw) {
    const s = raw.replace(/^[\t\n\r ]+/, '').replace(tail, '');
    let p = 0;
    function collect(re) {
      const from = p;
      while (p < s.length && !re.test(s[p])) p++;
      return s.slice(from, p);
    }
    const type = collect(/\//);
    if (!token.test(type) || p === s.length) return null;
    p++;
    const subtype = collect(/;/).replace(tail, '');
    if (!token.test(subtype)) return null;
    const essence = (type + '/' + subtype).toLowerCase();
    const params = new Map();
    let serialized = essence;
    while (p < s.length) {
      p++;
      collect(/[^\t\n\r ]/);
      const name = collect(/[;=]/).replace(/[A-Z]/g, c => c.toLowerCase());
      if (s[p] !== '=') continue;
      if (++p === s.length) break;
      let value = '';
      if (s[p] === '"') {
        p++;
        while (p < s.length) {
          let c = s[p++];
          if (c === '"') break;
          if (c === '\\' && p < s.length) c = s[p++];
          value += c;
        }
        collect(/;/);
      } else {
        value = collect(/;/).replace(tail, '');
        if (!value) continue;
      }
      if (!token.test(name) || /[^\t\x20-\x7e\x80-\xff]/.test(value) || params.has(name)) continue;
      params.set(name, value);
      serialized += ';' + name + '=' + (token.test(value) ? value : '"' + value.replace(/["\\]/g, '\\$&') + '"');
    }
    return { essence, params, serialized };
  }

  const hex = n => n.toString(16).toUpperCase().padStart(2, '0');
  function signature(name, type, bytes, trim = false, tag = false) {
    const parts = Array.from(bytes, c => typeof c === 'string' ? c.charCodeAt(0) : c);
    const mask = parts.map(n => n === null ? 0 : tag && n >= 65 && n <= 90 ? 223 : 255);
    const pattern = parts.map(n => n ?? 0);
    if (tag) {
      pattern.push('TT');
      mask.push(255);
    }
    return { name, type, pattern, mask, trim };
  }
  const scriptable = [
    ...['!DOCTYPE HTML','HTML','HEAD','SCRIPT','IFRAME','H1','DIV','FONT','TABLE','A','STYLE','TITLE','B','BODY','BR','P','!--'].map(tag =>
      signature('<' + tag, 'text/html', '<' + tag, true, true)),
    signature('XML', 'text/xml', '<?xml', true),
    signature('PDF', 'application/pdf', '%PDF-')
  ];
  const marks = [
    signature('UTF-16BE BOM', 'text/plain', [254,255]),
    signature('UTF-16LE BOM', 'text/plain', [255,254]),
    signature('UTF-8 BOM', 'text/plain', [239,187,191])
  ];
  const other = [
    signature('PostScript', 'application/postscript', '%!PS-Adobe-'),
    ...marks.map(r => signature(r.name, r.type, [...r.pattern, ...Array(4 - r.pattern.length).fill(null)]))
  ];
  const riff = (first, last) => [...first, null, null, null, null, ...last];
  const image = [
    signature('ICO','image/x-icon',[0,0,1,0]),
    signature('CUR','image/x-icon',[0,0,2,0]),
    signature('BMP','image/bmp','BM'),
    signature('GIF87a','image/gif','GIF87a'),
    signature('GIF89a','image/gif','GIF89a'),
    signature('WebP','image/webp',riff('RIFF','WEBPVP')),
    signature('PNG','image/png',[137,...'PNG',13,10,26,10]),
    signature('JPEG','image/jpeg',[255,216,255])
  ];
  const media = [
    signature('AIFF','audio/aiff',riff('FORM','AIFF')),
    signature('MP3 (ID3)','audio/mpeg','ID3'),
    signature('Ogg','application/ogg',[...'OggS',0]),
    signature('MIDI','audio/midi',[...'MThd',0,0,0,6]),
    signature('AVI','video/avi',riff('RIFF','AVI ')),
    signature('WAVE','audio/wave',riff('RIFF','WAVE')),
    signature('MP4','video/mp4',[null,null,null,null,...'ftyp']),
    signature('WebM','video/webm',[26,69,223,163])
  ];
  const font = [
    signature('Embedded OpenType','application/vnd.ms-fontobject',[...Array(34).fill(null),'L','P']),
    signature('TrueType','font/ttf',[0,1,0,0]),
    signature('OpenType','font/otf','OTTO'),
    signature('Collection','font/collection','ttcf'),
    signature('WOFF','font/woff','wOFF'),
    signature('WOFF2','font/woff2','wOF2')
  ];
  const archive = [
    signature('GZIP','application/x-gzip',[31,139,8]),
    signature('ZIP','application/zip',[80,75,3,4]),
    signature('RAR 4','application/x-rar-compressed',[...'Rar!',26,7,0])
  ];

  function mp4(b) {
    const size = new DataView(b.buffer, b.byteOffset).getUint32(0);
    if (b.length < 12 || size > b.length || size % 4) return [false, 'Incomplete or unaligned file type box.'];
    for (let i = 8; i === 8 || i < size; i += 4) {
      if (i === 12) continue;
      if (b[i] === 109 && b[i+1] === 112 && b[i+2] === 52) return [true, 'Found an mp4 brand at byte ' + i + '.'];
    }
    return [false, 'No mp4 brand in this box.'];
  }

  function webm(b) {
    for (let i = 4; i < 38 && i + 2 < b.length; i++) {
      if (b[i] !== 66 || b[i+1] !== 130) continue;
      const width = Math.clz32(b[i+2]) - 23;
      if (width > 8 || i+2+width >= b.length) break;
      let size = b[i+2] & (255 >> width);
      for (let k = 1; k < width; k++) size = size * 256 + b[i+2+k];
      const end = i+2+width+size;
      if (size >= 4 && end <= b.length && b.subarray(i+2+width,end-4).every(x => x === 0) &&
          String.fromCharCode(...b.subarray(end-4,end)) === 'webm') return [true, 'DocType contains webm.'];
    }
    return [false, 'No complete webm DocType found.'];
  }
  function check(rule,b) {
    let start = 0;
    if (rule.trim) while ([9,10,12,13,32].includes(b[start])) start++;
    const mismatch = rule.pattern.findIndex((n,i) => {
      const value = b[start+i];
      return value === undefined || (n === 'TT' ? value !== 32 && value !== 62 : (value & rule.mask[i]) !== n);
    });
    let ok = mismatch < 0;
    let detail = ok ? 'Pattern matches.' : start + mismatch >= b.length ? 'Input ends before the pattern.' : 'Mismatch at byte ' + (start + mismatch) + '.';
    if (ok && rule.name === 'MP4') [ok,detail] = mp4(b);
    if (ok && rule.name === 'WebM') [ok,detail] = webm(b);
    return { ...rule, start, mismatch, ok, detail };
  }
  function sniff(input, raw = '', context = 'browsing', noSniff = false) {
    const b = input.subarray(0,1445);
    const record = parseType(raw);
    const declared = record?.serialized;
    const e = record?.essence || '';
    const xml = ['text/xml','application/xml'].includes(e) || e.endsWith('+xml');
    const steps = [], checks = [];
    const step = (section, label, detail) => steps.push({ section, label, detail });
    step('5.1','Supplied type', declared ?? (raw ? 'Invalid header. Treat as missing.' : 'No header.'));
    function finish(type, section, reason, position = -1) {
      step(section,'Computed type',reason);
      return { type, record, steps, checks, position, count: b.length };
    }
    function table(section, title, rows) {
      for (const r of rows) {
        const hit = check(r,b);
        checks.push(hit);
        if (hit.ok) {
          step(section,title, r.name + ' matched at byte ' + hit.start + '.');
          return finish(r.type,section,'Use the first matching signature.');
        }
      }
      step(section,title,'No match in ' + rows.length + ' patterns.');
    }
    function binary(section) {
      const i = b.findIndex(n => n <= 8 || n === 11 || (n >= 14 && n <= 26) || (n >= 28 && n <= 31));
      return i < 0 ? finish('text/plain',section,'No binary data bytes.') :
        finish('application/octet-stream',section,'Binary byte 0x' + hex(b[i]) + ' at offset ' + i + '.',i);
    }
    const images = () => table('6.1','Image signatures',image);
    const av = () => table('6.2','Media signatures',media);
    if (context === 'track') return finish('text/vtt','8.8','Text tracks use WebVTT.');
    if (context === 'manifest') return finish('text/cache-manifest','8.9','Cache manifest context.');
    if (context === 'plugin') return finish(declared || 'application/octet-stream','8.4','Use supplied type or binary fallback.');
    if (context !== 'browsing') {
      const section = { image:'8.2', media:'8.3', font:'8.7' }[context];
      if (xml) return finish(declared,section,'Preserve the XML type.');
      step(section,'Context', 'Only check ' + context + ' signatures.');
      return ({ image:images, media:av, font:() => table('6.3','Font signatures',font) })[context]() ||
        finish(declared,section,'Keep the supplied type, if present.');
    }
    if (xml || e === 'text/html') return finish(declared,'7','Preserve the HTML or XML type.');
    if (!e || ['unknown/unknown','application/unknown','*/*'].includes(e)) {
      step('7','Unknown type',noSniff ? 'No-sniff skips scriptable signatures.' : 'Check scriptable signatures first.');
      return (!noSniff && table('7.1','Scriptable signatures',scriptable)) ||
        table('7.1','PostScript and BOMs',other) || images() || av() ||
        table('6.4','Archive signatures',archive) || binary('7.1');
    }
    if (noSniff) return finish(declared,'7','No-sniff preserves this supplied type.');
    if (apache.has(raw)) {
      step('7','Apache compatibility','This exact header triggers a text or binary check.');
      return table('7.2','Byte order marks',marks) || binary('7.2');
    }
    if (e.startsWith('image/')) return images() || finish(declared,'7','Keep the supplied image type.');
    if (/^(audio|video)\//.test(e) || e === 'application/ogg') return av() || finish(declared,'7','Keep the supplied media type.');
    return finish(declared,'7','No applicable sniffing rule. Keep the supplied type.');
  }
  return { sniff, parseType, hex };
})();
if (typeof module === 'object') module.exports = Mime;
