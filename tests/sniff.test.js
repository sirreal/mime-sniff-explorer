const { test } = require('node:test');
const assert = require('node:assert/strict');
const { sniff, parseType } = require('../site/sniff');
const via = (s,...args) => sniff(Buffer.from(s,'latin1'),...args).type;

test('type normalization, duplicate parameters, quoted semicolons', () => {
  assert.equal(parseType('TeXt/HTML ; A="1;2"; b=""; a=xx').serialized,'text/html;a="1;2";b=""');
  assert.equal(parseType('text /html'),null);
  assert.equal(parseType('text/html; ñ=42; k=6').serialized,'text/html;k=6');
});
test('scriptable patterns need a tag terminator', () => {
  assert.equal(via('\r\n <hTmL '),'text/html');
  assert.equal(via('<HTML\t>'),'text/plain');
  assert.equal(via('<HTML'),'text/plain');
  assert.equal(via('<html>','','browsing',true),'text/plain');
  assert.equal(via('GIF89a','','browsing',true),'image/gif');
});
test('declared types and contexts', () => {
  assert.equal(via('GIF89a','image/png'),'image/gif');
  assert.equal(via('GIF89a','image/png','browsing',true),'image/png');
  assert.equal(via('GIF89a','image/svg+xml','image'),'image/svg+xml');
  assert.equal(via('GIF89a','text/html','image'),'image/gif');
  assert.equal(via('wOF2','','font'),'font/woff2');
  assert.equal(via('foo','','image'),undefined);
  assert.equal(via('foo','','track'),'text/vtt');
});
test('byte limits and binary fallback', () => {
  assert.equal(via('a'.repeat(1445)+'\0'),'text/plain');
  assert.equal(via('a'.repeat(1444)+'\0'),'application/octet-stream');
  assert.equal(via('\x1b'),'text/plain');
  assert.equal(via('\0','text/plain'),'application/octet-stream');
  assert.equal(via('\0','TEXT/plain'),'text/plain');
  assert.equal(via('\xff\xfe\0','text/plain'),'text/plain');
  assert.equal(via('\xff\xfe\0'),'application/octet-stream');
});
test('containers and masks', () => {
  assert.equal(via('RIFF1234WEBPVP'),'image/webp');
  assert.equal(via('RIFF1234WAVE'),'audio/wave');
  assert.equal(via('PK\x03\x04'),'application/zip');
  assert.equal(via('\0\0\0\x0cftypmp42'),'video/mp4');
  assert.equal(via('\0\0\0\x10ftypmp42'),'application/octet-stream');
  assert.equal(via('\x1a\x45\xdf\xa3\x42\x82\x84webm!'),'video/webm');
});
