import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {normalizePayload} from '../static/js/input_normalization.js';
import {exportData,serializeExport,parseExportText,EXPORT_FIELDS} from '../static/js/export_data.js';
import {plaintextFile,decryptionImport} from '../static/js/file_io.js';
const record={record_type:'eece455.stream-cipher.ciphertext',version:1,algorithm:'rc4',encoding:'hex',ciphertext:'BBF316E8D940AF0AD3',bit_length:72,key_encoding:'text'};
const details={key:'Key',plaintext:'Plaintext',input_format:'text',keystream:'EB9F7781B734CA72A7'};
const current={algorithm:'rc4',key:'old key',key_encoding:'text',ciphertext_encoding:'hex'};
test('shared browser/server normalization cases and idempotence',()=>{
  for(const example of JSON.parse(readFileSync(new URL('./fixtures/normalization.json',import.meta.url)))) {
    const result=normalizePayload(example.input);
    assert.deepEqual(result.payload,example.expected,example.name);
    assert.equal(result.warnings.length,example.warning_count,example.name);
    assert.deepEqual(normalizePayload(result.payload),{payload:result.payload,warnings:[]});
  }
});
test('ciphertext-only TXT and JSON contain exactly the chosen field',()=>{
  const data=exportData(record,details,{title:'private title'});
  assert.equal(serializeExport(data,['ciphertext'],'txt'),record.ciphertext);
  assert.deepEqual(JSON.parse(serializeExport(data,['ciphertext'],'json')),{ciphertext:record.ciphertext});
  assert.throws(()=>serializeExport(data,[],'txt'));
});
test('every field subset is respected in JSON and structured TXT',()=>{
  const data=exportData(record,details,{title:'Title',createdAt:'2026-11-28'});
  const names=Object.keys(EXPORT_FIELDS);
  for(let mask=1;mask<1<<names.length;mask++) {
    const fields=names.filter((_,index)=>mask & (1<<index));
    const expected=Object.fromEntries(Object.entries(data).filter(([key])=>fields.includes(key)));
    assert.deepEqual(JSON.parse(serializeExport(data,fields,'json')),expected);
    const txt=serializeExport(data,fields,'txt');
    if(fields.length>1 || typeof data[fields[0]]!=='string') assert.deepEqual(parseExportText(txt),expected);
    else assert.equal(txt,data[fields[0]]);
  }
});
test('complete selected export and legacy records reopen with correct key and settings',()=>{
  const data=exportData(record,details);
  for(const format of ['json','txt']) {
    const result=decryptionImport(serializeExport(data,['ciphertext','key','settings'],format),`test.${format}`,current);
    assert.equal(result.request.key,'Key'); assert.equal(result.request.ciphertext,record.ciphertext);
    assert.equal(result.request.bit_length,72); assert.equal(result.warnings.length,0);
  }
  assert.equal(decryptionImport(JSON.stringify({...record,details}),'old.json',current).request.key,'Key');
});
test('partial exports clear stale keys and explain missing information',()=>{
  const result=decryptionImport(JSON.stringify({ciphertext:record.ciphertext}),'test.json',current);
  assert.equal(result.request.key,''); assert.equal(result.warnings.length,2);
  assert.throws(()=>decryptionImport(JSON.stringify({key:'Key'}),'test.json',current),/no ciphertext/);
  assert.throws(()=>decryptionImport('{bad','test.json',current),/not valid/);
  assert.throws(()=>decryptionImport('ZZ','test.txt',current),/invalid hex/);
  assert.throws(()=>decryptionImport('   ','test.txt',current),/empty/);
  assert.throws(()=>decryptionImport(JSON.stringify({ciphertext_binary:'101'}),'test.json',current),/complete bytes/);
});
test('A5/1 exact length and FN round trip in every ciphertext representation',()=>{
  const a51={record_type:record.record_type,version:1,algorithm:'a51',encoding:'hex',ciphertext:'AB80',bit_length:9,direction:'uplink',count_mode:'fn',start_count:308,start_fn:123,segment_count:1,count_advance:'FN + 1 mod 2715648'};
  const data=exportData(a51,{...details,key:'1223456789ABCDEF',plaintext:'101010101',input_format:'binary',keystream:'0120'});
  for(const field of ['ciphertext','ciphertext_base64','ciphertext_binary']) {
    const result=decryptionImport(serializeExport(data,[field,'key','settings'],'json'),'a51.json',current);
    assert.equal(result.request.algorithm,'a51'); assert.equal(result.request.bit_length,9);
    assert.equal(result.request.fn,'123'); assert.equal(result.request.key,'1223456789ABCDEF');
  }
});
test('UTF-8 text files preserve Unicode, spaces, BOM and line breaks',()=>{
  for(const text of ['Hello\nمرحبا🙂\n','  spaces  ','\uFEFFhello']) {
    const result=plaintextFile(new TextEncoder().encode(text));
    assert.equal(result.input_format,'text'); assert.equal(result.plaintext,text);
  }
});
test('non-UTF8, NUL, and CRLF files load as exact hex without lossy decoding',()=>{
  for(const bytes of [new Uint8Array([0,255,128]),new TextEncoder().encode('Windows\r\nline\r\n')]) {
    const result=plaintextFile(bytes);
    assert.equal(result.input_format,'hex');
    assert.deepEqual(Uint8Array.from(result.plaintext.match(/../g),s=>parseInt(s,16)),bytes);
  }
  assert.throws(()=>plaintextFile(new Uint8Array()),/empty/);
  assert.throws(()=>plaintextFile(new Uint8Array(16385)),/limit/);
  assert.equal(plaintextFile(new Uint8Array(16384)).plaintext.length,32768);
});
test('TXT multiline values and markup round trip as data',()=>{
  const data={ciphertext:'AB',plaintext:'<script>\nline: "one"\r\n\t',key:'  K  '};
  assert.deepEqual(parseExportText(serializeExport(data,['ciphertext','plaintext','key'],'txt')),data);
});
