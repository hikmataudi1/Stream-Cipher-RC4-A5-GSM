import {el} from './dom.js';
import {EXPORT_FIELDS, serializeExport} from './export_data.js';

let activeDialog;
export function closeExport() { activeDialog?.close(); }

export function downloadText(filename, text, type = 'text/plain;charset=utf-8') {
  const url = URL.createObjectURL(new Blob([text], {type}));
  const link = el('a', {href:url, download:filename});
  document.body.append(link); link.click(); link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function openExport(data, filename = 'encryption') {
  closeExport();
  const dialog = el('dialog', {className:'export-dialog', 'aria-labelledby':'export-heading'});
  activeDialog = dialog;
  const format = el('select', {id:'export-format'}, el('option',{value:'txt',text:'TXT'}), el('option',{value:'json',text:'JSON'}));
  const fields = el('fieldset', {className:'export-fields'}, el('legend',{text:'Choose fields'}));
  const checks = [];
  for (const [name, label] of Object.entries(EXPORT_FIELDS)) {
    if (data[name] === undefined) continue;
    const input = el('input', {type:'checkbox',name,checked:name === 'ciphertext'});
    checks.push(input);
    fields.append(el('label', {}, input, el('span',{text:label})));
  }
  const preview = el('textarea',{id:'export-preview',readonly:true,rows:6,className:'mono'});
  const note = el('p',{className:'hint',role:'status'});
  const download = el('button',{type:'button',className:'btn btn-primary',text:'Download'});
  const selected = () => checks.filter(check => check.checked).map(check => check.name);
  function update() {
    try {
      const content = serializeExport(data,selected(),format.value);
      preview.value = content.length > 4000 ? content.slice(0,4000) + '\n… Preview shortened; download contains every byte.' : content;
      note.textContent = selected().some(name => ['key','plaintext','keystream'].includes(name)) ? 'This download includes sensitive fields you selected.' : 'Only the checked fields will be exported.';
      download.disabled = false;
    } catch (error) { preview.value = ''; note.textContent = error.message; download.disabled = true; }
  }
  fields.addEventListener('change', update); format.addEventListener('change', update);
  download.addEventListener('click', () => {
    const chosen = selected();
    const suffix = chosen.length === 1 ? chosen[0] : 'selected-fields';
    downloadText(`${filename}-${suffix}.${format.value}`,serializeExport(data,chosen,format.value),format.value === 'json' ? 'application/json' : 'text/plain;charset=utf-8');
    dialog.close();
  });
  dialog.append(
    el('h2',{id:'export-heading',text:'Export your results'}),
    el('label',{for:'export-format',text:'File format'}), format, fields,
    el('div',{className:'button-row'},
      el('button',{type:'button',className:'btn btn-small',text:'Select all',onclick:()=>{checks.forEach(check=>check.checked=true);update();}}),
      el('button',{type:'button',className:'btn btn-small',text:'Ciphertext only',onclick:()=>{checks.forEach(check=>check.checked=check.name==='ciphertext');update();}})),
    el('p',{className:'hint',text:'Include cipher settings for automatic import. Ciphertext-only files omit the key, algorithm and frame settings; keep those separately. For A5/1, keep the meaningful bit length too.'}),
    el('label',{for:'export-preview',text:'Preview'}), preview, note,
    el('div',{className:'button-row'},download,el('button',{type:'button',className:'btn',text:'Cancel',onclick:()=>dialog.close()})),
  );
  dialog.addEventListener('close',()=>{dialog.remove();if(activeDialog===dialog)activeDialog=null;},{once:true});
  document.body.append(dialog); update(); dialog.showModal();
}
