// Presentation follows the role returned by the authenticated API. The server
// independently authorizes every endpoint; DOM attributes never grant access.
const adminActions = '[data-propose-toggle], [data-strategy], #enable-playbook, [data-cancel-play], #trace-export, #check-upstream, #deployment-check, #complete-dependencies, #resolve-empty-city, #editor-rebase';
const configForms = '#site-form, #models-form, #settings-form, #shadow-form, #play-budget, #strategy-editor-form';
function applyAccessUI(){
 const admin=accessRole==='admin',authenticated=Boolean(token)&&accessRole!=='unknown';
 const badge=$('#role-badge');badge.hidden=!authenticated;badge.textContent=admin?'管理员':'只读运维';
 badge.className='badge '+(admin?'green':'neutral');
 $('#access-notice').hidden=!authenticated||admin;
 const controls=[...document.querySelectorAll(adminActions)];
 for(const form of document.querySelectorAll(configForms))controls.push(...form.querySelectorAll('input,select,textarea,button[type="submit"],button:not([type])'));
 for(const control of controls){
  if(!admin){if(!control.disabled)control.dataset.accessDisabled='true';control.disabled=true;control.setAttribute('aria-describedby','access-notice')}
  else if(control.dataset.accessDisabled){control.disabled=false;delete control.dataset.accessDisabled;control.removeAttribute('aria-describedby')}
 }
 if(!admin)for(const button of document.querySelectorAll('[data-config-strategy]:not([data-propose-toggle])')){
  if(state?.strategies[Number(button.dataset.configStrategy)-1]?.implemented)button.textContent='查看配置';
 }
}
document.addEventListener('click',event=>{
 const action=event.target.closest(adminActions);
 if(action&&accessRole!=='admin'){event.preventDefault();event.stopImmediatePropagation();toast('当前为只读访问，请使用管理员令牌执行此操作')}
},true);
document.addEventListener('submit',event=>{
 if(event.target.matches(configForms)&&accessRole!=='admin'){event.preventDefault();event.stopImmediatePropagation();toast('当前为只读访问，不能保存配置')}
},true);
