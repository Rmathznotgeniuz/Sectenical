(function(){
  const shell=document.querySelector('.app-shell');
  const collapse=document.querySelector('[data-collapse]');
  if(collapse&&shell){collapse.addEventListener('click',()=>{shell.classList.toggle('collapsed');localStorage.setItem('sectenical-sidebar',shell.classList.contains('collapsed')?'1':'0')});}
  if(shell&&localStorage.getItem('sectenical-sidebar')==='1')shell.classList.add('collapsed');
  document.querySelectorAll('[data-search]').forEach(input=>{
    input.addEventListener('input',()=>{
      const table=input.closest('.panel')?.querySelector('table');
      if(!table)return;
      const q=input.value.toLowerCase();
      table.querySelectorAll('tbody tr').forEach(row=>row.style.display=row.textContent.toLowerCase().includes(q)?'':'none');
    });
  });
  document.querySelectorAll('[data-refresh]').forEach(btn=>btn.addEventListener('click',()=>window.location.reload()));
  document.querySelectorAll('[data-drawer]').forEach(btn=>btn.addEventListener('click',()=>{const id=btn.dataset.drawer;const drawer=document.getElementById(id);if(drawer)drawer.classList.add('open')}));
  document.querySelectorAll('[data-drawer-close]').forEach(btn=>btn.addEventListener('click',()=>btn.closest('.drawer-backdrop')?.classList.remove('open')));
  document.querySelectorAll('[data-confirm]').forEach(form=>form.addEventListener('submit',e=>{if(!window.confirm(form.dataset.confirm))e.preventDefault()}));
  window.sectenicalToast=(message)=>{
    let stack=document.querySelector('.toast-stack');if(!stack){stack=document.createElement('div');stack.className='toast-stack';document.body.appendChild(stack)}
    const toast=document.createElement('div');toast.className='toast';toast.textContent=message;stack.appendChild(toast);setTimeout(()=>toast.remove(),4000);
  };
  document.querySelectorAll('table th').forEach((th,index)=>{
    th.style.cursor='pointer';
    th.title='Sort column';
    th.addEventListener('click',()=>{
      const table=th.closest('table');const tbody=table.querySelector('tbody');if(!tbody)return;
      const rows=[...tbody.querySelectorAll('tr')].filter(r=>r.querySelectorAll('td').length);
      const direction=th.dataset.sort==='asc'?'desc':'asc';th.dataset.sort=direction;
      rows.sort((a,b)=>{
        const av=(a.children[index]?.textContent||'').trim().toLowerCase();
        const bv=(b.children[index]?.textContent||'').trim().toLowerCase();
        return direction==='asc'?av.localeCompare(bv):bv.localeCompare(av);
      });
      document.querySelectorAll('.table-wrap table').forEach(table=>{
        const tbody=table.querySelector('tbody');
        if(!tbody)return;
        const rows=[...tbody.querySelectorAll('tr')].filter(r=>r.querySelectorAll('td').length);
        if(rows.length<=10)return;
        let page=1;
        const controls=document.createElement('div');
        controls.className='toolbar';
        controls.style.padding='10px 14px';
        const prev=document.createElement('button');prev.className='btn btn-sm';prev.textContent='Previous';
        const next=document.createElement('button');next.className='btn btn-sm';next.textContent='Next';
        const status=document.createElement('span');status.className='designer-status';
        controls.append(prev,status,next);
        table.closest('.panel')?.appendChild(controls);
        function render(){
          const pages=Math.ceil(rows.length/10);
          rows.forEach((r,i)=>r.style.display=(i>=((page-1)*10)&&i<page*10)?'':'none');
          status.textContent='Page '+page+' of '+pages;
          prev.disabled=page===1;next.disabled=page===pages;
        }
        prev.onclick=()=>{if(page>1){page--;render()}};
        next.onclick=()=>{if(page<Math.ceil(rows.length/10)){page++;render()}};
        render();
      });
      rows.forEach(r=>tbody.appendChild(r));
    });
  });
})();
