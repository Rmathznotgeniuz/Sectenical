(async function(){
  const canvas=document.getElementById('designerCanvas');
  if(!canvas)return;
  const lines=document.getElementById('workflowLines');
  const props=document.getElementById('nodeProperties');
  const results=document.getElementById('validationResults');
  const status=document.getElementById('saveStatus');
  const form=document.getElementById('designerForm');
  const csrf=document.getElementById('designerCsrf');
  const saveButton=document.getElementById('saveWorkflow');
  if(canvas.dataset.loadError==='true')return;
  const svgNS='http://www.w3.org/2000/svg';
  const icons={'Start':'circle-play','Tetragon Event Trigger':'radio','Process Execution Analysis':'scan','Process Ancestry Analysis':'git-branch','Process Lifecycle Analysis':'activity','Network Connection Analysis':'network','Privilege Analysis':'shield-check','Detection Rule Evaluation':'scan-search','End':'circle-stop','Execute Process':'terminal','Run Script':'file-code','Conditional Branch':'git-branch','File Operation':'folder','Network Operation':'network','Approval':'badge-check','Security Check':'shield-check','Notification':'bell'};
  const outputs={'End':[],'Conditional Branch':['true','false'],'Approval':['approved','rejected'],'Security Check':['pass','fail']};
  let schema, nodes=[], connections=[], selected=null, selectedConnection=null, pending=null, drag=null, scale=1, dirty=false, submitting=false, issues=[];

  function showMessage(message){
    results.hidden=false;
    results.replaceChildren();
    const text=document.createElement('div');text.textContent=message;results.append(text);
  }
  try{
    const response=await fetch('/workflows/schema',{headers:{'Accept':'application/json'}});
    if(!response.ok)throw new Error('HTTP '+response.status);
    schema=await response.json();
  }catch(error){
    showMessage('Unable to load component schemas. Reload the page before editing: '+error.message);
    if(saveButton)saveButton.disabled=true;
    return;
  }
  function markDirty(){dirty=true;status.textContent='Unsaved changes';}
  form.addEventListener('input',event=>{if(['name','owner','description'].includes(event.target.name))markDirty();});
  function getOutputs(type){return outputs[type]||['next'];}
  function nodeById(id){return nodes.find(n=>n.id===id);}
  function makeId(){
    let id;
    do{id='node-'+Math.random().toString(36).slice(2,12);}while(nodeById(id));
    return id;
  }
  function definition(){return JSON.stringify({nodes,connections});}
  function svg(name){return document.createElementNS(svgNS,name);}
  function button(label,handler){
    const el=document.createElement('button');el.type='button';el.className='btn btn-sm';el.textContent=label;el.addEventListener('click',handler);return el;
  }
  function drawConnections(){
    lines.replaceChildren();
    connections.forEach((connection,index)=>{
      const source=nodeById(connection.source),target=nodeById(connection.target);
      if(!source||!target)return;
      const ports=getOutputs(source.type);
      const portIndex=Math.max(0,ports.indexOf(connection.output||'next'));
      const sx=source.x+180,sy=source.y+(ports.length>1?30+portIndex*30:45);
      const tx=target.x,ty=target.y+45;
      const group=svg('g');group.classList.add('connection-group');
      const line=svg('line');line.setAttribute('x1',sx);line.setAttribute('y1',sy);line.setAttribute('x2',tx);line.setAttribute('y2',ty);
      line.setAttribute('class','workflow-connection'+(selectedConnection===index?' selected':''));
      const hit=svg('line');hit.setAttribute('x1',sx);hit.setAttribute('y1',sy);hit.setAttribute('x2',tx);hit.setAttribute('y2',ty);hit.setAttribute('class','connection-hit');
      const label=svg('text');label.setAttribute('x',(sx+tx)/2);label.setAttribute('y',(sy+ty)/2-5);label.setAttribute('class','connection-label');label.textContent=(connection.output||'next').toUpperCase();
      group.append(line,hit,label);
      group.addEventListener('click',e=>{e.stopPropagation();selectedConnection=index;selected=null;renderSelection();drawConnections();});
      lines.append(group);
    });
  }
  function nodeSummary(node){
    const fields=schema[node.type]||[];
    const field=fields.find(f=>node.config[f.key]&&node.config[f.key].trim());
    return field?field.label+': '+node.config[field.key]:'Not configured';
  }
  function drawNodes(){
    canvas.querySelectorAll('.workflow-node').forEach(el=>el.remove());
    nodes.forEach(node=>{
      const el=document.createElement('div');el.className='workflow-node';el.dataset.id=node.id;
      if(selected===node.id)el.classList.add('selected');
      if(issues.some(issue=>issue.nodeId===node.id))el.classList.add('invalid');
      el.style.left=node.x+'px';el.style.top=node.y+'px';
      if(node.type!=='Start'&&node.type!=='Tetragon Event Trigger'){
        const input=document.createElement('button');input.type='button';input.className='port port-in';input.title='Connect to '+node.label;input.setAttribute('aria-label',input.title);
        input.addEventListener('mouseup',e=>{e.stopPropagation();finishConnection(node.id);});
        input.addEventListener('click',e=>{e.stopPropagation();finishConnection(node.id);});
        el.append(input);
      }
      const title=document.createElement('div');title.className='node-title';
      const icon=document.createElement('i');icon.dataset.lucide=icons[node.type]||'box';title.append(icon,document.createTextNode(node.label||node.type));
      const type=document.createElement('div');type.className='node-type';type.textContent=node.type;
      const summary=document.createElement('div');summary.className='node-summary';summary.textContent=nodeSummary(node);
      el.append(title,type,summary);
      getOutputs(node.type).forEach((output,index,ports)=>{
        const port=document.createElement('button');port.type='button';port.className='port port-out';port.style.top=((ports.length>1?30+index*30:45)-5)+'px';
        port.title='Connect '+output+' output';port.setAttribute('aria-label',port.title);
        port.addEventListener('mousedown',e=>{e.stopPropagation();pending={source:node.id,output};status.textContent='Select a destination input';});
        port.addEventListener('click',e=>{e.stopPropagation();pending={source:node.id,output};status.textContent='Select a destination input';});
        el.append(port);
      });
      el.addEventListener('mousedown',e=>{
        if(e.target.closest('.port'))return;
        selected=node.id;selectedConnection=null;renderSelection();drawNodes();drawConnections();
        drag={id:node.id,startX:e.clientX,startY:e.clientY,x:node.x,y:node.y,moved:false};e.preventDefault();
      });
      canvas.append(el);
    });
    if(window.lucide)window.lucide.createIcons();
  }
  function createsCycle(source,target){
    const seen=new Set(), stack=[target];
    while(stack.length){const id=stack.pop();if(id===source)return true;if(seen.has(id))continue;seen.add(id);connections.filter(c=>c.source===id).forEach(c=>stack.push(c.target));}
    return false;
  }
  function finishConnection(target){
    if(!pending)return;
    const source=pending.source,output=pending.output;pending=null;
    if(source===target||['Start','Tetragon Event Trigger'].includes(nodeById(target)?.type)||connections.some(c=>c.source===source&&(c.output||'next')===output)||createsCycle(source,target)){
      showMessage('Connection rejected: outputs must be unused, must not target Start, and must not create a cycle.');
      status.textContent=dirty?'Unsaved changes':'';return;
    }
    connections.push({source,target,output});markDirty();drawConnections();
  }
  function fieldError(id,key){
    return issues.filter(issue=>issue.nodeId===id&&issue.field===key).map(issue=>issue.message).join(' ');
  }
  function renderSelection(){
    props.replaceChildren();
    const heading=document.createElement('h3');heading.textContent=selectedConnection!==null?'Connection':'Node properties';props.append(heading);
    if(selectedConnection!==null){
      const c=connections[selectedConnection];
      const info=document.createElement('p');info.className='designer-status';info.textContent=(nodeById(c.source)?.label||c.source)+' → '+(nodeById(c.target)?.label||c.target)+' ('+(c.output||'next')+')';props.append(info);
      props.append(button('Delete connection',()=>{connections.splice(selectedConnection,1);selectedConnection=null;markDirty();drawConnections();renderSelection();}));
      return;
    }
    const node=nodeById(selected);
    if(!node){const info=document.createElement('div');info.className='designer-status';info.textContent='Select a node or connection to edit it.';props.append(info);return;}
    function addField(key,label,kind,value,options,required){
      const wrapper=document.createElement('div');
      const inputId='prop-'+key;
      const labelEl=document.createElement('label');labelEl.htmlFor=inputId;labelEl.textContent=label+(required?' *':'');wrapper.append(labelEl);
      const input=document.createElement(kind==='textarea'?'textarea':kind==='select'?'select':'input');input.id=inputId;input.dataset.field=key;
      if(kind==='number'){input.type='number';input.min='1';input.step='1';}
      if(kind==='select'){
        const empty=document.createElement('option');empty.value='';empty.textContent='Select…';input.append(empty);
        options.forEach(option=>{const el=document.createElement('option');el.value=option;el.textContent=option;input.append(el);});
      }
      input.value=value||'';
      const error=document.createElement('div');error.className='field-error';error.textContent=fieldError(node.id,key);
      if(error.textContent)input.setAttribute('aria-invalid','true');
      input.addEventListener('input',()=>{
        if(key==='label')node.label=input.value;else node.config[key]=input.value;
        error.textContent='';input.removeAttribute('aria-invalid');markDirty();drawNodes();drawConnections();
      });
      wrapper.append(input,error);props.append(wrapper);
    }
    addField('label','Name','text',node.label,[],true);
    const type=document.createElement('div');type.className='designer-status';type.textContent='Type: '+node.type+' · '+(['Tetragon Event Trigger','Process Execution Analysis','Process Ancestry Analysis','Process Lifecycle Analysis','Network Connection Analysis','Privilege Analysis','Detection Rule Evaluation','Conditional Branch','End'].includes(node.type)?'Supported for limited manual telemetry evaluation':'No execution handler');props.append(type);
    (schema[node.type]||[]).forEach(field=>addField(field.key,field.label,field.kind,node.config[field.key],field.options,field.required));
    const ports=getOutputs(node.type);
    if(ports.length>1){const help=document.createElement('p');help.className='designer-status';help.textContent='Outputs, top to bottom: '+ports.join(', ')+'. Drag or click an output, then select an input.';props.append(help);}
    props.append(button('Delete node',deleteNode));
  }
  function deleteNode(){
    if(!selected)return;
    nodes=nodes.filter(n=>n.id!==selected);
    connections=connections.filter(c=>c.source!==selected&&c.target!==selected);
    selected=null;markDirty();drawNodes();drawConnections();renderSelection();
  }
  function addNode(type,x,y){
    if(!schema[type]){showMessage('Unknown component type.');return;}
    const node={id:makeId(),type,label:type,x:Math.max(0,Math.min(1420,Math.round(x))),y:Math.max(0,Math.min(810,Math.round(y))),config:{}};
    nodes.push(node);selected=node.id;selectedConnection=null;markDirty();drawNodes();drawConnections();renderSelection();
  }
  document.addEventListener('mousemove',e=>{
    if(!drag)return;
    const node=nodeById(drag.id);
    const x=Math.max(0,Math.min(1420,Math.round(drag.x+(e.clientX-drag.startX)/scale)));
    const y=Math.max(0,Math.min(810,Math.round(drag.y+(e.clientY-drag.startY)/scale)));
    if(x!==node.x||y!==node.y){node.x=x;node.y=y;drag.moved=true;markDirty();drawNodes();drawConnections();}
  });
  document.addEventListener('mouseup',()=>{drag=null;});
  document.querySelectorAll('.palette-item').forEach(item=>{
    item.addEventListener('dragstart',e=>e.dataTransfer.setData('text/plain',item.dataset.type));
    item.addEventListener('dblclick',()=>addNode(item.dataset.type,120+nodes.length*24,120+nodes.length*18));
  });
  canvas.addEventListener('dragover',e=>e.preventDefault());
  canvas.addEventListener('drop',e=>{e.preventDefault();const rect=canvas.getBoundingClientRect();addNode(e.dataTransfer.getData('text/plain'),(e.clientX-rect.left)/scale,(e.clientY-rect.top)/scale);});
  function setScale(value){scale=Math.max(.3,Math.min(1.5,value));canvas.style.transform='scale('+scale+')';}
  document.getElementById('zoomIn').onclick=()=>setScale(scale+.1);
  document.getElementById('zoomOut').onclick=()=>setScale(scale-.1);
  document.getElementById('fitCanvas').onclick=()=>{
    const wrap=canvas.parentElement;
    const width=Math.max(400,...nodes.map(n=>n.x+220)),height=Math.max(250,...nodes.map(n=>n.y+130));
    setScale(Math.min(wrap.clientWidth/width,wrap.clientHeight/height,1));
    wrap.scrollTo({left:0,top:0});
  };
  document.getElementById('deleteSelected').onclick=()=>{
    if(selectedConnection!==null){connections.splice(selectedConnection,1);selectedConnection=null;markDirty();drawConnections();renderSelection();}
    else deleteNode();
  };
  function showIssues(found){
    issues=found;results.hidden=false;results.replaceChildren();
    const title=document.createElement('strong');title.textContent=found.length?'Validation issues':'Definition passes structural validation. Only supported read-only analyses are executable.';results.append(title);
    if(found.length){
      const list=document.createElement('ul');
      found.forEach(issue=>{
        const item=document.createElement('li');
        if(issue.nodeId&&nodeById(issue.nodeId)){
          const link=document.createElement('button');link.type='button';link.className='validation-link';link.textContent=nodeById(issue.nodeId).label+': '+issue.message;
          link.onclick=()=>{selected=issue.nodeId;selectedConnection=null;drawNodes();drawConnections();renderSelection();canvas.querySelectorAll('.workflow-node').forEach(el=>{if(el.dataset.id===selected)el.scrollIntoView({block:'nearest',inline:'nearest'});});};
          item.append(link);
        }else item.textContent=issue.message;
        list.append(item);
      });results.append(list);
    }
    drawNodes();renderSelection();
  }
  async function validate(complete){
    const body=new URLSearchParams();body.set('definitionJson',definition());body.set('complete',String(complete));body.set(csrf.name,csrf.value);
    const response=await fetch('/workflows/validate',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body});
    if(!response.ok)throw new Error('Validation request failed (HTTP '+response.status+').');
    return response.json();
  }
  document.getElementById('validateWorkflow').onclick=async()=>{
    try{showIssues(await validate(true));}catch(error){showMessage(error.message);}
  };
  if(saveButton)saveButton.onclick=async()=>{
    if(!form.reportValidity())return;
    saveButton.disabled=true;
    try{
      const found=await validate(false);
      if(found.length){showIssues(found);return;}
      document.getElementById('definitionJson').value=definition();submitting=true;form.requestSubmit();
    }catch(error){showMessage(error.message);}
    finally{saveButton.disabled=false;}
  };
  window.addEventListener('beforeunload',event=>{if(dirty&&!submitting){event.preventDefault();event.returnValue='';}});
  const existing=canvas.dataset.definition;
  if(existing&&existing.trim()){
    try{
      const data=JSON.parse(existing);
      if(!Array.isArray(data.nodes)||!Array.isArray(data.connections))throw new Error('Missing graph arrays');
      if(Object.keys(data).some(key=>!['nodes','connections'].includes(key)))throw new Error('Unsupported graph fields');
      const ids=new Set();
      nodes=data.nodes.map(n=>{
        if(!n||!schema[n.type]||typeof n.id!=='string'||ids.has(n.id)||typeof n.x!=='number'||typeof n.y!=='number'||(n.label!==undefined&&typeof n.label!=='string')||Object.keys(n).some(key=>!['id','type','label','x','y','config'].includes(key))||(n.config!==undefined&&(!n.config||typeof n.config!=='object'||Array.isArray(n.config))))throw new Error('Unsupported node');
        ids.add(n.id);
        const fields=new Set(schema[n.type].map(f=>f.key));
        if(Object.entries(n.config||{}).some(([key,value])=>!fields.has(key)||typeof value!=='string'))throw new Error('Unsupported configuration');
        return {id:n.id,type:n.type,label:n.label??n.type,x:n.x,y:n.y,config:n.config??{}};
      });
      connections=data.connections.map(c=>{
        if(!c||typeof c.source!=='string'||typeof c.target!=='string'||!ids.has(c.source)||!ids.has(c.target)||(c.output!==undefined&&typeof c.output!=='string')||Object.keys(c).some(key=>!['source','target','output'].includes(key)))throw new Error('Unsupported connection');
        return {source:c.source,target:c.target,output:c.output||'next'};
      });
    }catch(error){
      showMessage('The saved definition could not be loaded safely. Saving is disabled to protect existing data.');
      if(saveButton)saveButton.disabled=true;
      return;
    }
  }else if(canvas.dataset.existing==='true'){
    showMessage('This workflow has no saved visual definition. Saving a new definition will replace its current baseline and require approval.');
  }else{
    nodes.push({id:makeId(),type:'Start',label:'Start',x:80,y:120,config:{}});
    status.textContent='New draft';
  }
  drawNodes();drawConnections();renderSelection();
})();
