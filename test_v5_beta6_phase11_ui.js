'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const source=fs.readFileSync('index.html','utf8');
for(const [,script] of source.matchAll(/<script(?:\s[^>]*)?>(.*?)<\/script>/gs))new vm.Script(script);
const start=source.indexOf('function showDialog('),end=source.indexOf('async function submitReset(',start);
assert.ok(start>=0&&end>start);
const resetEnd=source.indexOf('\n',end);
const fdStart=source.indexOf('function fd(e)'),fdEnd=source.indexOf('function submitAuth(',fdStart);
assert.ok(fdStart>=0&&fdEnd>fdStart);
const ctx=vm.createContext({state:{user:null,role:'member'},online:true,previewMode:()=>false,requireUser:()=>true,esc:s=>String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'),api:async()=>({emailAvailable:true,emailTestOnly:true,email:'test@example.test',mfaAvailable:false,mfaEnabled:false,recoveryCodes:0,sessions:2,emailRecoveryAllowed:true}),toast:m=>{ctx.message=m},FormData:class{constructor(form){return form.entries}},console});
vm.runInContext(source.slice(start,resetEnd)+'\n'+source.slice(fdStart,fdEnd),ctx);
ctx.showDialog=(title,body)=>{ctx.title=title;ctx.body=body};
const run=code=>vm.runInContext(code,ctx);
const input=(name)=>{const tag=ctx.body.match(new RegExp('<input[^>]*\\bname="'+name+'"[^>]*>'));assert.ok(tag,'missing input '+name);return tag[0]};
(async()=>{
  run('authDialog(false)');
  assert.match(input('name'),/autocomplete="username"/);
  assert.match(input('password'),/autocomplete="current-password"/);
  assert.match(input('factor'),/autocomplete="one-time-code"/);
  assert.match(input('factor'),/\bdisabled\b/);
  assert.match(ctx.body,/<details ontoggle="toggleLoginFactor\(this\)">/);
  const factor={disabled:true,value:''};ctx.toggleLoginFactor({open:true,querySelector:()=>factor});assert.equal(factor.disabled,false);
  factor.value='fixture';ctx.toggleLoginFactor({open:false,querySelector:()=>factor});assert.equal(factor.disabled,true);assert.equal(factor.value,'');
  const challenge={disabled:true,value:'stale',required:false,focus(){this.focused=true}};
  const details={open:false,querySelector:()=>challenge};
  const dialog={open:true,querySelector:()=>details};
  assert.equal(ctx.revealLoginFactor({code:'incorrect_password'},dialog),false);
  assert.equal(challenge.disabled,true);
  assert.equal(ctx.revealLoginFactor({code:'mfa_required'},dialog),true);
  assert.equal(details.open,true);assert.equal(challenge.disabled,false);assert.equal(challenge.required,true);assert.equal(challenge.value,'');assert.equal(challenge.focused,true);
  ctx.toggleLoginFactor({...details,open:false});assert.equal(challenge.required,false);assert.equal(challenge.disabled,true);
  run('authDialog(true)');assert.match(input('password'),/autocomplete="new-password"/);assert.doesNotMatch(ctx.body,/name="factor"/);
  ctx.state.user='fixture';run('authDialog()');
  for(const title of ['Profile and preferences','Account security','Privacy and data','Sign out all devices','Sign out'])assert.ok(ctx.body.includes(title));
  assert.match(ctx.body,/class="account-centre"/);
  await run('securityDialog()');assert.match(ctx.body,/Email verification/);assert.match(ctx.body,/Authenticator: Not available/);assert.doesNotMatch(ctx.body,/Set up authenticator/);
  await run("securityForm('verify_start')");assert.match(input('email'),/type="email" autocomplete="email"/);assert.match(input('username'),/autocomplete="username"[^>]*readonly/);assert.match(input('current'),/autocomplete="current-password"/);assert.doesNotMatch(ctx.body,/name="factor"/);assert.match(ctx.body,/Send verification code/);
  await run("securityForm('verify_finish')");assert.match(input('code'),/autocomplete="one-time-code"[^>]*maxlength="43"/);assert.doesNotMatch(ctx.body,/name="factor"/);assert.match(ctx.body,/Request another code/);
  await run('passwordDialog()');assert.match(input('new_password'),/autocomplete="new-password"/);assert.match(input('confirm'),/autocomplete="new-password"/);assert.doesNotMatch(ctx.body,/name="factor"/);
  await run("privacyForm('delete')");assert.match(input('current'),/autocomplete="current-password"/);assert.match(input('confirm'),/autocomplete="off"/);assert.doesNotMatch(ctx.body,/name="factor"/);
  const data=ctx.fd({preventDefault(){},target:{entries:[['username','fixture'],['current','synthetic'],['email','test@example.test']],querySelector:()=>true}});assert.equal(data.username,undefined);assert.equal(data.current,'synthetic');assert.equal(data.email,'test@example.test');
  ctx.api=async()=>({emailAvailable:true,emailTestOnly:true,mfaAvailable:true,mfaEnabled:true,recoveryCodes:4,sessions:1,emailRecoveryAllowed:false});
  await run("securityForm('verify_start')");assert.match(input('factor'),/autocomplete="one-time-code"[^>]*required/);
  await run('passwordDialog()');assert.match(input('factor'),/required/);
  await run("privacyForm('export')");assert.match(input('factor'),/required/);
  await run('securityDialog()');assert.match(ctx.body,/is not available for privileged or MFA-protected accounts/);assert.match(ctx.body,/Replace recovery codes/);
  const available={emailAvailable:true,emailTestOnly:true,mfaAvailable:true,mfaEnabled:false,mfaEnrollmentAllowed:true,recoveryCodes:0,sessions:1,emailRecoveryAllowed:true};
  ctx.api=async()=>available;await run('securityDialog()');assert.match(ctx.body,/Set up authenticator/);
  ctx.api=async()=>({...available,mfaEnabled:true,mfaRequired:true,emailRecoveryAllowed:false});
  await run('securityDialog()');assert.match(ctx.body,/Authenticator protection is mandatory/);assert.doesNotMatch(ctx.body,/Disable authenticator/);
  assert.equal(await run("securityForm('mfa_disable')"),false);
  console.log('Beta 8 policy-aware MFA and login challenge rendering passed.');
  await run("securityForm('mfa_finish')");assert.match(input('code'),/maxlength="6"/);assert.doesNotMatch(ctx.body,/name="factor"/);
  ctx.state.user=null;run('resetDialog(false)');assert.match(input('name'),/autocomplete="username"/);assert.doesNotMatch(ctx.body,/name="new_password"/);
  run('resetDialog(true)');assert.match(input('code'),/autocomplete="one-time-code"/);assert.match(input('new_password'),/autocomplete="new-password"/);assert.match(input('confirm'),/autocomplete="new-password"/);
  ctx.state.user='fixture';ctx.api=async()=>{throw Error('offline')};ctx.body='unchanged';await run("securityForm('verify_start')");assert.equal(ctx.body,'unchanged');assert.equal(ctx.message,'offline');
  assert.match(source,/#dialog\.account-dialog/);assert.match(source,/\.account-form input\{width:100%/);assert.match(source,/class="account-feedback" role="status"/);
  const privacyFixture={profileVisible:true,selfServiceDeletionAvailable:false,requests:[],retention:{sessionDays:7,sentimentDays:30}};
  ctx.api=async()=>privacyFixture;
  await run('privacyDialog()');
  assert.match(ctx.body,/class="account-page privacy-centre"/);
  for(const label of ['Your personal data','Profile visibility','Device storage','Data retention','Your privacy requests','Account erasure'])assert.ok(ctx.body.includes(label),label);
  for(const action of ["privacyForm('export')","privacyForm('request_access')","privacyForm('request_erasure')","privacyForm('profile_visibility',false)",'chooseStorage(false)'])assert.ok(ctx.body.includes(action),action);
  assert.match(ctx.body,/No recorded requests/);assert.match(ctx.body,/requires operator review/);assert.doesNotMatch(ctx.body,/Delete my account/);
  assert.match(ctx.body,/Session lifetime<\/dt><dd>7 days/);assert.match(ctx.body,/Sentiment inputs<\/dt><dd>30 days/);
  assert.match(ctx.body,/Existing posts and comments remain visible/);assert.match(ctx.body,/Device-only preferences are not included/);
  assert.match(ctx.body,/Back to your account/);assert.match(ctx.body,/\/policies#privacy/);
  ctx.api=async()=>({...privacyFixture,profileVisible:false,selfServiceDeletionAvailable:true,requests:[{kind:'request_access',id:'<script>fixture</script>',created:0},{kind:'request_erasure',id:'fixture-2',created:1}]});
  await run('privacyDialog()');
  assert.match(ctx.body,/Show analyst profile/);assert.match(ctx.body,/privacyForm\('profile_visibility',true\)/);assert.match(ctx.body,/Delete my account/);assert.match(ctx.body,/Immediate account deletion is available/);
  assert.match(ctx.body,/Full access review/);assert.match(ctx.body,/Account erasure/);assert.match(ctx.body,/&lt;script&gt;fixture&lt;\/script&gt;/);assert.doesNotMatch(ctx.body,/<script>fixture<\/script>/);
  ctx.api=async()=>{throw Error('offline')};ctx.body='unchanged';await run('privacyDialog()');assert.equal(ctx.body,'unchanged');assert.equal(ctx.message,'offline');
  assert.match(source,/\.privacy-sections\{display:grid/);
  console.log('Phase 1.2 privacy centre rendering and conditional-action regression passed.');
  // Exercise the actual responsive-header functions with a minimal DOM model.
  const navStart=source.indexOf('function toggleMenu('),navEnd=source.indexOf('\n',source.indexOf('function bindMobileHeader(',navStart));
  assert.ok(navStart>=0&&navEnd>navStart);
  class Element {
    constructor(id){this.id=id;this.children=[];this.parentElement=null;this.attrs={};this.classes=new Set();this.classList={contains:c=>this.classes.has(c),toggle:(c,v)=>{if(v)this.classes.add(c);else this.classes.delete(c)}}}
    append(n){this.insertBefore(n,null)}
    insertBefore(n,before){if(n.parentElement)n.parentElement.children.splice(n.parentElement.children.indexOf(n),1);const i=before===null?this.children.length:this.children.indexOf(before);assert.ok(i>=0);this.children.splice(i,0,n);n.parentElement=this}
    querySelector(selector){return this.children.find(n=>n.id===selector)||null}
    contains(n){return n===this||this.children.some(c=>c.contains(n))}
    setAttribute(k,v){this.attrs[k]=v}
    focus(){doc.activeElement=this}
  }
  const nodes=Object.fromEntries(['sidebar','.brand-row','.sidebar-footer','.topbar','.top-right','.primary','status','authBtn','menuToggle','nav','searchWrap','search'].map(id=>[id,new Element(id)]));
  const n=id=>nodes[id];
  n('sidebar').append(n('.brand-row'));n('.brand-row').append(n('menuToggle'));n('sidebar').append(n('nav'));n('sidebar').append(n('.sidebar-footer'));
  n('.topbar').append(n('searchWrap'));n('searchWrap').append(n('search'));n('.topbar').append(n('.top-right'));n('.top-right').append(n('status'));n('.top-right').append(n('authBtn'));n('.top-right').append(n('.primary'));
  const doc={activeElement:null,querySelector:n};let change;const media={matches:true,addEventListener:(type,fn)=>{assert.equal(type,'change');change=fn}};
  const headerCtx=vm.createContext({$:n,document:doc,matchMedia:q=>{assert.equal(q,'(max-width:720px)');return media}});
  vm.runInContext(source.slice(navStart,navEnd),headerCtx);
  headerCtx.bindMobileHeader();
  assert.equal(n('authBtn').parentElement,n('.brand-row'));assert.equal(n('menuToggle').parentElement,n('.top-right'));assert.equal(n('nav').parentElement,n('.topbar'));
  assert.deepEqual(n('.topbar').children.map(x=>x.id),['.top-right','searchWrap','nav']);
  assert.deepEqual(n('.top-right').children.map(x=>x.id),['status','menuToggle','.primary']);
  assert.equal(n('menuToggle').attrs['aria-expanded'],'false');headerCtx.toggleMenu(true);assert.equal(n('nav').classes.has('mobile-nav-open'),true);assert.equal(n('menuToggle').attrs['aria-expanded'],'true');
  n('authBtn').focus();change({matches:false});assert.equal(n('authBtn').parentElement,n('.top-right'));assert.equal(n('menuToggle').parentElement,n('.brand-row'));assert.equal(n('nav').parentElement,n('sidebar'));assert.equal(n('nav').classes.has('mobile-nav-open'),false);assert.equal(doc.activeElement,n('authBtn'));
  assert.deepEqual(n('.topbar').children.map(x=>x.id),['searchWrap','.top-right']);
  change({matches:true});change({matches:true});assert.equal(n('.brand-row').children.filter(x=>x.id==='authBtn').length,1);assert.equal(n('.topbar').children.filter(x=>x.id==='nav').length,1);
  assert.match(source,/\.search #search:focus,\.search #search:focus-visible\{outline:none!important;box-shadow:none\}/);
  assert.match(source,/\.search:focus-within\{outline:2px solid var\(--accent\);outline-offset:2px\}/);
  assert.match(source,/\.topbar #nav\.mobile-nav-open\{display:grid\}/);
  assert.match(source,/\.brand-row #authBtn\{[^}]*text-overflow:ellipsis/);
  console.log('Phase 1.3 mobile header reparenting, navigation state and search focus styling regression passed.');
  const searchStart=source.indexOf("let searchReturnPage="),searchEnd=source.indexOf("function match(item)",searchStart);
  assert.ok(searchStart>=0&&searchEnd>searchStart);
  const inputNode={value:'',focus(){}},heading={focus(){this.focused=true}};
  const searchCtx=vm.createContext({
    state:{prefs:{regions:['China'],topics:['Trade']},posts:[{title:'UK inflation discussion',body:'Consumer prices',author:'fixture',region:'United Kingdom',topic:'Inflation',comments:[{body:'Wage growth',author:'member'}]}]},
    regions:['United Kingdom','China','United States'],navigation:[['home','Overview'],['data','Explore economies'],['news','Economic feed']],
    newsItems:[{title:'UK CPI inflation',summary:'December prices',region:'United Kingdom',topics:['Inflation'],source:'ONS',url:'https://example.test/1'}],
    archiveItems:[{title:'UK CPI inflation',topics:['Inflation'],url:'https://example.test/1'},{title:'Historic UK CPI',topics:['Inflation'],url:'https://example.test/2'}],
    questions:[{title:'Will UK CPI fall?',rule:'Inflation below two percent',region:'United Kingdom',topic:'Inflation'}],
    page:'home',query:'',online:false,archiveStatus:'Fixture archive',dataRegion:'China',exploreMode:'production',clearTimeout:()=>{},globalSearchTimer:0,
    esc:ctx.esc,uniqueNews:items=>[...new Map(items.map(x=>[x.url,x])).values()],story:x=>'<p>'+x.title+'</p>',post:x=>'<p>'+x.title+'</p>',question:x=>'<p>'+x.title+'</p>',
    $:id=>id==='search'?inputNode:heading,render:()=>{},toggleMenu:()=>{},navigate:p=>{searchCtx.page=p;searchCtx.query='';inputNode.value=''},loadArchive:async()=>{searchCtx.loads=(searchCtx.loads||0)+1}
  });
  vm.runInContext(source.slice(searchStart,searchEnd),searchCtx);
  const runSearch=code=>vm.runInContext(code,searchCtx);
  let found=runSearch("searchIndexResults('  uk   CPI ')");assert.equal(found.news.length,1);assert.equal(found.archive.length,1);assert.equal(found.forecasts.length,1);
  assert.equal(runSearch("searchIndexResults('UK').economies[0]"),'United Kingdom');
  assert.equal(runSearch("searchIndexResults('USA').economies[0]"),'United States');
  assert.equal(runSearch("searchIndexResults('ONS').news.length"),1);
  assert.equal(runSearch("searchIndexResults('wage growth').discussions.length"),1);
  assert.equal(runSearch("searchIndexResults('explore economies').sections[0][0]"),'data');
  assert.equal(runSearch("searchIndexResults('UK inflation').discussions.length"),1);
  assert.equal(runSearch("searchIndexResults('UK CPI').archive.some(x=>x.url==='https://example.test/1')"),false);
  assert.equal(runSearch("Object.values(searchIndexResults('   ')).flat().length"),0);
  assert.equal(runSearch("Object.values(searchIndexResults('zzzxxyy')).flat().length"),0);
  runSearch("updateGlobalSearch(' UK CPI ')");assert.equal(searchCtx.page,'search');assert.equal(searchCtx.query,'UK CPI');
  assert.match(runSearch('globalSearchPage()'),/3 matching results/);assert.match(runSearch('globalSearchPage()'),/Latest news/);assert.match(runSearch('globalSearchPage()'),/News archive/);assert.match(runSearch('globalSearchPage()'),/Forecasts/);
  runSearch("updateGlobalSearch('zzzxxyy')");assert.match(runSearch('globalSearchPage()'),/No matching results/);
  runSearch("updateGlobalSearch('growth & trade')");assert.match(runSearch('globalSearchPage()'),/growth &amp; trade/);
  runSearch("clearGlobalSearch()");assert.equal(searchCtx.page,'home');assert.equal(searchCtx.query,'');
  searchCtx.page='data';runSearch("updateGlobalSearch('China')");runSearch("updateGlobalSearch(' ')");assert.equal(searchCtx.page,'data');
  runSearch("searchEconomy(0)");assert.equal(searchCtx.dataRegion,'United Kingdom');assert.equal(searchCtx.exploreMode,'indicators');assert.equal(searchCtx.page,'data');
  inputNode.value='UK';searchCtx.submitGlobalSearch({preventDefault(){}});assert.equal(heading.focused,true);
  runSearch('clearGlobalSearch()');searchCtx.online=true;runSearch("updateGlobalSearch('UK')");runSearch("updateGlobalSearch('UK CPI')");assert.equal(searchCtx.loads,2);await Promise.resolve();await Promise.resolve();
  assert.match(source,/<form class="search" role="search"/);assert.match(source,/search:globalSearchPage/);assert.match(source,/compositionend/);
  console.log('Phase 1.4 cross-section search regression passed.');
  const archiveStart=source.indexOf('let archiveOffset='),archiveEnd=source.indexOf('function archivePage()',archiveStart);
  assert.ok(archiveStart>=0&&archiveEnd>archiveStart);
  const pending=[];const archiveCtx=vm.createContext({page:'archive',online:true,query:'',archiveSearch:'crisis',region:'United States',topic:'Growth',archiveSource:'Federal Reserve',archiveFrom:'2008-01-01',archiveTo:'2008-12-31',archiveStatus:'Fixture',archiveItems:[],archiveSeed:[],seedNews:[],newsItems:[],searchArchiveLoading:false,searchArchiveResultQuery:'',searchArchiveResults:[],searchArchiveTotal:null,searchArchiveError:false,URLSearchParams,render(){},api:path=>new Promise((resolve,reject)=>pending.push({path,resolve,reject})),uniqueNews:items=>items,navigate:p=>{archiveCtx.page=p}});
  vm.runInContext(source.slice(archiveStart,archiveEnd),archiveCtx);
  const runArchive=code=>vm.runInContext(code,archiveCtx);
  const first=runArchive('loadArchive()');const params=new URLSearchParams(pending[0].path.split('?')[1]);
  assert.equal(params.get('limit'),'30');assert.equal(params.get('q'),'crisis');assert.equal(params.get('region'),'United States');assert.equal(params.get('topic'),'Growth');assert.equal(params.get('source'),'Federal Reserve');assert.equal(params.get('from'),'2008-01-01');assert.equal(params.get('to'),'2008-12-31');
  pending[0].resolve({items:[{title:'Old page'}],total:61,nextOffset:30});await first;
  assert.equal(runArchive('archivePageData.total'),61);assert.equal(runArchive('archiveBusy'),false);
  runArchive('changeArchivePage(30)');assert.equal(new URLSearchParams(pending[1].path.split('?')[1]).get('offset'),'30');
  archiveCtx.page='search';archiveCtx.query='inflation';const second=runArchive('loadArchive()');
  const gp=new URLSearchParams(pending[2].path.split('?')[1]);assert.equal(gp.get('limit'),'100');assert.equal(gp.get('q'),'inflation');assert.equal(gp.has('region'),false);assert.equal(gp.has('source'),false);
  archiveCtx.query='GDP';const third=runArchive('loadArchive()');
  pending[3].resolve({items:[{title:'GDP result'}],total:201});await third;
  pending[2].resolve({items:[{title:'Stale inflation result'}],total:99});await second;
  pending[1].resolve({items:[{title:'Stale archive page'}],total:61});await Promise.resolve();
  assert.equal(archiveCtx.searchArchiveResultQuery,'GDP');assert.equal(archiveCtx.searchArchiveResults[0].title,'GDP result');assert.equal(archiveCtx.searchArchiveTotal,201);
  archiveCtx.query='trade';const fourth=runArchive('loadArchive()');pending[4].reject(Error('Fixture offline'));await fourth;assert.equal(archiveCtx.searchArchiveError,true);assert.equal(archiveCtx.searchArchiveLoading,false);
  assert.match(source,/function applyArchiveFilters\(\)/);assert.match(source,/function openArchiveMatches\(\)/);
  console.log('Beta.7 archive API parameter, pagination and stale-response regression passed.');
  const forumCtx=vm.createContext({state:{prefs:{regions:['China'],topics:['Trade']},posts:[{title:'Fixture UK discussion',region:'United Kingdom',topic:'Inflation'},{title:'Fixture China discussion',region:'China',topic:'Trade'}]},page:'forum',forumFeed:false,myFeed:true,region:'All regions',topic:'All topics',query:'',regions:['United Kingdom','China'],topics:['Inflation','Trade'],online:false,esc:ctx.esc,head:()=>'',options:()=>'',post:p=>'<p>'+p.title+'</p>',render(){},$:()=>({value:''})});
  for(const name of ['match','resetForumFilters','forumFilters','forum','publisherProgress']){
    const start=source.indexOf('function '+name+'(');
    assert.ok(start>=0);
    vm.runInContext(source.slice(start,source.indexOf('\n',start)),forumCtx);
  }
  const runForum=code=>vm.runInContext(code,forumCtx);
  assert.match(runForum('forum()'),/Showing 2 of 2 available discussions/);
  assert.match(runForum('forum()'),/Fixture UK discussion/);
  runForum('forumFeed=true');
  assert.match(runForum('forum()'),/Showing 1 of 2 available discussions/);
  assert.doesNotMatch(runForum('forum()'),/Fixture UK discussion/);
  runForum('resetForumFilters()');
  assert.match(runForum('forum()'),/Fixture UK discussion/);
  assert.equal(forumCtx.myFeed,true);
  assert.match(runForum("publisherProgress({publishers:[{publisher:'ONS',stored:100,completedYears:0,status:'checkpoint saved',periods:[{year:2008,month:1,offset:100}]}]})"),/100 stored publications/);
  assert.match(runForum("publisherProgress({publishers:[{publisher:'<script>fixture</script>',status:'review required'}]})"),/&lt;script&gt;fixture&lt;\/script&gt;/);
  assert.equal(runForum("publisherProgress({historicalUnavailable:true})"),'');
  const coverageHTML=runForum("publisherProgress({publishers:[{publisher:'Federal Reserve',stored:233,completedYears:1,status:'period complete',yearCounts:[{year:2008,stored:233,earliest:'2008-01-02',latest:'2008-12-30'}],unprocessedTargetYears:[2006,2007,2009],emptySourceMonths:[{year:2008,month:1}]}]})");
  assert.match(coverageHTML,/233 records/);
  assert.match(coverageHTML,/2008-01-02 to 2008-12-30/);
  assert.match(coverageHTML,/2006, 2007, 2009/);
  assert.match(coverageHTML,/Zero API results do not mean no publications were issued/);
  console.log('Phase 2.3 publisher coverage regression passed.');
  console.log('Phase 2.1 forum opt-in and publisher progress regression passed.');

  console.log('Phase 1.1 account form and autofill semantics regression passed (mocked DOM and server; not a real password manager test).');
})().catch(err=>{console.error(err);process.exitCode=1});
