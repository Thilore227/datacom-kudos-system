"use strict";
const $ = id => document.getElementById(id);
let session = null;
const cursors = {feed:null, "admin-feed":null, audit:null};
const el = (tag, cls, content) => {const node=document.createElement(tag);if(cls)node.className=cls;if(content!==undefined)node.textContent=content;return node;};
function status(message, error=false){$("status").textContent=message;$("status").classList.toggle("error",error);}
function signedOut(){session=null;$("dashboard").hidden=true;$("identity").hidden=true;$("login-panel").hidden=false;for(const id of Object.keys(cursors))$(id).replaceChildren();$("message").value="";$("counter").textContent="0 / 500 characters";}
async function api(path, method="GET", body){
 const headers={};if(body!==undefined)headers["Content-Type"]="application/json";
 if(session&&method!=="GET")headers["X-CSRF-Token"]=session.csrf_token;
 let response;try{response=await fetch(path,{method,headers,credentials:"same-origin",body:body===undefined?undefined:JSON.stringify(body)});}catch{throw new Error("Connection unavailable. Check your connection and retry.");}
 const data=await response.json();
 if(!response.ok){if(response.status===401&&path!=="/api/login")signedOut();throw new Error(data.error?.message||"Request failed. Please retry.");}
 return data;
}
function date(value){return new Date(value*1000).toLocaleString();}
function card(item, admin=false){
 const node=el("article","card"), top=el("div","card-top"), meta=el("div","card-meta");
 top.append(el("span","avatar",item.sender.slice(0,1).toUpperCase()));
 meta.append(el("p","people",`${item.sender} appreciated ${item.recipient}`),el("span","time",date(item.created_at)));top.append(meta);
 node.append(top,el("p","message",item.message));
 if(admin){
  node.append(el("span",item.is_visible?"tag":"tag hidden-tag",item.is_visible?"Visible to team":"Hidden from team"));
  if(item.reason_for_moderation)node.append(el("p","hint",`Last reason: ${item.reason_for_moderation}`));
  const form=el("form","moderate-form"), label=el("label","","Reason for moderation"), reason=el("input");
  reason.id=`reason-${item.id}`;label.htmlFor=reason.id;reason.required=true;reason.maxLength=300;
  const buttons=el("div","actions");
  for(const [action,title] of [[item.is_visible?"hide":"restore",item.is_visible?"Hide message":"Restore message"],["delete","Delete permanently"]]){
   const button=el("button",action==="delete"?"danger":"quiet",title);button.type="submit";button.dataset.action=action;buttons.append(button);
  }
  form.append(label,reason,buttons);form.addEventListener("submit",async event=>{
   event.preventDefault();const action=event.submitter?.dataset.action;if(!action)return;
   if(action==="delete"&&!window.confirm("Permanently delete this kudos? The audit record will remain."))return;
   const controls=[...form.querySelectorAll("button")];controls.forEach(b=>b.disabled=true);
   try{await api(`/api/admin/kudos/${item.id}`,action==="delete"?"DELETE":"PATCH",action==="delete"?{reason:reason.value}:{action,reason:reason.value});status("Moderation saved.");await Promise.all([load("feed"),load("admin-feed"),load("audit")]);}
   catch(error){status(error.message,true);}finally{controls.forEach(b=>b.disabled=false);}
  });node.append(form);
 }
 return node;
}
const views={feed:["/api/kudos","more"],"admin-feed":["/api/admin/kudos","admin-more"],audit:["/api/admin/audit","audit-more"]};
const busy=new Set();
async function load(id, append=false){
 if(busy.has(id))return;busy.add(id);
 const [path,buttonId]=views[id],button=$(buttonId);button.disabled=true;
 const target=$(id);if(!append)target.replaceChildren(el("p","empty","Loading…"));
 try{
  const page=await api(path+(append&&cursors[id]?`?before=${cursors[id]}`:""));
  if(!session)return;
  if(!append)target.replaceChildren();
  if(!page.items.length&&!append)target.append(el("p","empty",id==="feed"?"No kudos yet. Be the first to make someone's day.":"Nothing here yet."));
  for(const item of page.items){
   if(id==="audit"){const entry=el("article","card");entry.append(el("p","people",`${item.actor} · ${item.action} · kudos #${item.kudos_id}`),el("span","time",date(item.created_at)),el("p","message",item.reason));target.append(entry);}
   else target.append(card(item,id==="admin-feed"));
  }
  cursors[id]=page.next_cursor;button.hidden=!page.next_cursor;
 }catch(error){if(!append){target.replaceChildren(el("p","empty",error.message));button.hidden=true;}status(error.message,true);}
 finally{busy.delete(id);button.disabled=false;}
}
async function enter(){
 $("login-panel").hidden=true;$("dashboard").hidden=false;$("identity").hidden=false;
 $("current-user").textContent=session.user.name;$("admin-tab").hidden=session.user.role!=="admin";
 switchView(false);$("recipient").replaceChildren(new Option("Choose a colleague",""));$("send").disabled=true;
 try{const users=await api("/api/users");for(const user of users.items)$("recipient").append(new Option(user.name,user.id));$("send").disabled=!users.items.length;if(!users.items.length)status("No other active colleagues are available yet.");}
 catch(error){status(error.message,true);}
 await load("feed");
}
function switchView(admin){$("team-view").hidden=admin;$("admin-view").hidden=!admin;for(const [id,active] of [["team-tab",!admin],["admin-tab",admin]]){$(id).classList.toggle("selected",active);$(id).setAttribute("aria-pressed",String(active));}}
$("login-form").addEventListener("submit",async event=>{event.preventDefault();const button=event.submitter;button.disabled=true;status("Signing in…");try{session=await api("/api/login","POST",{email:$("email").value,password:$("password").value});$("password").value="";status("");await enter();}catch(error){status(error.message,true);}finally{button.disabled=false;}});
$("logout").onclick=async()=>{try{await api("/api/logout","POST",{});signedOut();status("You have signed out.");$("email").focus();}catch(error){status(error.message,true);}};
$("message").addEventListener("input",()=>{$("counter").textContent=`${[...$("message").value.trim()].length} / 500 characters`;});
$("compose-form").addEventListener("submit",async event=>{event.preventDefault();const message=$("message").value.trim();if(!message||[...message].length>500){status("Please write a message of 1–500 characters.",true);return;}$("send").disabled=true;try{await api("/api/kudos","POST",{recipient_id:Number($("recipient").value),message});$("message").value="";$("counter").textContent="0 / 500 characters";$("recipient").value="";status("Kudos sent. You made someone's day!");await load("feed");}catch(error){status(error.message,true);}finally{$("send").disabled=false;}});
$("team-tab").onclick=()=>switchView(false);
$("admin-tab").onclick=async()=>{switchView(true);await Promise.all([load("admin-feed"),load("audit")]);};
$("refresh").onclick=()=>load("feed");$("admin-refresh").onclick=()=>Promise.all([load("admin-feed"),load("audit")]);
for(const [id,[,button]] of Object.entries(views))$(button).onclick=()=>load(id,true);
(async()=>{try{session=await api("/api/me");await enter();}catch(error){signedOut();if(error.message!=="Please sign in.")status(error.message,true);}})();
