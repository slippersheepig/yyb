package httpapi

const fallbackIndexHTML = `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>YYB Go 控制台</title>
<body style="margin:0;background:oklch(0.974 0.004 250);color:oklch(0.19 0.025 252);font-family:system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI','Microsoft YaHei',sans-serif">
<main style="max-width:960px;margin:48px auto;padding:0 24px">
<section style="background:oklch(1 0 0);border:1px solid oklch(0.885 0.012 250);border-radius:8px;padding:24px">
<h1 style="margin:0 0 8px;font-size:24px">YYB Go 控制台</h1>
<p style="margin:0 0 20px;color:oklch(0.43 0.025 252)">资源模板未找到，服务仍可通过以下入口使用。</p>
<p style="display:flex;gap:10px;flex-wrap:wrap;margin:0">
<a style="padding:10px 12px;border-radius:8px;background:oklch(0.54 0.205 3);color:oklch(1 0 0);text-decoration:none" href="/scan">扫码添加</a>
<a style="padding:10px 12px;border-radius:8px;border:1px solid oklch(0.885 0.012 250);color:inherit;text-decoration:none" href="/docs/index.html">Swagger 文档</a>
<a style="padding:10px 12px;border-radius:8px;border:1px solid oklch(0.885 0.012 250);color:inherit;text-decoration:none" href="/openapi.json">OpenAPI JSON</a>
</p>
</section>
</main>
</body></html>`

const fallbackScanHTML = `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>京东自动续期平台 — 微信扫码登录</title>
<body style="margin:0;min-height:100vh;display:grid;place-items:center;background:#f3f6fb;color:#111827;font-family:system-ui,-apple-system,'Microsoft YaHei',sans-serif">
<main style="width:min(420px,calc(100vw - 32px));background:#fff;border:1px solid #e5e9f2;border-radius:14px;padding:24px;text-align:center">
<h1 style="margin:0 0 8px;font-size:21px">微信扫码登录</h1>
<p style="margin:0 0 12px;font-size:12px;color:#d97706">请使用电脑或另一台设备展示本页，用手机微信摄像头直接扫描</p>
<p id="s" style="margin:0 0 16px;color:#6b7280;font-size:14px">正在生成二维码…</p>
<div id="qr" style="width:228px;height:228px;margin:0 auto 18px;display:grid;place-items:center;border:1px solid #e2e8f0;border-radius:10px;background:#fff">请稍候</div>
<p style="display:flex;gap:10px;justify-content:center;margin:0">
<button onclick="newQR()" style="border:0;border-radius:8px;padding:10px 14px;background:#2563eb;color:#fff;cursor:pointer;font-weight:600">重新生成</button>
<a href="/my" style="border:1px solid #e2e8f0;border-radius:8px;padding:9px 14px;color:inherit;text-decoration:none">我的账号</a>
</p>
</main>
<script>
let sid,seq=0,abortCtrl=null;
async function api(url,options){
 const resp=await fetch(url,options);
 const text=await resp.text();
 let data=null;
 try{data=text?JSON.parse(text):null}catch(e){data=text}
 const isEnvelope=data&&typeof data==='object'&&!Array.isArray(data)&&Object.prototype.hasOwnProperty.call(data,'code')&&Object.prototype.hasOwnProperty.call(data,'msg')&&Object.prototype.hasOwnProperty.call(data,'data');
 if(!resp.ok||(isEnvelope&&data.code!==0)){const err=new Error(isEnvelope?data.msg:'HTTP '+resp.status);err.status=resp.status;throw err}
 return isEnvelope?data.data:data;
}
async function newQR(){
 seq++;const g=seq;
 if(abortCtrl){try{abortCtrl.abort()}catch(e){}}
 abortCtrl=new AbortController();
 document.getElementById('qr').textContent='请稍候';
 document.getElementById('s').textContent='正在生成二维码…';
 const qp=new URLSearchParams(location.search);
 let qrUrl='/qr';
 const qs=new URLSearchParams();
 if(qp.get('channel')||qp.get('product'))qs.set('product',qp.get('channel')||qp.get('product'));
 if(qp.get('ref'))qs.set('ref',qp.get('ref'));
 if(qs.toString())qrUrl+='?'+qs.toString();
 const r=await api(qrUrl,{method:'POST'});
 if(g!==seq)return;
 sid=r.session_id;
 document.getElementById('qr').innerHTML='<img alt="二维码" style="width:212px;height:212px" src="'+r.image_url+'">';
 document.getElementById('s').textContent='等待微信摄像头扫码…';
 while(g===seq&&!abortCtrl.signal.aborted){
  try{
   const p=await api('/qr/'+sid+'/poll',{signal:abortCtrl.signal});
   if(p.status==='scanned')document.getElementById('s').textContent='已扫码，请在手机确认';
   if(p.status==='authorized'||p.status==='confirmed'){
    const a=await api('/qr/'+sid+'/confirm',{method:'POST'});
    location.href=a.redirect||'/my';return;
   }
   if(p.status==='expired'){newQR();return}
   if(p.status==='cancelled'){document.getElementById('s').textContent='已取消';return}
  }catch(e){if(abortCtrl.signal.aborted)return;if(e.status===404){newQR();return}}
  await new Promise(r=>setTimeout(r,800));
 }
}
newQR();
</script></body></html>`

var openAPISpec = newOpenAPISpec()

var fallbackLoginHTML = `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>管理员登录 — YYB</title>
<style>*{margin:0;padding:0;box-sizing:border-box}body{background:#f3f6fb;height:100vh;display:flex;align-items:center;justify-content:center;font-family:system-ui,-apple-system,'Microsoft YaHei',sans-serif}.box{background:#fff;width:380px;max-width:calc(100% - 32px);border-radius:16px;box-shadow:0 8px 28px rgba(15,23,42,.08);padding:32px;border:1px solid #e5e9f2}h2{font-size:20px;margin-bottom:6px;text-align:center;color:#111827}p.sub{font-size:13px;color:#6b7280;text-align:center;margin-bottom:22px}.field{margin-bottom:16px}label{display:block;font-size:13px;font-weight:600;color:#374151;margin-bottom:6px}input{width:100%;padding:11px 12px;border:1px solid #d1d5db;border-radius:10px;font-size:14px;outline:none}input:focus{border-color:#2563eb;box-shadow:0 0 0 3px rgba(37,99,235,.12)}.btn{width:100%;padding:11px;border:none;border-radius:10px;background:#2563eb;color:#fff;font-size:15px;font-weight:600;cursor:pointer}.btn:hover{background:#1d4ed8}.err{display:none;background:#fef2f2;border:1px solid #fecaca;color:#dc2626;font-size:13px;padding:10px 12px;border-radius:8px;margin-bottom:14px}.back{display:block;text-align:center;margin-top:16px;font-size:13px;color:#6b7280;text-decoration:none}</style>
</head><body><div class="box"><h2>管理员登录</h2><p class="sub">登录以管理微信应用宝授权账号</p><form id="f"><div class="err" id="e"></div><div class="field"><label>管理员账号</label><input id="u" autocomplete="username" placeholder="请输入管理员账号"></div><div class="field"><label>登录密码</label><input id="p" type="password" autocomplete="current-password" placeholder="请输入登录密码"></div><button class="btn" type="submit">登 录</button></form><a class="back" href="/">← 返回扫码首页</a></div>
<script>document.getElementById('f').addEventListener('submit',async e=>{e.preventDefault();const u=document.getElementById('u').value.trim(),p=document.getElementById('p').value,el=document.getElementById('e');el.style.display='none';if(!u||!p){el.textContent='请输入管理员账号和密码';el.style.display='block';return}try{const resp=await fetch('/login',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'username='+encodeURIComponent(u)+'&password='+encodeURIComponent(p)});const d=await resp.json();if(d.code===0){location.href=d.data.redirect||'/admin'}else{el.textContent=(d.msg==='invalid credentials'?'管理员账号或密码错误，请重新输入':(d.msg||'登录失败，请检查账号密码'));el.style.display='block'}}catch(err){el.textContent='网络连接异常，请稍后重试';el.style.display='block'}});</script>
</body></html>`

var fallbackMyHTML = `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>我的账号中心</title>
<style>*{margin:0;padding:0;box-sizing:border-box}body{background:#f3f5f9;font-family:system-ui,-apple-system,sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px}.box{background:#fff;width:100%;max-width:460px;border-radius:14px;box-shadow:0 4px 20px rgba(0,0,0,.06);padding:26px}h2{font-size:18px;margin-bottom:16px}.info{background:#f9fafb;border:1px solid #e5e7eb;border-radius:10px;padding:14px;margin-bottom:14px}.row{display:flex;justify-content:space-between;padding:6px 0;font-size:14px;border-bottom:1px solid #f3f4f6}.row:last-child{border-bottom:none}.row span:first-child{color:#6b7280}.row span:last-child{font-weight:600}.status-ok{color:#059669}.status-bad{color:#dc2626}.btn{display:inline-block;padding:9px 16px;border-radius:8px;background:#2563eb;color:#fff;text-decoration:none;font-size:13px;font-weight:600;margin-right:8px}</style>
</head><body><div class="box"><h2>我的账号状态</h2><div id="content">加载中...</div><div style="margin-top:14px"><a class="btn" href="/scan">重新扫码</a><a class="btn" style="background:#6b7280" href="/logout">退出</a></div></div>
<script>function esc(v){return String(v??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;')}fetch('/api/my/status').then(r=>r.json()).then(d=>{if(d.code!==0){location.href='/scan';return}const c=document.getElementById('content');if(d.data.is_admin&&!d.data.account){location.href='/admin';return}const a=d.data.account,n=esc(a.nickname||'(未命名)'),s=a.status||'未知',wxp=a.wxpusher_bound?('已绑定 ('+esc(a.wxpusher_uid||'')+')'):'未绑定';c.innerHTML='<div class="info"><div class="row"><span>昵称</span><span>'+n+'</span></div><div class="row"><span>UIN</span><span>'+esc(a.uin||'-')+'</span></div><div class="row"><span>状态</span><span class="'+(s==='alive'?'status-ok':'status-bad')+'">'+(s==='alive'?'✅ 授权正常':'⚠️ 需重新扫码')+'</span></div><div class="row"><span>WxPusher提醒</span><span>'+wxp+'</span></div><div class="row"><span>OpenID</span><span style="font-size:12px;word-break:break-all">'+esc(a.openid)+'</span></div></div>';}).catch(()=>{location.href='/scan'});</script>
</body></html>`
