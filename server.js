'use strict';
const express   = require('express');
const http      = require('http');
const WebSocket = require('ws');
const crypto    = require('crypto');
const helmet    = require('helmet');
const morgan    = require('morgan');
const cors      = require('cors');
const rateLimit = require('express-rate-limit');

const PORT            = process.env.PORT        || 3000;
const GLOBAL_PASSWORD = process.env.APP_PASSWORD || 'MeCa12345@123';
const SESSION_TTL_MS  = 8 * 60 * 60 * 1000;

const devices  = new Map();
const sessions = new Map();

function generateDeviceCode() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const seg = function() {
    return Array.from({length:3}, function() {
      return chars[Math.floor(Math.random()*chars.length)];
    }).join('');
  };
  let c;
  do {
    c = seg() + '-' + seg() + '-' + seg();
  } while (devices.has(c));
  return c;
}

function generateToken() { return crypto.randomBytes(32).toString('hex'); }

function verifyPassword(input) {
  const h = function(s) { return crypto.createHash('sha256').update(s).digest('hex'); };
  return crypto.timingSafeEqual(Buffer.from(h(input)), Buffer.from(h(GLOBAL_PASSWORD)));
}

function requireAuth(req, res, next) {
  const token = req.headers['x-session-token'] || req.query.token;
  if (!token) return res.status(401).json({ error: 'Sin autenticación' });
  const s = sessions.get(token);
  if (!s) return res.status(401).json({ error: 'Sesión inválida' });
  if (Date.now() - s.createdAt > SESSION_TTL_MS) {
    sessions.delete(token);
    return res.status(401).json({ error: 'Sesión expirada' });
  }
  req.session = s;
  next();
}

function requireCookie(req, res, next) {
  const m = (req.headers.cookie || '').match(/(?:^|;\s*)gl_session=([^;]+)/);
  const token = m ? m[1] : null;
  if (!token) return res.redirect('/login');
  const s = sessions.get(token);
  if (!s || Date.now() - s.createdAt > SESSION_TTL_MS) {
    sessions.delete(token);
    res.setHeader('Set-Cookie', 'gl_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict');
    return res.redirect('/login');
  }
  req.session = s;
  next();
}

const app = express();
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      scriptSrcAttr: ["'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com'],
      connectSrc: ["'self'", 'wss:', 'ws:'],
      imgSrc: ["'self'", 'data:', 'blob:'],
      mediaSrc: ["'self'", 'blob:']
    }
  }
}));

app.use(morgan('combined'));
app.use(cors({ origin: false }));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use('/api', rateLimit({ windowMs: 60000, max: 30, message: { error: 'Demasiadas peticiones.' } }));

app.post('/api/login', function(req, res) {
  const password = req.body.password;
  if (!password) return res.status(400).json({ error: 'Contraseña requerida' });
  try {
    if (!verifyPassword(password)) return res.status(401).json({ error: 'Contraseña incorrecta' });
  } catch (e) {
    return res.status(401).json({ error: 'Contraseña incorrecta' });
  }
  const token = generateToken();
  sessions.set(token, { token: token, createdAt: Date.now() });
  res.json({ token: token, expiresIn: SESSION_TTL_MS });
});

app.post('/api/logout', requireAuth, function(req, res) {
  sessions.delete(req.session.token);
  res.setHeader('Set-Cookie', 'gl_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict');
  res.json({ ok: true });
});

app.post('/api/check-device', function(req, res) {
  const code = (req.body.code || '').toUpperCase().trim();
  if (!code) return res.status(400).json({ error: 'Código requerido', exists: false });
  if (!devices.has(code)) return res.json({ exists: false, code: code });
  const d = devices.get(code);
  res.json({ exists: true, code: d.code, label: d.label, online: d.online, lastSeen: d.lastSeen });
});

app.post('/api/register-device', function(req, res) {
  const body = req.body;
  const code = body.code;
  const password = body.password;
  try {
    if (!password || !verifyPassword(password)) return res.status(401).json({ error: 'Contraseña incorrecta' });
  } catch (e) {
    return res.status(401).json({ error: 'Contraseña incorrecta' });
  }
  if (code && devices.has(code)) {
    const d = devices.get(code);
    return res.json({ code: d.code, label: d.label, existing: true });
  }
  const newCode = code || generateDeviceCode();
  const label = 'Teléfono ' + (devices.size + 1);
  devices.set(newCode, {
    code: newCode,
    label: label,
    registeredAt: new Date(),
    ws: null,
    online: false,
    lastSeen: null,
    viewers: new Set()
  });
  res.json({ code: newCode, label: label, existing: false });
});

app.get('/api/devices', requireAuth, function(req, res) {
  const devList = Array.from(devices.values()).map(function(d) {
    return {
      code: d.code,
      label: d.label,
      online: d.online,
      lastSeen: d.lastSeen,
      registeredAt: d.registeredAt,
      viewers: d.viewers.size
    };
  });
  res.json({ devices: devList });
});

app.delete('/api/devices/:code', requireAuth, function(req, res) {
  const code = req.params.code;
  if (!devices.has(code)) return res.status(404).json({ error: 'No encontrado' });
  const d = devices.get(code);
  if (d.ws && d.ws.readyState === WebSocket.OPEN) d.ws.close(1001, 'Eliminado');
  devices.delete(code);
  res.json({ ok: true });
});

app.post('/api/devices/:code/rename', requireAuth, function(req, res) {
  const code = req.params.code;
  const label = req.body.label;
  if (!devices.has(code)) return res.status(404).json({ error: 'No encontrado' });
  if (!label || !label.trim()) return res.status(400).json({ error: 'Nombre inválido' });
  devices.get(code).label = label.trim().slice(0, 32);
  res.json({ ok: true });
});

app.post('/api/command/:code', requireAuth, function(req, res) {
  const code = req.params.code;
  const body = req.body;
  const action = body.action;
  const params = body.params || {};
  const d = devices.get(code);
  if (!d) return res.status(404).json({ error: 'No encontrado' });
  if (!d.online || !d.ws) return res.status(503).json({ error: 'Desconectado' });
  d.ws.send(JSON.stringify({ type: 'command', action: action, params: params }));
  res.json({ ok: true });
});

// ─── HTML PAGES ──────────────────────────────────────────────────────────────
const HTML_LOGIN = '<!DOCTYPE html>\n' +
'<html lang="es">\n' +
'<head>\n' +
'<meta charset="UTF-8">\n' +
'<meta name="viewport" content="width=device-width,initial-scale=1">\n' +
'<title>GuardianLink</title>\n' +
'<link rel="icon" type="image/png" href="/icon.png">\n' +
'<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap" rel="stylesheet">\n' +
'<style>\n' +
'*{box-sizing:border-box;margin:0;padding:0}\n' +
'body{font-family:\'Inter\',sans-serif;background:#0a0a0a;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px}\n' +
'.card{background:#111;border-radius:14px;padding:36px 30px;width:100%;max-width:480px;border:1px solid #1e1e1e;box-shadow:0 30px 80px rgba(0,0,0,.7)}\n' +
'.logo{text-align:center;margin-bottom:20px}\n' +
'.logo svg{width:52px;height:52px;fill:#00ff41;filter:drop-shadow(0 0 10px #00ff4180)}\n' +
'h1{color:#f1f5f9;font-size:1.4rem;font-weight:700;text-align:center;margin-bottom:4px}\n' +
'.sub{color:#444;text-align:center;font-size:.78rem;margin-bottom:26px;font-family:monospace}\n' +
'.dev{background:#0d0d0d;border:1.5px solid #2a2a2a;border-radius:10px;padding:16px;margin-bottom:10px;transition:border-color .2s}\n' +
'.dev.bad{border-color:#ff3333!important}\n' +
'.dh{display:flex;align-items:center;justify-content:space-between;margin-bottom:14px}\n' +
'.badge{background:#00ff41;color:#000;border-radius:4px;padding:2px 9px;font-size:.72rem;font-weight:700;font-family:monospace}\n' +
'.dname{color:#555;font-size:.73rem;font-family:monospace;margin-left:8px}\n' +
'.rm{background:none;border:none;color:#333;cursor:pointer;font-size:.75rem;padding:3px 7px}\n' +
'.rm:hover{color:#ff4444}\n' +
'.row{display:grid;grid-template-columns:1.3fr 1fr;gap:10px}\n' +
'.fg{display:flex;flex-direction:column;gap:5px}\n' +
'.lbl{color:#555;font-size:.68rem;font-weight:700;letter-spacing:.07em;text-transform:uppercase;font-family:monospace}\n' +
'input{width:100%;padding:10px 12px;background:#050505;border:1.5px solid #2a2a2a;border-radius:7px;color:#e2e8f0;font-size:.9rem;outline:none;font-family:monospace;transition:border-color .2s}\n' +
'input:focus{border-color:#00ff41}\n' +
'input.bad{border-color:#ff3333!important}\n' +
'input.good{border-color:#00ff41!important}\n' +
'input::placeholder{color:#252525}\n' +
'.fm{font-size:.73rem;font-family:monospace;min-height:16px;margin-top:3px;font-weight:600}\n' +
'.fm.e{color:#ff5555}.fm.o{color:#00ff41}.fm.w{color:#ffaa00}\n' +
'.hint{color:#2e2e2e;font-size:.62rem;font-family:monospace;margin-top:3px}\n' +
'.add-btn{width:100%;padding:10px;background:transparent;border:1px dashed #232323;border-radius:8px;color:#333;font-size:.8rem;cursor:pointer;transition:all .2s;margin-bottom:12px}\n' +
'.add-btn:hover{border-color:#00ff41;color:#00ff41}\n' +
'.sep{border:none;border-top:1px solid #191919;margin:14px 0}\n' +
'.go{width:100%;padding:14px;background:#00ff41;border:none;border-radius:9px;color:#000;font-size:1rem;font-weight:700;cursor:pointer;letter-spacing:.04em;transition:background .15s}\n' +
'.go:hover:not(:disabled){background:#00e639}\n' +
'.go:disabled{background:#181818;color:#2a2a2a;cursor:not-allowed}\n' +
'#errBox{display:none;margin-top:14px;padding:14px 16px;background:#cc0000;color:#fff;border-radius:8px;font-size:.88rem;font-family:monospace;font-weight:700;line-height:1.7;border:2px solid #ff4444}\n' +
'#errBox.on{display:block}\n' +
'#okBox{display:none;margin-top:14px;padding:12px 16px;background:#003300;color:#00ff41;border-radius:8px;font-size:.85rem;font-family:monospace;font-weight:700;border:2px solid #00ff41}\n' +
'#okBox.on{display:block}\n' +
'.spin{display:inline-block;width:14px;height:14px;border:2px solid rgba(0,0,0,.2);border-top-color:#000;border-radius:50%;animation:sp .7s linear infinite;margin-right:6px;vertical-align:middle}\n' +
'@keyframes sp{to{transform:rotate(360deg)}}\n' +
'</style>\n' +
'</head>\n' +
'<body>\n' +
'<div class="card">\n' +
'  <div class="logo">\n' +
'    <svg viewBox="0 0 24 24"><path d="M12,1L3,5v6c0,5.55,3.84,10.74,9,12,5.16-1.26,9-6.45,9-12V5L12,1zm-2,16-4-4,1.41-1.41L10,14.17l6.59-6.59L18,9l-8,8z"/></svg>\n' +
'  </div>\n' +
'  <h1>GuardianLink</h1>\n' +
'  <p class="sub">https://nik-1-5yb4.onrender.com</p>\n' +
'  <div class="dev" id="dev-1">\n' +
'    <div class="dh">\n' +
'      <div style="display:flex;align-items:center">\n' +
'        <span class="badge">CH1</span>\n' +
'        <span class="dname" id="dn-1">TELÉFONO 1</span>\n' +
'      </div>\n' +
'    </div>\n' +
'    <div class="row">\n' +
'      <div class="fg">\n' +
'        <span class="lbl">Código del teléfono</span>\n' +
'        <input type="text" id="code-1" placeholder="AAA-BBB-CCC" maxlength="11"\n' +
'               autocomplete="off" spellcheck="false"\n' +
'               oninput="FC(this,1)" onblur="CK(1)">\n' +
'        <div class="fm" id="cm-1"></div>\n' +
'        <div class="hint">Aparece en la app del teléfono</div>\n' +
'      </div>\n' +
'      <div class="fg">\n' +
'        <span class="lbl">Contraseña</span>\n' +
'        <input type="password" id="pass-1" placeholder="••••••••"\n' +
'               autocomplete="current-password"\n' +
'               oninput="CP(1)" onblur="VP(1)">\n' +
'        <div class="fm" id="pm-1"></div>\n' +
'      </div>\n' +
'    </div>\n' +
'  </div>\n' +
'  <div id="xtr"></div>\n' +
'  <hr class="sep">\n' +
'  <button class="add-btn" onclick="ADD()">＋ Agregar otro teléfono</button>\n' +
'  <button class="go" id="goBtn" onclick="LOGIN()">Acceder al panel</button>\n' +
'  <div id="errBox"></div>\n' +
'  <div id="okBox">✓ Credenciales correctas — entrando...</div>\n' +
'</div>\n' +
'<script>\n' +
'var N=8,cnt=1,tmr={};\n' +
'function FC(el,i){\n' +
'  var raw=el.value.replace(/[^A-Za-z0-9]/g,\'\').toUpperCase().slice(0,9);\n' +
'  var out=raw;\n' +
'  if(raw.length>6) out=raw.slice(0,3)+\'-\'+raw.slice(3,6)+\'-\'+raw.slice(6);\n' +
'  else if(raw.length>3) out=raw.slice(0,3)+\'-\'+raw.slice(3);\n' +
'  el.value=out;\n' +
'  SF(\'cm-\'+i,\'code-\'+i,\'\',\'\');\n' +
'  if(raw.length===9){clearTimeout(tmr[i]);tmr[i]=setTimeout(function(){CK(i);},600);}\n' +
'}\n' +
'function CP(i){SF(\'pm-\'+i,\'pass-\'+i,\'\',\'\');}\n' +
'function SF(mid,fid,txt,cls){\n' +
'  var m=document.getElementById(mid),f=document.getElementById(fid);\n' +
'  if(m){m.textContent=txt;m.className=\'fm\'+(cls?\' \'+cls:\'\');}\n' +
'  if(f){f.classList.remove(\'bad\',\'good\');if(cls===\'e\')f.classList.add(\'bad\');if(cls===\'o\')f.classList.add(\'good\');}\n' +
'}\n' +
'function SE(txt){\n' +
'  var b=document.getElementById(\'errBox\');\n' +
'  document.getElementById(\'okBox\').classList.remove(\'on\');\n' +
'  b.innerHTML=\'&#9888; \'+txt.replace(/\\n/g,\'<br>\');\n' +
'  b.classList.add(\'on\');\n' +
'}\n' +
'function HE(){document.getElementById(\'errBox\').classList.remove(\'on\');}\n' +
'function CK(i){\n' +
'  var el=document.getElementById(\'code-\'+i);if(!el)return;\n' +
'  var c=el.value.trim().toUpperCase();if(!c)return;\n' +
'  if(!/^[A-Z0-9]{3}-[A-Z0-9]{3}-[A-Z0-9]{3}$/.test(c)){SF(\'cm-\'+i,\'code-\'+i,\'✗ Formato: AAA-BBB-CCC\',\'e\');return;}\n' +
'  SF(\'cm-\'+i,\'code-\'+i,\'⟳ Verificando...\',\'w\');\n' +
'  fetch(\'/api/check-device\',{method:\'POST\',headers:{\'Content-Type\':\'application/json\'},body:JSON.stringify({code:c})})\n' +
'  .then(function(r){return r.json();}).then(function(d){\n' +
'    if(d.exists){\n' +
'      SF(\'cm-\'+i,\'code-\'+i,\'✓ \'+(d.label||\'OK\')+\' · \'+(d.online?\'🟢 En línea\':\'⚫ Offline\'),\'o\');\n' +
'      var n=document.getElementById(\'dn-\'+i);if(n&&d.label)n.textContent=d.label.toUpperCase();\n' +
'    }else SF(\'cm-\'+i,\'code-\'+i,\'✗ No encontrado — abre la app primero\',\'e\');\n' +
'  }).catch(function(){SF(\'cm-\'+i,\'code-\'+i,\'⚠ Sin conexión\',\'w\');});\n' +
'}\n' +
'function VP(i){\n' +
'  var el=document.getElementById(\'pass-\'+i);if(!el||!el.value)return;\n' +
'  SF(\'pm-\'+i,\'pass-\'+i,\'⟳ Verificando...\',\'w\');\n' +
'  fetch(\'/api/login\',{method:\'POST\',headers:{\'Content-Type\':\'application/json\'},body:JSON.stringify({password:el.value})})\n' +
'  .then(function(r){\n' +
'    if(r.ok)SF(\'pm-\'+i,\'pass-\'+i,\'✓ Contraseña correcta\',\'o\');\n' +
'    else SF(\'pm-\'+i,\'pass-\'+i,\'✗ Contraseña incorrecta\',\'e\');\n' +
'  }).catch(function(){SF(\'pm-\'+i,\'pass-\'+i,\'⚠ Sin conexión\',\'w\');});\n' +
'}\n' +
'function ADD(){\n' +
'  if(cnt>=N)return;cnt++;var i=cnt;\n' +
'  var d=document.createElement(\'div\');d.className=\'dev\';d.id=\'dev-\'+i;\n' +
'  d.innerHTML=\'<div class="dh"><div style="display:flex;align-items:center">\'+\n' +
'    \'<span class="badge">CH\'+i+\'</span>\'+\n' +
'    \'<span class="dname" id="dn-\'+i+\'">TELÉFONO \'+i+\'</span></div>\'+\n' +
'    \'<button class="rm" onclick="RM(\'+i+\')">✕ Quitar</button></div>\'+\n' +
'    \'<div class="row"><div class="fg"><span class="lbl">Código del teléfono</span>\'+\n' +
'    \'<input type="text" id="code-\'+i+\'" placeholder="AAA-BBB-CCC" maxlength="11" autocomplete="off" spellcheck="false" oninput="FC(this,\'+i+\')" onblur="CK(\'+i+\')">\'+\n' +
'    \'<div class="fm" id="cm-\'+i+\'"></div><div class="hint">Aparece en la app del teléfono</div></div>\'+\n' +
'    \'<div class="fg"><span class="lbl">Contraseña</span>\'+\n' +
'    \'<input type="password" id="pass-\'+i+\'" placeholder="••••••••" autocomplete="current-password" oninput="CP(\'+i+\')" onblur="VP(\'+i+\')">\'+\n' +
'    \'<div class="fm" id="pm-\'+i+\'"></div></div></div>\';\n' +
'  document.getElementById(\'xtr\').appendChild(d);\n' +
'  setTimeout(function(){var e=document.getElementById(\'code-\'+i);if(e)e.focus();},50);\n' +
'}\n' +
'function RM(i){var e=document.getElementById(\'dev-\'+i);if(e)e.remove();cnt--;}\n' +
'function LOGIN(){\n' +
'  HE();\n' +
'  var btn=document.getElementById(\'goBtn\');\n' +
'  var blocks=document.querySelectorAll(\'.dev\'),list=[],bad=false;\n' +
'  for(var i=0;i<blocks.length;i++){\n' +
'    var b=blocks[i],idx=b.id.replace(\'dev-\',\'\');\n' +
'    var ci=document.getElementById(\'code-\'+idx),pi=document.getElementById(\'pass-\'+idx);\n' +
'    if(!ci||!pi)continue;\n' +
'    var code=ci.value.trim().toUpperCase(),pass=pi.value,ok=true;\n' +
'    if(!code){SF(\'cm-\'+idx,\'code-\'+idx,\'✗ Ingresa el código\',\'e\');ok=false;bad=true;}\n' +
'    else if(!/^[A-Z0-9]{3}-[A-Z0-9]{3}-[A-Z0-9]{3}$/.test(code)){SF(\'cm-\'+idx,\'code-\'+idx,\'✗ Formato incorrecto (AAA-BBB-CCC)\',\'e\');ok=false;bad=true;}\n' +
'    if(!pass){SF(\'pm-\'+idx,\'pass-\'+idx,\'✗ Ingresa la contraseña\',\'e\');ok=false;bad=true;}\n' +
'    b.classList.toggle(\'bad\',!ok);\n' +
'    if(ok)list.push({idx:idx,code:code,password:pass});\n' +
'  }\n' +
'  if(bad){SE(\'Corrige los campos en rojo.\');return;}\n' +
'  btn.disabled=true;btn.innerHTML=\'<span class="spin"></span>Verificando...\';\n' +
'  fetch(\'/api/login\',{method:\'POST\',headers:{\'Content-Type\':\'application/json\'},body:JSON.stringify({password:list[0].password})})\n' +
'  .then(function(r){return r.json().then(function(d){return{r:r,d:d};});})\n' +
'  .then(function(x){\n' +
'    if(!x.r.ok){\n' +
'      SE(\'Contraseña incorrecta.\\nDistingue mayúsculas y minúsculas.\');\n' +
'      for(var i=0;i<list.length;i++){\n' +
'        SF(\'pm-\'+list[i].idx,\'pass-\'+list[i].idx,\'✗ Incorrecta\',\'e\');\n' +
'        var pe=document.getElementById(\'pass-\'+list[i].idx);if(pe){pe.value=\'\';pe.focus();}\n' +
'      }\n' +
'      btn.disabled=false;btn.innerHTML=\'Acceder al panel\';return;\n' +
'    }\n' +
'    var ld=x.d,ver=[],ch=Promise.resolve(),fail=false;\n' +
'    btn.innerHTML=\'<span class="spin"></span>Verificando dispositivos...\';\n' +
'    list.forEach(function(dev){\n' +
'      ch=ch.then(function(){\n' +
'        if(fail)return;\n' +
'        return fetch(\'/api/check-device\',{method:\'POST\',headers:{\'Content-Type\':\'application/json\'},body:JSON.stringify({code:dev.code})})\n' +
'        .then(function(r){return r.json();}).then(function(cd){\n' +
'          if(!cd.exists){\n' +
'            fail=true;\n' +
'            SF(\'cm-\'+dev.idx,\'code-\'+dev.idx,\'✗ No registrado\',\'e\');\n' +
'            document.getElementById(\'dev-\'+dev.idx).classList.add(\'bad\');\n' +
'            SE(\'Código "\'+dev.code+\'" no registrado.\\n› Abre la app Android.\\n› Pulsa "Iniciar servicio".\\n› Vuelve a intentarlo.\');\n' +
'            btn.disabled=false;btn.innerHTML=\'Acceder al panel\';\n' +
'          }else ver.push({code:dev.code,password:dev.password,label:cd.label||dev.code,online:cd.online||false});\n' +
'        });\n' +
'      });\n' +
'    });\n' +
'    ch.then(function(){\n' +
'      if(fail)return;\n' +
'      document.getElementById(\'okBox\').classList.add(\'on\');\n' +
'      sessionStorage.setItem(\'gl_token\',ld.token);\n' +
'      sessionStorage.setItem(\'gl_devices\',JSON.stringify(ver));\n' +
'      document.cookie=\'gl_session=\'+ld.token+\';path=/;max-age=28800;samesite=strict\';\n' +
'      btn.innerHTML=\'✓ Accediendo...\';\n' +
'      setTimeout(function(){location.replace(\'/dashboard\');},700);\n' +
'    });\n' +
'  }).catch(function(e){SE(\'No se pudo conectar:\\n\'+e.message);btn.disabled=false;btn.innerHTML=\'Acceder al panel\';});\n' +
'}\n' +
'</script>\n' +
'</body>\n' +
'</html>';

const HTML_DASHBOARD = '<!DOCTYPE html>\n' +
'<html lang="es">\n' +
'<head>\n' +
'<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">\n' +
'<title>GuardianLink — CCTV</title>\n' +
'<link rel="icon" type="image/png" href="/icon.png">\n' +
'<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">\n' +
'<style>\n' +
'*{box-sizing:border-box;margin:0;padding:0}\n' +
'body{font-family:\'Inter\',sans-serif;background:#111;color:#e2e8f0;min-height:100vh;overflow-x:hidden}\n' +
'nav{background:#0a0a0a;padding:10px 16px;display:flex;align-items:center;justify-content:space-between;border-bottom:2px solid #00ff41;position:sticky;top:0;z-index:50}\n' +
'.nl{display:flex;align-items:center;gap:10px;font-weight:700;font-size:1rem;color:#00ff41;letter-spacing:.1em;text-transform:uppercase}\n' +
'.nl svg{width:24px;height:24px;fill:#00ff41}\n' +
'.ni{color:#666;font-size:.8rem;font-family:monospace}\n' +
'.na{display:flex;gap:8px;align-items:center}\n' +
'.btn{padding:6px 14px;border-radius:4px;font-size:.8rem;font-weight:600;cursor:pointer;transition:all .2s;border:1px solid #333}\n' +
'.bg{background:transparent;color:#888;border-color:#333}.bg:hover{color:#00ff41;border-color:#00ff41}\n' +
'.bd{background:transparent;color:#ff4444;border-color:#ff4444}.bd:hover{background:#ff4444;color:#000}\n' +
'.cw{padding:4px;background:#000;min-height:calc(100vh - 48px)}\n' +
'.cg{display:grid;gap:3px;width:100%;height:calc(100vh - 56px)}\n' +
'.cg.c1{grid-template-columns:1fr}\n' +
'.cg.c2{grid-template-columns:1fr 1fr}\n' +
'.cg.c3{grid-template-columns:1fr 1fr 1fr}\n' +
'.cg.c4{grid-template-columns:1fr 1fr;grid-template-rows:1fr 1fr}\n' +
'.cg.c5,.cg.c6{grid-template-columns:1fr 1fr 1fr;grid-template-rows:1fr 1fr}\n' +
'.cg.c7,.cg.c8,.cg.c9{grid-template-columns:1fr 1fr 1fr;grid-template-rows:1fr 1fr 1fr}\n' +
'.cg.cm{grid-template-columns:repeat(4,1fr)}\n' +
'.cc{position:relative;background:#0a0a0a;overflow:hidden;cursor:pointer;border:1px solid #1a1a1a;transition:border-color .2s}\n' +
'.cc:hover{border-color:#00ff41}\n' +
'.cc canvas{width:100%;height:100%;object-fit:cover;display:block}\n' +
'.cch{position:absolute;top:6px;left:8px;color:#00ff41;font-family:monospace;font-size:.75rem;font-weight:700;background:rgba(0,0,0,.5);padding:2px 6px;border-radius:2px}\n' +
'.clb{position:absolute;top:6px;right:8px;color:#ccc;font-family:monospace;font-size:.7rem;background:rgba(0,0,0,.6);padding:2px 6px;border-radius:2px}\n' +
'.cts{position:absolute;bottom:30px;right:8px;color:#fff;font-family:monospace;font-size:.65rem;background:rgba(0,0,0,.55);padding:2px 6px;border-radius:2px;pointer-events:none}\n' +
'.cct{position:absolute;bottom:0;left:0;right:0;background:linear-gradient(transparent,rgba(0,0,0,.9));padding:6px 8px;display:flex;align-items:center;gap:5px;opacity:0;transition:opacity .25s;pointer-events:none}\n' +
'.cc:hover .cct{opacity:1;pointer-events:all}\n' +
'.cb{padding:4px 9px;border-radius:3px;font-size:.72rem;font-weight:600;cursor:pointer;border:1px solid #333;background:rgba(0,0,0,.7);color:#ccc;transition:all .15s;white-space:nowrap}\n' +
'.cb:hover{background:#222;color:#fff;border-color:#555}\n' +
'.cb.on{background:#00ff41;color:#000;border-color:#00ff41}\n' +
'.cb.d{border-color:#ff4444;color:#ff4444}.cb.d:hover{background:#ff4444;color:#000}\n' +
'.cb.w{border-color:#ffaa00;color:#ffaa00}.cb.w:hover{background:#ffaa00;color:#000}\n' +
'.cs{position:absolute;top:6px;left:50%;transform:translateX(-50%);font-family:monospace;font-size:.65rem;font-weight:700;padding:2px 8px;border-radius:2px}\n' +
'.cs.live{background:#ff0000;color:#fff;animation:bl 1.2s step-end infinite}\n' +
'.cs.off{background:rgba(0,0,0,.7);color:#555;border:1px solid #333}\n' +
'@keyframes bl{0%,100%{opacity:1}50%{opacity:.3}}\n' +
'.ai{position:absolute;bottom:36px;left:8px;display:flex;gap:2px;align-items:flex-end;height:16px;opacity:0;transition:opacity .3s}\n' +
'.ai.on{opacity:1}\n' +
'.ab{width:3px;background:#00ff41;border-radius:1px;animation:av .4s ease-in-out infinite alternate}\n' +
'.ab:nth-child(2){animation-delay:.1s;height:60%}.ab:nth-child(3){animation-delay:.2s;height:100%}\n' +
'.ab:nth-child(4){animation-delay:.15s;height:70%}.ab:nth-child(5){animation-delay:.05s;height:40%}\n' +
'@keyframes av{from{transform:scaleY(.3)}to{transform:scaleY(1)}}\n' +
'.si{position:absolute;top:28px;left:8px;background:rgba(0,0,0,.7);color:#ffaa00;font-size:.65rem;font-family:monospace;padding:2px 6px;border-radius:2px;display:none}\n' +
'.ov{position:absolute;inset:0;background:#050505;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:8px;color:#333}\n' +
'.ov svg{width:36px;height:36px;fill:#222}\n' +
'.es{display:flex;flex-direction:column;align-items:center;justify-content:center;height:calc(100vh - 56px);color:#333;gap:12px}\n' +
'.es svg{width:56px;height:56px;fill:#222}.es h2{color:#444;font-size:1rem}\n' +
'.toast{position:fixed;bottom:20px;right:20px;background:#1a1a1a;color:#00ff41;padding:10px 18px;border-radius:4px;font-size:.8rem;font-family:monospace;border:1px solid #00ff41;transform:translateY(80px);opacity:0;transition:all .3s;z-index:999}\n' +
'.toast.on{transform:translateY(0);opacity:1}\n' +
'</style>\n' +
'</head>\n' +
'<body>\n' +
'<nav>\n' +
'  <div class="nl">\n' +
'    <svg viewBox="0 0 24 24"><path d="M12,1L3,5v6c0,5.55,3.84,10.74,9,12,5.16-1.26,9-6.45,9-12V5L12,1zm-2,16-4-4,1.41-1.41L10,14.17l6.59-6.59L18,9l-8,8z"/></svg>\n' +
'    GuardianLink\n' +
'  </div>\n' +
'  <div class="ni" id="st"></div>\n' +
'  <div class="na">\n' +
'    <span id="db"></span>\n' +
'    <button class="btn bg" onclick="location.reload()">↻</button>\n' +
'    <button class="btn bd" onclick="LO()">Salir</button>\n' +
'  </div>\n' +
'</nav>\n' +
'<div class="cw">\n' +
'  <div id="grid" class="cg c1"></div>\n' +
'  <div id="empty" class="es" style="display:none">\n' +
'    <svg viewBox="0 0 24 24"><path d="M17,10.5V7c0-.55-.45-1-1-1H4C3.45,6,3,6.45,3,7v10c0,.55.45,1,1,1h12c.55,0,1-.45,1-1v-3.5l4,4v-11l-4,4z"/></svg>\n' +
'    <h2>Sin cámaras conectadas</h2>\n' +
'    <p style="font-size:.8rem;color:#333">Instala la app y conéctate al servidor</p>\n' +
'  </div>\n' +
'</div>\n' +
'<div class="toast" id="toast"></div>\n' +
'<script>\n' +
'var TK=sessionStorage.getItem(\'gl_token\');\n' +
'var DV=JSON.parse(sessionStorage.getItem(\'gl_devices\')||\'[]\');\n' +
'if(!TK){document.cookie=\'gl_session=;Path=/;Max-Age=0\';location.replace(\'/login\');}\n' +
'var WS={},CS={};\n' +
'function init(){\n' +
'  if(!DV.length){document.getElementById(\'grid\').style.display=\'none\';document.getElementById(\'empty\').style.display=\'flex\';return;}\n' +
'  var g=document.getElementById(\'grid\');g.innerHTML=\'\';\n' +
'  var n=DV.length;g.className=\'cg \' + (n<=9?\'c\'+n:\'cm\');\n' +
'  DV.forEach(function(d,i){mkC(d.code,i+1);});\n' +
'  upd();DV.forEach(function(d){conn(d.code,d.password);});\n' +
'  setInterval(function(){document.getElementById(\'st\').textContent=new Date().toLocaleString(\'es-ES\',{hour12:false});},1000);\n' +
'}\n' +
'function mkCS(c){CS[c]={audio:false,flash:false,screen:false,actx:null};}\n' +
'function mkC(code,ch){\n' +
'  mkCS(code);\n' +
'  var g=document.getElementById(\'grid\'),cell=document.createElement(\'div\');\n' +
'  cell.className=\'cc\';cell.id=\'cell-\'+code;\n' +
'  cell.innerHTML=\'<canvas id="cv-\'+code+\'" style="width:100%;height:100%;object-fit:cover;display:none"></canvas>\'+\n' +
'    \'<div class="cch">CH \'+ch+\'</div><div class="clb" id="lb-\'+code+\'">TEL.\'+ch+\'·\'+code+\'</div>\'+\n' +
'    \'<div class="cs off" id="cs-\'+code+\'">OFFLINE</div><div class="cts" id="ts-\'+code+\'"></div>\'+\n' +
'    \'<div class="ai" id="ai-\'+code+\'"><div class="ab" style="height:40%"></div><div class="ab"></div><div class="ab"></div><div class="ab"></div><div class="ab" style="height:40%"></div></div>\'+\n' +
'    \'<div class="si" id="si-\'+code+\'">⬛ PANTALLA NEGRA</div>\'+\n' +
'    \'<div class="ov" id="ov-\'+code+\'"><svg viewBox="0 0 24 24"><path d="M17,10.5V7c0-.55-.45-1-1-1H4C3.45,6,3,6.45,3,7v10c0,.55.45,1,1,1h12c.55,0,1-.45,1-1v-3.5l4,4v-11l-4,4z"/></svg><span style="font-size:.7rem">Esperando...</span></div>\'+\n' +
'    \'<div class="cct">\'+\n' +
'    \'<button class="cb" id="ba-\'+code+\'" onclick="tA(\\\'\'+code+\'\\\',this)">🎤 Audio</button>\'+\n' +
'    \'<button class="cb" id="bf-\'+code+\'" onclick="tF(\\\'\'+code+\'\\\',this)">💡 Flash</button>\'+\n' +
'    \'<button class="cb w" onclick="tS(\\\'\'+code+\'\\\',this)">📵 Pantalla</button>\'+\n' +
'    \'<button class="cb" onclick="sC(\\\'\'+code+\'\\\',\\\'snapshot\\\')">📷 Foto</button>\'+\n' +
'    \'<button class="cb d" onclick="gF(\\\'\'+code+\'\\\')">⛶</button></div>\';\n' +
'  cell.addEventListener(\'click\',function(e){if(e.target.classList.contains(\'cb\'))return;var r=cell.getBoundingClientRect();sCP(code,\'tap\',{x:+((e.clientX-r.left)/r.width).toFixed(4),y:+((e.clientY-r.top)/r.height).toFixed(4)});});\n' +
'  g.appendChild(cell);\n' +
'}\n' +
'function conn(code,pw){\n' +
'  var pr=location.protocol===\'https:\'?\'wss:\':\'ws:\';\n' +
'  var ws=new WebSocket(pr+\'//\'+location.host+\'/ws?code=\'+encodeURIComponent(code)+\'&token=\'+encodeURIComponent(TK)+\'&role=viewer\');\n' +
'  WS[code]=ws;ws.binaryType=\'arraybuffer\';\n' +
'  ws.onopen=function(){sOn(code,true);toast(\'CAM \'+code+\' conectada\');upd();};\n' +
'  ws.onclose=function(){sOn(code,false);upd();stA(code);setTimeout(function(){conn(code,pw);},4000);};\n' +
'  ws.onerror=function(){sOn(code,false);};\n' +
'  ws.onmessage=function(e){onM(code,e);};\n' +
'}\n' +
'function onM(code,evt){\n' +
'  if(typeof evt.data===\'string\'){try{var m=JSON.parse(evt.data);\n' +
'    if(m.type===\'device_info\'){var l=document.getElementById(\'lb-\'+code);if(l&&m.label)l.textContent=m.label.toUpperCase()+\'·\'+code;}\n' +
'    if(m.type===\'pong\')toast(\'Pong ← \'+code);\n' +
'    if(m.type===\'audio_chunk\'&&CS[code]&&CS[code].audio)pA(code,m.data);\n' +
'  }catch(x){}}\n' +
'  else{rF(code,evt.data);var t=document.getElementById(\'ts-\'+code);if(t)t.textContent=new Date().toLocaleString(\'es-ES\',{hour12:false});}\n' +
'}\n' +
'function rF(code,buf){var cv=document.getElementById(\'cv-\'+code);if(!cv)return;cv.style.display=\'block\';var b=new Blob([buf],{type:\'image/jpeg\'}),u=URL.createObjectURL(b),i=new Image();i.onload=function(){cv.width=i.naturalWidth||i.width;cv.height=i.naturalHeight||i.height;cv.getContext(\'2d\').drawImage(i,0,0);URL.revokeObjectURL(u);};i.src=u;}\n' +
'function sOn(c,on){var b=document.getElementById(\'cs-\'+c),ov=document.getElementById(\'ov-\'+c);if(b){b.textContent=on?\'● REC\':\'OFFLINE\';b.className=\'cs \'+(on?\'live\':\'off\');}if(ov)ov.style.display=on?\'none\':\'flex\';}\n' +
'function upd(){var t=DV.length,o=0;for(var k in WS)if(WS[k].readyState===WebSocket.OPEN)o++;var b=document.getElementById(\'db\');if(b)b.innerHTML=\'<span style="color:#00ff41;font-family:monospace;font-size:.78rem">\'+o+\'/\'+t+\' EN LÍNEA</span>\';}\n' +
'function tA(c,btn){var s=CS[c];if(!s)return;s.audio=!s.audio;btn.classList.toggle(\'on\',s.audio);btn.textContent=s.audio?\'🎤 Silenciar\':\'🎤 Audio\';var ai=document.getElementById(\'ai-\'+c);if(ai)ai.classList.toggle(\'on\',s.audio);sC(c,s.audio?\'start_audio\':\'stop_audio\');}\n' +
'function pA(c,b64){var s=CS[c];if(!s)return;if(!s.actx)s.actx=new(window.AudioContext||window.webkitAudioContext)();try{var r=atob(b64),b=new Uint8Array(r.length);for(var i=0;i<r.length;i++)b[i]=r.charCodeAt(i);s.actx.decodeAudioData(b.buffer.slice(0),function(ab){var src=s.actx.createBufferSource();src.buffer=ab;src.connect(s.actx.destination);src.start(0);});}catch(x){}}\n' +
'function stA(c){var s=CS[c];if(!s)return;s.audio=false;var ai=document.getElementById(\'ai-\'+c);if(ai)ai.classList.remove(\'on\');if(s.actx){s.actx.close();s.actx=null;}}\n' +
'function tF(c,btn){var s=CS[c];if(!s)return;s.flash=!s.flash;btn.classList.toggle(\'on\',s.flash);btn.textContent=s.flash?\'💡 ON\':\'💡 Flash\';sC(c,s.flash?\'flash_on\':\'flash_off\');toast(\'Flash \'+(s.flash?\'ON\':\'OFF\')+\' · \'+c);}\n' +
'function tS(c,btn){var s=CS[c];if(!s)return;s.screen=!s.screen;btn.classList.toggle(\'on\',s.screen);btn.textContent=s.screen?\'📵 Restaurar\':\'📵 Pantalla\';var si=document.getElementById(\'si-\'+c);if(si)si.style.display=s.screen?\'block\':\'none\';sC(c,s.screen?\'screen_off\':\'screen_on\');toast(\'Pantalla \'+(s.screen?\'NEGRA\':\'restaurada\')+\' · \'+c);}\n' +
'function gF(c){var el=document.getElementById(\'cell-\'+c);if(!el)return;document.fullscreenElement?document.exitFullscreen():el.requestFullscreen();}\n' +
'function sC(c,a){fetch(\'/api/command/\'+c,{method:\'POST\',headers:{\'Content-Type\':\'application/json\',\'x-session-token\':TK},body:JSON.stringify({action:a})}).catch(function(){});}\n' +
'function sCP(c,a,p){fetch(\'/api/command/\'+c,{method:\'POST\',headers:{\'Content-Type\':\'application/json\',\'x-session-token\':TK},body:JSON.stringify({action:a,params:p})}).catch(function(){});}\n' +
'function LO(){fetch(\'/api/logout\',{method:\'POST\',headers:{\'x-session-token\':TK}}).catch(function(){});sessionStorage.clear();document.cookie=\'gl_session=;Path=/;Max-Age=0\';location.replace(\'/login\');}\n' +
'function toast(m){var t=document.getElementById(\'toast\');t.textContent=m;t.classList.add(\'on\');setTimeout(function(){t.classList.remove(\'on\');},3000);}\n' +
'init();\n' +
'</script>\n' +
'</body>\n' +
'</html>';

const app_ws = express();
app_ws.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      scriptSrcAttr: ["'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com'],
      connectSrc: ["'self'", 'wss:', 'ws:'],
      imgSrc: ["'self'", 'data:', 'blob:'],
      mediaSrc: ["'self'", 'blob:']
    }
  }
}));

app_ws.use(morgan('combined'));
app_ws.use(cors({ origin: false }));
app_ws.use(express.json());
app_ws.use(express.urlencoded({ extended: true }));

app_ws.get('/icon.png', function(req, res) {
  res.sendFile(require('path').join(__dirname, 'icon.png'));
});

app_ws.get('/login', function(req, res) {
  res.send(HTML_LOGIN);
});

app_ws.get('/dashboard', requireCookie, function(req, res) {
  res.send(HTML_DASHBOARD);
});

app_ws.use(express.static('public'));

// API routes attached to app_ws as well to keep it simple
app_ws.post('/api/login', app.get('post_login_handler') || function(req, res) {
  const password = req.body.password;
  if (!password) return res.status(400).json({ error: 'Contraseña requerida' });
  try {
    if (!verifyPassword(password)) return res.status(401).json({ error: 'Contraseña incorrecta' });
  } catch (e) {
    return res.status(401).json({ error: 'Contraseña incorrecta' });
  }
  const token = generateToken();
  sessions.set(token, { token: token, createdAt: Date.now() });
  res.json({ token: token, expiresIn: SESSION_TTL_MS });
});

// Re-defining all API routes for the main app instance
app_ws.post('/api/logout', requireAuth, function(req, res) {
  sessions.delete(req.session.token);
  res.setHeader('Set-Cookie', 'gl_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict');
  res.json({ ok: true });
});

app_ws.post('/api/check-device', function(req, res) {
  const code = (req.body.code || '').toUpperCase().trim();
  if (!code) return res.status(400).json({ error: 'Código requerido', exists: false });
  if (!devices.has(code)) return res.json({ exists: false, code: code });
  const d = devices.get(code);
  res.json({ exists: true, code: d.code, label: d.label, online: d.online, lastSeen: d.lastSeen });
});

app_ws.post('/api/register-device', function(req, res) {
  const body = req.body;
  const code = body.code;
  const password = body.password;
  try {
    if (!password || !verifyPassword(password)) return res.status(401).json({ error: 'Contraseña incorrecta' });
  } catch (e) {
    return res.status(401).json({ error: 'Contraseña incorrecta' });
  }
  if (code && devices.has(code)) {
    const d = devices.get(code);
    return res.json({ code: d.code, label: d.label, existing: true });
  }
  const newCode = code || generateDeviceCode();
  const label = 'Teléfono ' + (devices.size + 1);
  devices.set(newCode, {
    code: newCode,
    label: label,
    registeredAt: new Date(),
    ws: null,
    online: false,
    lastSeen: null,
    viewers: new Set()
  });
  res.json({ code: newCode, label: label, existing: false });
});

app_ws.get('/api/devices', requireAuth, function(req, res) {
  const devList = Array.from(devices.values()).map(function(d) {
    return {
      code: d.code,
      label: d.label,
      online: d.online,
      lastSeen: d.lastSeen,
      registeredAt: d.registeredAt,
      viewers: d.viewers.size
    };
  });
  res.json({ devices: devList });
});

app_ws.post('/api/command/:code', requireAuth, function(req, res) {
  const code = req.params.code;
  const body = req.body;
  const action = body.action;
  const params = body.params || {};
  const d = devices.get(code);
  if (!d) return res.status(404).json({ error: 'No encontrado' });
  if (!d.online || !d.ws) return res.status(503).json({ error: 'Desconectado' });
  d.ws.send(JSON.stringify({ type: 'command', action: action, params: params }));
  res.json({ ok: true });
});

const server = http.createServer(app_ws);
const wss = new WebSocket.Server({ server: server });

wss.on('connection', function(ws, req) {
  const url = new URL(req.url, 'http://localhost');
  const code = url.searchParams.get('code');
  const role = url.searchParams.get('role');

  // Contraseña: acepta header X-Device-Password (seguro, app Android)
  // o query param password (legacy viewer navegador)
  // o ticket de sesión para viewers del navegador
  const headerPw  = req.headers['x-device-password'];
  const queryPw   = url.searchParams.get('password');
  const queryTk   = url.searchParams.get('token');

  // Autenticar: contraseña directa o sesión válida
  let authenticated = false;
  if (headerPw || queryPw) {
    try { authenticated = verifyPassword(headerPw || queryPw); } catch(e) {}
  }
  if (!authenticated && queryTk) {
    const s = sessions.get(queryTk);
    authenticated = !!(s && (Date.now() - s.createdAt < SESSION_TTL_MS));
  }

  if (!code || !role) {
    ws.close(1008, 'Parámetros inválidos');
    return;
  }

  if (!authenticated) {
    ws.close(1008, 'No autorizado');
    return;
  }

  if (role === 'device') {
    if (!devices.has(code)) {
      ws.close(1008, 'Dispositivo no registrado');
      return;
    }
    const d = devices.get(code);
    if (d.ws && d.ws.readyState === WebSocket.OPEN) {
      d.ws.close(1001, 'Nueva conexión de dispositivo');
    }
    d.ws = ws;
    d.online = true;
    d.lastSeen = new Date();
    console.log('Dispositivo ' + code + ' conectado.');

    ws.on('message', function(message) {
      try {
        const msg = JSON.parse(message);
        if (msg.type === 'video_chunk' || msg.type === 'audio_chunk') {
          d.viewers.forEach(function(viewerWs) {
            if (viewerWs.readyState === WebSocket.OPEN) {
              viewerWs.send(message);
            }
          });
        } else if (msg.type === 'device_info') {
          d.label = msg.label;
          d.viewers.forEach(function(viewerWs) {
            if (viewerWs.readyState === WebSocket.OPEN) {
              viewerWs.send(JSON.stringify({ type: 'device_info', label: msg.label }));
            }
          });
        } else if (msg.type === 'ping') {
          ws.send(JSON.stringify({ type: 'pong' }));
        }
      } catch (e) {
        // Ignorar errores de parsing si el mensaje es binario (video frame)
        if (message instanceof Buffer || message instanceof ArrayBuffer) {
           d.viewers.forEach(function(viewerWs) {
            if (viewerWs.readyState === WebSocket.OPEN) {
              viewerWs.send(message);
            }
          });
        }
      }
    });

    ws.on('close', function() {
      d.online = false;
      d.ws = null;
      console.log('Dispositivo ' + code + ' desconectado.');
      d.viewers.forEach(function(viewerWs) {
        if (viewerWs.readyState === WebSocket.OPEN) {
          viewerWs.send(JSON.stringify({ type: 'device_offline' }));
        }
      });
    });

  } else if (role === 'viewer') {
    if (!devices.has(code)) {
      ws.close(1008, 'Dispositivo no encontrado');
      return;
    }
    const d = devices.get(code);
    d.viewers.add(ws);
    console.log('Visor conectado al dispositivo ' + code + '.');

    ws.on('message', function(message) {
      try {
        const msg = JSON.parse(message);
        if (msg.type === 'command' && d.ws && d.ws.readyState === WebSocket.OPEN) {
          d.ws.send(message);
        }
      } catch (e) {}
    });

    ws.on('close', function() {
      d.viewers.delete(ws);
      console.log('Visor desconectado del dispositivo ' + code + '.');
    });
  }
});

server.listen(PORT, function() {
  console.log('Servidor escuchando en el puerto ' + PORT);
});
