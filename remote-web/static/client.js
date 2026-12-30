import RFB from '/novnc/core/rfb.js';
import keysyms from '/novnc/core/input/keysymdef.js';

const tr = (de, en) => document.documentElement.lang === 'de' ? de : en;
const $ = id => document.getElementById(id);
const host = new URLSearchParams(location.search).get('host');
if (host) { $('host').textContent = host; document.title = host + ' – ' + document.title; }
let rfb, lastClip = '', ended = false;

function show(text, again) { $('statustext').textContent = text; $('again').hidden = !again; $('status').hidden = false; }

function open() {
  show(tr('Sitzung wird gestartet …', 'Starting session …'), false);
  rfb = new RFB($('screen'), 'wss://' + location.host + '/ws');
  rfb.resizeSession = true;      // the desktop follows the browser window
  rfb.scaleViewport = true;
  rfb.background = '#0b1120';
  rfb.qualityLevel = 7;
  rfb.addEventListener('connect', () => { $('status').hidden = true; rfb.focus(); pushClipboard(); });
  rfb.addEventListener('disconnect', () => ended || show(tr('Die Verbindung zur Sitzung ist unterbrochen.', 'The connection to the session was interrupted.'), true));
  rfb.addEventListener('clipboard', e => {
    lastClip = $('cliptext').value = e.detail.text;
    navigator.clipboard?.writeText(e.detail.text).catch(() => {});
  });
}

// Copies the local clipboard into the session when the window gets the focus (browsers ask for permission once)
async function pushClipboard() {
  try {
    const text = await navigator.clipboard.readText();
    if (text && text !== lastClip) { lastClip = text; rfb.clipboardPasteFrom(text); }
  } catch { /* not allowed: the clipboard window still works */ }
}
window.addEventListener('focus', pushClipboard);

$('again').onclick = open;
$('toggle').onclick = () => { $('menu').hidden = !$('menu').hidden; };
$('full').onclick = () => document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen();
$('clip').onclick = () => $('clipbox').showModal();
$('clipsend').onclick = () => { lastClip = $('cliptext').value; rfb.clipboardPasteFrom(lastClip); };
$('end').onclick = async () => { ended = true; await fetch('/end', { method: 'POST' }); show(tr('Sitzung beendet.', 'Session ended.'), true); };

// On-screen keyboard of phones and tablets: typed characters are sent one by one
const touch = $('touch'), filler = '__';
const reset = () => { touch.value = filler; touch.setSelectionRange(filler.length, filler.length); };
$('keyboard').onclick = () => { reset(); touch.focus(); };
touch.addEventListener('input', () => {
  const value = touch.value;
  if (value.length < filler.length) rfb.sendKey(0xff08, 'Backspace');
  else for (const c of value.slice(filler.length)) rfb.sendKey(c === '\n' ? 0xff0d : keysyms.lookup(c.codePointAt(0)), null);
  reset();
});

// Used by the key bar of the Android app
const combos = {
  WIN: [['Super_L', 'MetaLeft']], ESC: [['Escape', 'Escape']], TAB: [['Tab', 'Tab']], ENTER: [['Return', 'Enter']],
  ALTTAB: [['Alt_L', 'AltLeft'], ['Tab', 'Tab']], CTRLC: [['Control_L', 'ControlLeft'], ['c', 'KeyC']], CTRLV: [['Control_L', 'ControlLeft'], ['v', 'KeyV']],
};
const codes = { Super_L: 0xffeb, Escape: 0xff1b, Tab: 0xff09, Return: 0xff0d, Alt_L: 0xffe9, Control_L: 0xffe3, c: 0x63, v: 0x76 };
window.crmmRemote = {
  key(name) {
    if (name === 'CAD') return rfb.sendCtrlAltDel();
    const keys = combos[name] || [];
    for (const [key, code] of keys) rfb.sendKey(codes[key], code, true);
    for (const [key, code] of [...keys].reverse()) rfb.sendKey(codes[key], code, false);
  },
  text(text, paste) {
    lastClip = $('cliptext').value = text;
    rfb.clipboardPasteFrom(text);
    if (paste) setTimeout(() => this.key('CTRLV'), 500);   // the clipboard has to reach the remote device first
  },
};

open();
