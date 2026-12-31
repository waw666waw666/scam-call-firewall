// Scam-Call Firewall voice handler (no deps). Twilio trial Media Streams/Gather route:
// POST /voice -> TwiML <Gather input="speech"> ; POST /assess (SpeechResult) -> spoken verdict.
import http from 'node:http';
import { assess } from './risk.mjs';
const esc=s=>String(s).replace(/[<>&'"]/g,c=>({'<':'&lt;','>':'&gt;','&':'&amp;',"'":'&apos;','"':'&quot;'}[c]));
export function twiml(body){return `<?xml version="1.0" encoding="UTF-8"?><Response>${body}</Response>`;}
export function voiceTwiml(){return twiml(`<Say voice="Polly.Joanna">This call is screened by Scam Call Firewall. Please state who you are and why you are calling.</Say><Gather input="speech" action="/assess" method="POST" speechTimeout="auto" timeout="8"><Say voice="Polly.Joanna">Go ahead.</Say></Gather><Say voice="Polly.Joanna">No statement received. Goodbye.</Say>`);}
export function assessTwiml(text){const r=assess(text||'');const line=r.verdict==='HIGH'?`Warning. This call scored ${r.score} out of 100, high scam risk. ${r.advice}`:r.verdict==='MEDIUM'?`Caution. This call scored ${r.score} out of 100, medium risk. ${r.advice}`:`This call scored ${r.score} out of 100, low risk. ${r.advice}`;return twiml(`<Say voice="Polly.Joanna">${esc(line)}</Say><Hangup/>`);}
if(import.meta.url===`file://${process.argv[1]}`){
 const srv=http.createServer((req,res)=>{let b='';let tooBig=false;req.on('data',c=>{b+=c;if(b.length>65536&&!tooBig){tooBig=true;res.writeHead(413);res.end('payload too large');req.destroy();}});req.on('end',()=>{if(tooBig)return;
   if(req.url==='/voice'&&req.method==='POST'){res.writeHead(200,{'Content-Type':'text/xml'});res.end(voiceTwiml());}
   else if(req.url==='/assess'&&req.method==='POST'){const p=new URLSearchParams(b);res.writeHead(200,{'Content-Type':'text/xml'});res.end(assessTwiml(p.get('SpeechResult')||''));}
   else if(req.url==='/health'){res.writeHead(200,{'Content-Type':'application/json'});res.end('{"ok":true}');}
   else{res.writeHead(404);res.end('not found');}});});
 srv.listen(process.env.PORT||8787,()=>console.log('listening',process.env.PORT||8787));}
