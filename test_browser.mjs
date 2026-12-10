import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {readFileSync} from "node:fs";
import {fileURLToPath} from "node:url";
import {evaluate} from "./docs/policy.mjs";
const logic=readFileSync(new URL("./docs/policy.mjs",import.meta.url),"utf8");
const read=p=>readFileSync(new URL(p,import.meta.url),"utf8");
const p=read("./pass.json"),r=read("./review.json");
const fixtures=[p,r];let seed=3;
for(let j=0;j<40;j++){
  const o=JSON.parse(p); o.buckets=Array.from({length:1+j%7},(_,i)=>{
    const b=JSON.parse(p).buckets[0];b.name=["😀","ｍ","b","aa","z","c","ü"][i];
    for(const k in b.public_access_block)b.public_access_block[k]=!!(j&(1<<Object.keys(b.public_access_block).indexOf(k)));
    b.tls_only=!!(j&1);b.versioning=!!(j&4);b.access_logging=!!(j&8);
    b.default_encryption=["SSE-S3","SSE-KMS","DSSE-KMS","UNKNOWN"][(j+i)%4];return b;
  }); fixtures.push(JSON.stringify(o));
}
const py="import sys,json\nfrom cloudguard import evaluate, unique_object\nfor src in json.load(sys.stdin): print(json.dumps(evaluate(json.loads(src, object_pairs_hook=unique_object))))";
const ret=spawnSync("python3",["-c",py],{encoding:"utf8",input:JSON.stringify(fixtures),cwd:fileURLToPath(new URL(".",import.meta.url))});
assert.equal(ret.status,0,ret.stderr);
assert.deepEqual(fixtures.map(evaluate),ret.stdout.trim().split("\n").map(JSON.parse));
const bad=["{}",'{"buckets":[]}',p.replace('"tls_only": true','"tls_only": 0'),p.replace('"name":','"na\\u006de":"a", "name":'),p+"{}",p.replace("SSE-KMS","NOT-VALID"),"[".repeat(40)," ".repeat(4194305),p.replace('"tls_only": true','"tls_only": null'),p.replace('"access_logging": true','"bad_field": true')];
for(const value of bad) assert.throws(()=>evaluate(value));
class Element {
  constructor(){this.events={};this.value="";this.dataset={};this.files=[];this.children=[];}
  addEventListener(e,f){this.events[e]=f;}
  replaceChildren(){this.children=[];this.textContent="";}
  append(...elements){this.children.push(...elements);}
  click(){this.clicked=true;}
}
const m=new Map();
globalThis.document={getElementById(id){if(!m.has(id))m.set(id,new Element());return m.get(id);},createElement(){return new Element();}};
const $=id=>document.getElementById(id); const ui=read("./docs/app.mjs");
const encoded="data:text/javascript,"+encodeURIComponent(logic);
await import("data:text/javascript,"+encodeURIComponent(ui.replace('"./policy.mjs"',JSON.stringify(encoded))));
$("example-review").events.click();
assert.equal($("status").dataset.tone,"review");
assert.equal($("findings").textContent,3);
assert.equal($("download").disabled,false);
$("example-pass").events.click();
assert.equal($("status").dataset.tone,"pass");
assert.equal($("findings").textContent,0);
$("snapshot").value="bad";$("snapshot").events.input();
assert.equal($("download").disabled,true);
await new Promise(r=>setTimeout(r,325));
assert.equal($("status").dataset.tone,"error");
$("file").files=[{size:r.length,arrayBuffer:async()=>new TextEncoder().encode(r)}];
await $("file").events.change();
assert.equal($("status").dataset.tone,"review");
assert.equal($("findings").textContent,3);
let done; $("file").files=[{size:r.length,arrayBuffer:()=>new Promise(resolve=>done=resolve)}];
const wait=$("file").events.change();$("clear").events.click();done(new TextEncoder().encode(r));await wait;
assert.equal($("status").textContent,"No snapshot loaded");
assert.equal($("download").disabled,true);
console.log("42 exact Python/JS parity reports; 10 malformed cases rejected; tested example, input debounce, file selection and stale-read UI controls");
