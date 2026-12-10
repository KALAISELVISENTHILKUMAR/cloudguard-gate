export const MAX_BYTES=4*1024*1024;
const PUBLIC=["block_public_acls","ignore_public_acls","block_public_policy","restrict_public_buckets"];
const FLAGS=["tls_only","versioning","access_logging"];
const KEYS=["name","public_access_block","default_encryption",...FLAGS];
const ENC=new Set(["SSE-S3","SSE-KMS","DSSE-KMS","UNKNOWN"]);
const match=(v,keys)=>v!==null&&typeof v==="object"&&!Array.isArray(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
export function parseSnapshot(text){
  if(typeof text!=="string"||new TextEncoder().encode(text).length>MAX_BYTES) throw Error("Use a JSON snapshot no larger than 4 MiB.");
  const tokens=/"(?:[^"\\\u0000-\u001F]|\\(?:["\\/bfnrt]|u[0-9A-Fa-f]{4}))*"|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null|[{}\[\]:,]/y;
  const space=/[ \t\r\n]*/y;
  let idx=0;
  function next(){
    space.lastIndex=idx; space.exec(text); idx=space.lastIndex;
    if(idx===text.length) return null;
    tokens.lastIndex=idx; const m=tokens.exec(text);
    if(!m) throw Error("Malformed JSON near character "+(idx+1)+".");
    idx=tokens.lastIndex; return m[0];
  }
  function value(t,depth){
    if(depth>32) throw Error("Snapshot is nested too deeply.");
    if(t==="{"){
      const obj=Object.create(null);
      let key=next();
      if(key==="}") return obj;
      while(key!==null&&key.startsWith('"')){
        const decoded=JSON.parse(key);
        if(Object.hasOwn(obj,decoded)) throw Error("Duplicate JSON property: "+decoded);
        if(next()!==":") break;
        obj[decoded]=value(next(),depth+1);
        const delim=next(); if(delim==="}") return obj;
        if(delim!==",") break; key=next();
      }
      throw Error("Malformed JSON object near character "+(idx+1)+".");
    }
    if(t==="["){
      const arr=[]; let item=next(); if(item==="]") return arr;
      for(;;){
        arr.push(value(item,depth+1));
        const delim=next(); if(delim==="]") return arr;
        if(delim!==",") break; item=next();
      }
      throw Error("Malformed JSON array near character "+(idx+1)+".");
    }
    if(t!==null&&(t.startsWith('"')||/^-?\d/.test(t)||["true","false","null"].includes(t)))return JSON.parse(t);
    throw Error("Expected a JSON value near character "+(idx+1)+".");
  }
  const parsed=value(next(),0);
  if(next()!==null) throw Error("Unexpected content after the JSON snapshot.");
  return parsed;
}
function unicodeOrder(a,b){
  const x=[...a],y=[...b]; for(let i=0;i<Math.min(x.length,y.length);i++){const delta=x[i].codePointAt(0)-y[i].codePointAt(0);if(delta)return delta;}
  return x.length-y.length;
}
export function evaluate(text){
  const snapshot=parseSnapshot(text);
  if(!match(snapshot,["buckets"])) throw Error("Expected one object with a 'buckets' property.");
  if(!Array.isArray(snapshot.buckets)||!snapshot.buckets.length) throw Error("'buckets' must be a nonempty array.");
  const seen=new Set(),findings=[];
  for(const [i,b] of snapshot.buckets.entries()){
    if(!match(b,KEYS)) throw Error("Bucket entry "+i+": wrong or missing fields.");
    if(typeof b.name!=="string"||!b.name.replace(/[\u0009-\u000D\u001C-\u0020\u0085\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]/g,"")||seen.has(b.name)) throw Error("Bucket entry "+i+": name must be nonempty and unique.");
    seen.add(b.name);
    const block=b.public_access_block;
    if(!match(block,PUBLIC)) throw Error(b.name+": expected all four Block Public Access flags.");
    if([...FLAGS.map(k=>b[k]),...PUBLIC.map(k=>block[k])].some(v=>typeof v!=="boolean")) throw Error(b.name+": flag values must be JSON booleans.");
    if(!ENC.has(b.default_encryption)) throw Error(b.name+": invalid default_encryption.");
    const add=(rule,severity,message)=>findings.push({bucket:b.name,rule,severity,message});
    const missing=PUBLIC.filter(k=>!block[k]);
    if(missing.length) add("CG-001","high","Enable bucket-level public access blocks: "+missing.join(", "));
    if(!b.tls_only) add("CG-002","high","Require HTTPS for bucket access.");
    if(!["SSE-KMS","DSSE-KMS"].includes(b.default_encryption)) add("CG-003","medium","Verify default encryption with AWS KMS meets this baseline.");
    if(!b.versioning) add("CG-004","medium","Enable object versioning where recovery is required.");
    if(!b.access_logging) add("CG-005","medium","Enable server access logging using an approved destination.");
  }
  findings.sort((a,b)=>unicodeOrder(a.bucket,b.bucket)||unicodeOrder(a.rule,b.rule));
  return {bucket_count:seen.size,finding_count:findings.length,findings};
}