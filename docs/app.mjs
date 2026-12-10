import {evaluate,MAX_BYTES} from "./policy.mjs";
const pass="{\n  \"buckets\": [\n    {\n      \"name\": \"example-evidence-retention\",\n      \"public_access_block\": {\n        \"block_public_acls\": true,\n        \"ignore_public_acls\": true,\n        \"block_public_policy\": true,\n        \"restrict_public_buckets\": true\n      },\n      \"tls_only\": true,\n      \"default_encryption\": \"SSE-KMS\",\n      \"versioning\": true,\n      \"access_logging\": true\n    }\n  ]\n}";
const review="{\n  \"buckets\": [\n    {\n      \"name\": \"example-build-snapshots\",\n      \"public_access_block\": {\n        \"block_public_acls\": true,\n        \"ignore_public_acls\": true,\n        \"block_public_policy\": false,\n        \"restrict_public_buckets\": true\n      },\n      \"tls_only\": true,\n      \"default_encryption\": \"SSE-S3\",\n      \"versioning\": true,\n      \"access_logging\": false\n    }\n  ]\n}";
const $=(id)=>document.getElementById(id);
const input=$("snapshot"),file=$("file"),status=$("status"),details=$("details"),download=$("download"),metrics=$("metrics");
let report=null,timer,epoch=0;
function reset(){
  clearTimeout(timer); ++epoch; report=null; download.disabled=true; metrics.hidden=true; details.replaceChildren();
}
function show(message,tone){status.textContent=message;status.dataset.tone=tone;}
function check(){
  reset();
  if(!input.value.trim()){show("No snapshot loaded","neutral");return;}
  try{report=evaluate(input.value);}catch(err){show(err.message,"error");return;}
  show(report.finding_count?"Review required":"Pass · no guardrails missing",report.finding_count?"review":"pass");
  $("buckets").textContent=report.bucket_count;
  $("findings").textContent=report.finding_count;
  $("high").textContent=report.findings.filter(x=>x.severity==="high").length;
  metrics.hidden=false; download.disabled=false;
  if(!report.findings.length){details.textContent="All five checks passed for this snapshot.";return;}
  const list=document.createElement("ul");
  for(const f of report.findings.slice(0,100)){
    const li=document.createElement("li"), head=document.createElement("strong"),body=document.createElement("span");
    li.className="finding";head.textContent=f.rule+" · "+f.severity.toUpperCase()+" · "+f.bucket;body.textContent=f.message;
    li.append(head,body);list.append(li);
  }
  details.append(list);
  if(report.finding_count>100){const p=document.createElement("p");p.textContent="Showing the first 100 findings. Download JSON for all findings.";details.append(p);}
}
function sample(text){file.value="";input.value=text;check();}
$("example-pass").addEventListener("click",()=>sample(pass));
$("example-review").addEventListener("click",()=>sample(review));
$("clear").addEventListener("click",()=>sample(""));
$("evaluate").addEventListener("click",check);
input.addEventListener("input",()=>{
  file.value="";reset();show(input.value.trim()?"Evaluating…":"No snapshot loaded","neutral");
  timer=setTimeout(check,300);
});
file.addEventListener("change",async()=>{
  const chosen=file.files[0];if(!chosen)return;
  reset();const reading=epoch;input.value="";
  if(chosen.size>MAX_BYTES){show("Use a JSON snapshot no larger than 4 MiB.","error");return;}
  show("Reading snapshot…","neutral");
  try{
    const decoded=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(await chosen.arrayBuffer());
    if(reading!==epoch)return;
    input.value=decoded;check();
  }catch{if(reading===epoch)show("Could not read this file as UTF-8. Choose a valid JSON snapshot.","error");}
});
download.addEventListener("click",()=>{
  if(!report)return;
  const a=document.createElement("a"),url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)+"\n"],{type:"application/json"}));
  a.href=url;a.download="cloudguard-report.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
});
