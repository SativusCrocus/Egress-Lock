"use strict";
const $ = id => document.getElementById(id);
const rule = (fqdn, binary_ref = "worker") => ({fqdn, port:443, proto:"tcp", binary_ref});
const api = rule("api.example.org");
const storage = rule("s3.us-east-1.amazonaws.com");
const policy = rules => ({schema_version:"1", rules});
const samples = [
  [policy([api]), policy([api, storage])],
  [policy([api]), {...policy([api,{cidr:"192.0.2.8/32", port:8443, proto:"tcp", binary_ref:"shell"}]),
    metadata_probes:[{dst_ip:"169.254.169.254", port:80, binary_ref:"shell"}]}],
  [policy([api]), policy([api])]
];
const commands = [
  "git clone https://github.com/SativusCrocus/Egress-Lock.git\ncd Egress-Lock\nmake build\n./bin/egress-lock probe --json",
  "./bin/egress-lock diff --lock examples/base.json --candidate examples/candidate.json",
  "# Run only a trusted workload in an isolated environment\n./bin/egress-lock learn -o candidate.json -- ./my-service\n./bin/egress-lock seal -i candidate.json"
];
function selectTab(id,index) {
  for(const btn of $(id).children) btn.setAttribute("aria-pressed", Number(btn.dataset.index)===index);
}
function normalize(r) {
  if (!r || typeof r!=="object") throw Error("Expected a rule object.");
  const field = k => {
    if (r[k] == null) return "";
    if (typeof r[k]!=="string") throw Error("Invalid field "+k);
    return r[k].trim();
  };
  const fqdn=field("fqdn").toLowerCase().replace(/\.$/,""), cidr=field("cidr");
  const proto=field("proto").toLowerCase()||"tcp", binary=field("binary_ref");
  if ((!fqdn&&!cidr)||!Number.isInteger(r.port)||r.port<1||r.port>65535)
    throw Error("Each destination needs a hostname or CIDR and a port from 1 to 65535.");
  const nat=fqdn==="s3.amazonaws.com" || fqdn.endsWith(".s3.amazonaws.com") || (fqdn.endsWith(".amazonaws.com") && (fqdn.includes(".s3.") || fqdn.startsWith("s3.") || fqdn.startsWith("dynamodb.")));
  return {key:JSON.stringify([binary,fqdn,cidr,proto,r.port]),host:[fqdn,cidr].filter(Boolean).join(" / "),transport:proto.toUpperCase()+" / "+r.port,binary:binary||"—",nat};
}
function indexPolicy(doc) {
  if (!Array.isArray(doc?.rules)|| (doc.schema_version!=null && doc.schema_version!=="1"))
    throw Error("Expected a v1 policy with a rules array.");
  return new Map(doc.rules.map(normalize).map(r=>[r.key,r]));
}
function parseCandidate(value,base) {
  const source=value.trim();
  if(!source) throw Error("Enter a candidate policy or audit events.");
  let doc;
  try { doc=JSON.parse(source); } catch {}
  if (doc && "object"===typeof doc && "rules" in doc) return doc;
  const rules=[...base.rules], metadata_probes=[];
  for (const line of source.split(/\r?\n/).filter(x=>x.trim())) {
    let e;
    if(line.trim().startsWith("{")) e=JSON.parse(line);
    else {
      const m=line.match(/\b([\w.-]+\.[a-z]{2,}|\d+(?:\.\d+){3})(?::(\d+))?/i);
      if(!m || /^[\[\]"}]/.test(line.trim())) throw Error("Unrecognised input. Check the JSON or use one hostname per line.");
      e={[/^\d+(?:\.\d+){3}$/.test(m[1])?"dst_ip":"fqdn"]:m[1],port:Number(m[2]||443),binary_ref:"raw-log"};
    }
    if(["169.254.169.254","fd00:ec2::254"].includes(e.dst_ip)||e.reason==="metadata_blocked") {
      metadata_probes.push(e);
    } else {
      if(!e.fqdn&&!e.cidr&&e.dst_ip) e.cidr=e.dst_ip+(e.dst_ip.includes(":")?"/128":"/32");
      rules.push(e);
    }
  }
  return {...policy(rules),metadata_probes};
}
let report;
function render(base,next,index=-1) {
  const a=indexPolicy(base), b=indexPolicy(next), rows=[];
  const probes=next.metadata_probes??[];
  if(!Array.isArray(probes)) throw Error("metadata_probes must be an array.");
  for(const e of probes) rows.push({...normalize({...e,fqdn:e.dst_ip||"metadata",port:e.port??80}),change:"Probe",note:"Inspect event"});
  for(const [key,r] of b) rows.push({...r,change:a.has(key)?"Same":"Added",note:r.nat?"Check NAT route":"—"});
  for(const [key,r] of a) if(!b.has(key)) rows.push({...r,nat:false,change:"Removed",note:"—"});
  rows.sort((a,b)=>Number(a.change==="Same")-Number(b.change==="Same"));
  const count=name=>rows.filter(r=>r.change===name).length;
  const warnings=new Set(rows.filter(r=>r.nat).map(r=>r.host)).size;
  $("summary").textContent="";
  for(const [title,n,cls] of [["Added rules",count("Added"),"added"],["Removed rules",count("Removed"),"removed"],["Metadata probes",probes.length,"probe"],["NAT advisories",warnings,"warn"]]) {
    const div=document.createElement("div"),num=document.createElement("b");
    num.textContent=n;
    if(n)num.className=cls;
    div.append(num,title);
    $("summary").append(div);
  }
  $("source").textContent=index<0?"LOCAL INPUT":"SAMPLE / 0"+(index+1);
  $("scenario").textContent=index<0?"Custom policy":$("samples").children[index].textContent;
  $("search").value="";
  showRows(rows);
  report={source:index<0?"local":"sample",rows};
  selectTab("samples",index);
}
function showRows(rows) {
  const query=$("search").value.toLowerCase().trim();
  const visible=rows.filter(r=>[r.change,r.host,r.transport,r.binary,r.note].some(v=>v.toLowerCase().includes(query)));
  $("rows").textContent="";
  const labels=["Change","Destination","Transport","Process","Review"];
  for(const r of visible.slice(0,500)) {
    const tr=$("rows").insertRow();
    [r.change,r.host,r.transport,r.binary,r.note].forEach((value,i)=>{
      const td=tr.insertCell();
      td.setAttribute("data-label",labels[i]);
      td.textContent=value;
    });
    tr.cells[0].className=r.change.toLowerCase();
    if(r.nat)tr.cells[4].className="warn";
  }
  $("caption").textContent=(visible.length?Math.min(500,visible.length)+" of "+rows.length+" rows":"No destinations found")+" · Export includes all rows. Review limits and defaults separately.";
}
$("search").oninput=()=>showRows(report.rows);
function sample(i) {
  const [a,b]=samples[i];
  $("base").value=JSON.stringify(a,null,2);
  $("next").value=JSON.stringify(b,null,2);
  render(a,b,i);
}
for(const btn of $("samples").children)btn.onclick=()=>sample(+btn.dataset.index);
$("edit").onclick=$("openEditor").onclick=()=>{$("error").textContent="";$("editor").showModal()};
$("close").onclick=()=>$("editor").close();
$("apply").onclick=()=>{
  try {
    const base=JSON.parse($("base").value);
    indexPolicy(base);
    render(base,parseCandidate($("next").value,base));
    $("editor").close();
    location.hash="review";
    switchView();
    $("review").scrollIntoView();
  } catch(e) { $("error").textContent=e.message; }
};
for(const name of ["base","next"]) {
  async function read(file) {
    if(!file)return;
    try {
      if(file.size>2*1024*1024) throw Error("Choose a file under 2 MiB.");
      $(name).value=await file.text();
      $("error").textContent="";
    } catch(e) { $("error").textContent=e.message; }
  }
  $(name+"File").onchange=e=>{read(e.target.files[0]);e.target.value=""};
  $(name).ondragover=e=>e.preventDefault();
  $(name).ondrop=e=>{e.preventDefault();read(e.dataTransfer.files[0])};
}
$("download").onclick=()=>{
  const link=document.createElement("a");
  link.href=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:"application/json"}));
  link.download="egress-review.json";
  link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),1000);
};
const usd=n=>n.toLocaleString("en-US",{style:"currency",currency:"USD",minimumFractionDigits:0,maximumFractionDigits:2});
function calculate(){
  const valid=$("rate").value!==""&&$("rate").validity.valid;
  const monthly=$("tb").value*$("rate").value;
  $("volume").textContent=$("tb").value+" TB";
  $("monthly").textContent=valid?usd(monthly):"Check rate";
  $("annual").textContent=valid?usd(monthly*12)+" per year":"Enter 0–100,000 with up to two decimals.";
  $("podsVal").textContent=$("pods").value;
  $("ram").textContent=($("pods").value*.06).toFixed(1)+" GB at 60 MB per sidecar";
  $("rpmVal").textContent=$("rpm").value;
  $("excess").textContent=Math.max(0,$("rpm").value-300)+" above an illustrative 300/min limit";
  const annual=$("cycle").value==="12";
  $("total").textContent=usd($("plan").value*(annual?9.6:1))+(annual?" / year":" / month");
}
for(const id of ["tb","rate","pods","rpm","cycle","plan"]) $(id).oninput=calculate;
function showCommand(i){selectTab("commands",i);$("code").textContent=commands[i];$("copy").textContent="Copy commands"}
for(const btn of $("commands").children) btn.onclick=()=>showCommand(+btn.dataset.index);
$("copy").onclick=async()=>{
  try {await navigator.clipboard.writeText($("code").textContent);$("copy").textContent="Copied"}
  catch {window.getSelection().selectAllChildren($("code"));$("copy").textContent="Selected · copy manually"}
};
function theme(light){
  document.documentElement.classList.toggle("dark",!light);
  $("theme").textContent=light?"☾":"☼";
  try{localStorage.setItem("appearance",light?"light":"dark")}catch{}
}
$("theme").onclick=()=>theme(document.documentElement.classList.contains("dark"));
try{theme(localStorage.getItem("appearance")!=="dark")}catch{}
sample(0);
showCommand(0);
calculate();

function switchView() {
  const views=["review","cost","guide","plans"];
  const id=views.includes(location.hash.slice(1))?location.hash.slice(1):"review";
  for(const view of views) {
    $(view).hidden=view!==id;
    document.querySelector('.views a[href="#'+view+'"]').setAttribute("aria-current",view===id?"page":"false");
  }
  if(location.hash) document.querySelector(".views").scrollIntoView();
}
window.addEventListener("hashchange",switchView);
switchView();

const tour = $("tour");
const film = $("film");
function playChapter(seconds) {
  film.currentTime = seconds;
  // Native controls stay available if playback requires another gesture.
  film.play().catch(() => {});
}
$("watch").onclick = () => {
  tour.showModal();
  playChapter(0);
};
$("tourClose").onclick = () => { film.pause(); tour.close(); };
tour.addEventListener("close", () => film.pause());
for (const button of $("chapters").children) {
  button.onclick = () => playChapter(Number(button.dataset.start));
}
