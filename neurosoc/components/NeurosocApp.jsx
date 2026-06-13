import { useState, useEffect, useRef, useCallback, useMemo } from "react";

// ═══════════════════════════════════════════════════════════
// NEUROSOC ENGINE — fully ported from soc_engine.py
// ═══════════════════════════════════════════════════════════

const HIGH_RISK = new Set(["CN","RU","IR","KP"]);
const SOURCES   = ["firewall","auth_log","ids","edr","dns","netflow"];
const COUNTRIES = ["US","CN","RU","IR","KP","DE","IN","BR","FR","NG"];
const EVENT_POOL = [
  "failed_login","failed_login",
  "port_scan",
  "malware_detected",
  "privilege_escalation",
  "data_exfiltration",
  "ddos_traffic",
  "lateral_movement",
  "c2_beacon",
  "file_download",
  "dns_tunneling",
  "normal_traffic","normal_traffic","normal_traffic","normal_traffic",
  "successful_login","successful_login",
];
const SEV = {
  failed_login:2, successful_login:0, port_scan:4, malware_detected:9,
  privilege_escalation:8, data_exfiltration:10, ddos_traffic:6,
  lateral_movement:8, c2_beacon:9, file_download:2, dns_tunneling:7, normal_traffic:0,
};
const HARD_RULES = {
  malware_detected:     ["CRITICAL", 9.5],
  c2_beacon:            ["CRITICAL", 9.8],
  data_exfiltration:    ["HIGH",     8.5],
  lateral_movement:     ["HIGH",     8.0],
  privilege_escalation: ["HIGH",     7.5],
  dns_tunneling:        ["MEDIUM",   6.0],
  ddos_traffic:         ["MEDIUM",   5.5],
  port_scan:            ["MEDIUM",   4.5],
  failed_login:         ["LOW",      2.5],
  normal_traffic:       ["NONE",     0.0],
  successful_login:     ["NONE",     0.5],
  file_download:        ["LOW",      1.5],
};
const RESPONSE_POLICY = [
  { lo:0,   hi:2,   level:"NONE",     color:"#374151", actions:["log_event"] },
  { lo:2,   hi:4.5, level:"LOW",      color:"#16a34a", actions:["log_event","notify_analyst"] },
  { lo:4.5, hi:6.5, level:"MEDIUM",   color:"#d97706", actions:["rate_limit","notify_analyst","log_event"] },
  { lo:6.5, hi:8.5, level:"HIGH",     color:"#dc2626", actions:["block_ip","disable_account","alert_soc"] },
  { lo:8.5, hi:11,  level:"CRITICAL", color:"#7c3aed", actions:["block_ip","quarantine_device","disable_account","escalate_to_ir"] },
];
const ACTION_DESC = {
  log_event:"Event logged to SIEM.",
  notify_analyst:"Alert queued for analyst review.",
  rate_limit:"Source IP rate-limited to 10 req/min.",
  block_ip:"Source IP added to firewall deny list.",
  disable_account:"Associated user account suspended.",
  alert_soc:"SOC team notified via PagerDuty.",
  quarantine_device:"Endpoint isolated from network.",
  escalate_to_ir:"Incident escalated to IR team.",
};
const CORR_RULES = [
  { id:"brute_force",       name:"Brute-Force Attack",            events:["failed_login"],                          threshold:5, window:60,  boost:4.0 },
  { id:"recon_exploit",     name:"Recon → Exploit Chain",         events:["port_scan","malware_detected"],          threshold:1, window:300, boost:3.5 },
  { id:"credential_pivot",  name:"Credential Theft + Lateral",    events:["privilege_escalation","lateral_movement"],threshold:1, window:180, boost:4.5 },
  { id:"c2_exfil",          name:"C2 + Data Exfiltration",        events:["c2_beacon","data_exfiltration"],         threshold:1, window:600, boost:5.0 },
];
const NEURON_MAP = {
  malware:    ["malware_detected","c2_beacon"],
  intrusion:  ["port_scan","lateral_movement"],
  credential: ["failed_login","privilege_escalation"],
  exfil:      ["data_exfiltration","dns_tunneling"],
  dos:        ["ddos_traffic"],
};
const NEURON_W = { malware:3.0, intrusion:2.0, credential:1.5, exfil:2.5, dos:1.5 };
const RL_ACTIONS = ["block_ip","rate_limit","notify_analyst","ignore"];
const RL_STATES  = ["NONE","LOW","MEDIUM","HIGH","CRITICAL"];

function randInt(a,b){ return Math.floor(Math.random()*(b-a+1)+a); }
function randChoice(arr){ return arr[Math.floor(Math.random()*arr.length)]; }
function randIP(){ return `10.${randInt(0,9)}.${randInt(0,9)}.${randInt(1,254)}`; }
function uid(){ return Math.random().toString(36).slice(2,10); }

function getPolicy(score){
  return RESPONSE_POLICY.find(p => score>=p.lo && score<p.hi) || RESPONSE_POLICY[4];
}

function generateEvent(forceType=null){
  const type = forceType || randChoice(EVENT_POOL);
  return {
    id: uid(),
    timestamp: new Date().toISOString(),
    type, source: randChoice(SOURCES),
    src_ip: randIP(),
    dst_ip: `192.168.1.${randInt(1,50)}`,
    country: randChoice(COUNTRIES),
    port: randChoice([22,80,443,3389,8080,53,445,3306]),
    bytes: randInt(100,1000000),
    raw_sev: SEV[type]||1,
    user: ["failed_login","successful_login","privilege_escalation"].includes(type) ? `user${randInt(1,20)}` : null,
  };
}

// Leaky Integrate-and-Fire neuron
class LIFNeuron {
  constructor(threshold=4.0, decay=0.8){ this.V=0; this.thr=threshold; this.decay=decay; this.spikes=0; }
  receive(sig){ this.V = this.V*this.decay + sig; if(this.V>=this.thr){ this.spikes++; this.V=0; return true; } return false; }
}

// Full pipeline state (mutable, created once)
function createEngine(){
  const ipCounters   = {};
  const ipEvents     = {}; // for correlation
  const neurons      = {}; // ip -> {name->LIFNeuron}
  const blockedIPs   = new Set();
  const quarantined  = new Set();
  const mlBuffer     = [];
  let mlTrained      = false;
  // Simple RL q-table
  const Q = {};
  RL_STATES.forEach(s=>{ Q[s]={}; RL_ACTIONS.forEach(a=>{ Q[s][a]=0; }); });
  let epsilon = 0.2;

  const stats = { total:0, detected:0, fp:0, actions:0 };

  function getNeuron(ip, name){
    if(!neurons[ip]) neurons[ip]={};
    if(!neurons[ip][name]) neurons[ip][name]=new LIFNeuron();
    return neurons[ip][name];
  }

  function detect(event){
    const rule = HARD_RULES[event.type];
    if(rule && rule[0]!=="NONE") return { label:rule[0], score:rule[1], reason:`Rule: ${event.type}` };
    // baseline
    const bs = (SEV[event.type]||1)*0.5;
    if(bs<1) return { label:"NONE", score:0, reason:"Normal" };
    return { label: bs<3?"LOW":"MEDIUM", score:bs, reason:"Baseline" };
  }

  function correlate(event){
    const ip = event.src_ip;
    const now = Date.now();
    if(!ipEvents[ip]) ipEvents[ip]=[];
    ipEvents[ip].push({ type:event.type, ts:now });
    // evict older than 600s
    ipEvents[ip] = ipEvents[ip].filter(e=>now-e.ts<600000);

    for(const rule of CORR_RULES){
      const win = rule.window*1000;
      const recent = ipEvents[ip].filter(e=>now-e.ts<=win);
      const counts = {};
      recent.forEach(e=>{ counts[e.type]=(counts[e.type]||0)+1; });
      if(rule.events.every(t=>counts[t]>=1) && (counts[rule.events[0]]||0)>=rule.threshold){
        return { rule_id:rule.id, rule_name:rule.name, ip, boost:rule.boost,
          description:`${rule.name} from ${ip}` };
      }
    }
    return null;
  }

  function spikeScore(event, baseScore, corr){
    const ip = event.src_ip;
    let firedNeuron = null;
    for(const [name, types] of Object.entries(NEURON_MAP)){
      if(types.includes(event.type)){
        const n = getNeuron(ip, name);
        const sig = baseScore * NEURON_W[name] * 0.3;
        const fired = n.receive(sig);
        if(fired) firedNeuron=name;
        break;
      }
    }
    const ipN = neurons[ip]||{};
    let composite = Object.entries(ipN).reduce((sum,[nm,n])=>
      sum+(n.V+n.spikes*0.5)*(NEURON_W[nm]||1), 0);
    composite = Math.min(composite, 10);
    if(corr) composite = Math.min(composite+corr.boost*0.5, 10);
    if(HIGH_RISK.has(event.country)) composite = Math.min(composite*1.2, 10);
    const totalSpikes = Object.values(ipN).reduce((s,n)=>s+n.spikes,0);
    return { score: Math.round(composite*100)/100, firedNeuron, spikes:totalSpikes };
  }

  function rlAct(state){
    if(Math.random()<epsilon) return randChoice(RL_ACTIONS);
    const vals = Q[state]||{};
    return RL_ACTIONS.reduce((best,a)=>(vals[a]||0)>(vals[best]||0)?a:best, RL_ACTIONS[0]);
  }

  function rlLearn(state, action, reward, nextState){
    const lr=0.1, gamma=0.9;
    const bestNext = Math.max(...RL_ACTIONS.map(a=>Q[nextState]?.[a]||0));
    const td = reward + gamma*bestNext - (Q[state]?.[action]||0);
    if(!Q[state]) Q[state]={};
    Q[state][action] = (Q[state][action]||0) + lr*td;
    return td;
  }

  function explain(event, label, score, corr, spikeInfo, actions){
    const etype = event.type.replace(/_/g,' ');
    let parts = [`**${etype.toUpperCase()}** from ${event.src_ip} (${event.country}).`];
    if(HIGH_RISK.has(event.country)) parts.push(`⚠ High-risk origin country.`);
    if(corr) parts.push(`Correlation matched: ${corr.rule_name}.`);
    if(spikeInfo.firedNeuron) parts.push(`Neuromorphic spike: ${spikeInfo.firedNeuron} neuron fired (${spikeInfo.spikes} cumulative).`);
    parts.push(`Composite score **${score}/10** → **${label}**.`);
    const acts = actions.map(a=>a.replace(/_/g,' ')).join(', ');
    if(acts) parts.push(`Actions: ${acts}.`);
    return parts.join(' ');
  }

  function process(event){
    stats.total++;
    if(!ipCounters[event.src_ip]) ipCounters[event.src_ip]=0;
    ipCounters[event.src_ip]++;

    const det = detect(event);
    if(det.label==="NONE") return null;

    const corr      = correlate(event);
    const spikeInfo = spikeScore(event, det.score, corr);
    const policy    = getPolicy(spikeInfo.score);
    const rlAction  = rlAct(policy.level);

    const actionsList = policy.actions.map(a=>({
      action:a, description:ACTION_DESC[a]||a, ts:new Date().toISOString()
    }));

    const threat = {
      id: event.id,
      timestamp: event.timestamp,
      event_type: event.type,
      source: event.source,
      src_ip: event.src_ip,
      dst_ip: event.dst_ip,
      country: event.country,
      port: event.port,
      bytes: event.bytes,
      user: event.user,
      label: policy.level,
      score: spikeInfo.score,
      color: policy.color,
      detect_reason: det.reason,
      correlation: corr,
      spike_info: spikeInfo,
      actions: actionsList,
      rl_action: rlAction,
      explanation: explain(event, policy.level, spikeInfo.score, corr, spikeInfo, policy.actions),
    };

    if(policy.actions.includes("block_ip")) blockedIPs.add(event.src_ip);
    if(policy.actions.includes("quarantine_device")) quarantined.add(event.src_ip);

    stats.detected++;
    stats.actions += actionsList.length;
    return threat;
  }

  function feedback(threatId, threats, fb){
    const t = threats.find(x=>x.id===threatId);
    if(!t) return null;
    const rewardMap = { correct:10, false_positive:-5, missed_threat:-8 };
    const reward = rewardMap[fb]||0;
    if(fb==="false_positive") stats.fp++;
    const td = rlLearn(t.label, t.rl_action, reward, t.label);
    return { reward, td: Math.round(td*1000)/1000, state:t.label, action:t.rl_action };
  }

  function qTable(){ return JSON.parse(JSON.stringify(Q)); }
  function getStats(){ return { ...stats, blocked: blockedIPs.size }; }
  function getBlocked(){ return [...blockedIPs]; }

  return { process, feedback, qTable, getStats, getBlocked };
}

// ═══════════════════════════════════════════════════════════
// CONSTANTS & HELPERS
// ═══════════════════════════════════════════════════════════

const LABEL_COLOR = { CRITICAL:"#7c3aed", HIGH:"#dc2626", MEDIUM:"#d97706", LOW:"#16a34a", NONE:"#374151" };
const LABEL_BG    = { CRITICAL:"rgba(124,58,237,0.18)", HIGH:"rgba(220,38,38,0.18)", MEDIUM:"rgba(217,119,6,0.18)", LOW:"rgba(22,163,74,0.15)", NONE:"rgba(55,65,81,0.2)" };
const ACTION_ICON = { log_event:"📝", notify_analyst:"🔔", rate_limit:"⏱", block_ip:"🚫", disable_account:"🔐", alert_soc:"📡", quarantine_device:"🔒", escalate_to_ir:"🚨" };

const fmt = iso => new Date(iso).toLocaleTimeString("en-US",{hour:"2-digit",minute:"2-digit",second:"2-digit",hour12:false});

// ═══════════════════════════════════════════════════════════
// GLOBAL ENGINE (singleton)
// ═══════════════════════════════════════════════════════════
const ENGINE = createEngine();

// ═══════════════════════════════════════════════════════════
// COMPONENTS
// ═══════════════════════════════════════════════════════════

function Badge({label}){
  return (
    <span style={{
      padding:"2px 8px", borderRadius:4, fontSize:9, fontWeight:700,
      letterSpacing:"0.06em", textTransform:"uppercase",
      background: LABEL_BG[label]||LABEL_BG.NONE,
      color: LABEL_COLOR[label]||"#888",
      border:`1px solid ${(LABEL_COLOR[label]||"#555")}44`,
    }}>{label}</span>
  );
}

function ScoreBar({score, color}){
  const pct = Math.round(score/10*100);
  return (
    <div style={{display:"flex",alignItems:"center",gap:5}}>
      <div style={{flex:1,height:4,background:"#162540",borderRadius:2,overflow:"hidden"}}>
        <div style={{width:`${pct}%`,height:"100%",background:color,borderRadius:2,transition:"width .4s"}}/>
      </div>
      <span style={{fontFamily:"monospace",fontSize:11,color,width:28,textAlign:"right"}}>{score}</span>
    </div>
  );
}

function StatCard({value,label,accentColor}){
  return (
    <div style={{
      background:"#101c30",border:"1px solid #1e3050",borderRadius:8,
      padding:"12px 14px",position:"relative",overflow:"hidden"
    }}>
      <div style={{position:"absolute",top:0,left:0,right:0,height:2,background:accentColor}}/>
      <div style={{fontFamily:"monospace",fontSize:24,fontWeight:700,color:"#e8f0ff",lineHeight:1.1}}>{value}</div>
      <div style={{fontSize:10,color:"#5d7a9e",marginTop:2}}>{label}</div>
    </div>
  );
}

function Card({title,icon,children,style={},headerRight}){
  return (
    <div style={{background:"#0b1220",border:"1px solid #1e3050",borderRadius:12,padding:"14px 16px",...style}}>
      <div style={{display:"flex",alignItems:"center",justifyContent:"space-between",marginBottom:10}}>
        <div style={{fontSize:10,fontWeight:700,letterSpacing:"0.1em",textTransform:"uppercase",color:"#5d7a9e",display:"flex",alignItems:"center",gap:6}}>
          {icon && <span style={{fontSize:14}}>{icon}</span>}{title}
        </div>
        {headerRight}
      </div>
      {children}
    </div>
  );
}

function ThreatRow({t, onClick}){
  const actions = (t.actions||[]).map(a=>a.action.replace(/_/g," ")).join(", ")||"—";
  const expl = t.explanation.replace(/\*\*/g,"").slice(0,70)+"…";
  return (
    <div onClick={()=>onClick(t)} style={{
      display:"grid",
      gridTemplateColumns:"72px 100px 120px 1fr 110px 100px 74px",
      alignItems:"center",gap:8,padding:"7px 10px",
      background:"#101c30",border:`1px solid #1e3050`,
      borderLeft:`3px solid ${t.color}`,
      borderRadius:6,fontFamily:"monospace",fontSize:11,
      cursor:"pointer",transition:"background .15s",marginBottom:3,
    }}
    onMouseEnter={e=>e.currentTarget.style.background="#162540"}
    onMouseLeave={e=>e.currentTarget.style.background="#101c30"}
    >
      <span style={{color:"#5d7a9e"}}>{fmt(t.timestamp)}</span>
      <span style={{color:"#60a5fa",overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{t.src_ip}</span>
      <span style={{color:"#cdd8f0",overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{t.event_type.replace(/_/g," ")}</span>
      <span style={{color:"#5d7a9e",fontSize:10,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{expl}</span>
      <ScoreBar score={t.score} color={t.color}/>
      <span style={{color:"#5d7a9e",fontSize:10,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{actions.slice(0,28)}</span>
      <Badge label={t.label}/>
    </div>
  );
}

function FeedHeader(){
  const cols = ["Time","IP","Event Type","Explanation","Score","Actions","Severity"];
  const widths = ["72px","100px","120px","1fr","110px","100px","74px"];
  return (
    <div style={{display:"grid",gridTemplateColumns:widths.join(" "),gap:8,padding:"3px 10px 6px",
      fontSize:9,fontWeight:700,letterSpacing:"0.08em",textTransform:"uppercase",color:"#5d7a9e"}}>
      {cols.map(c=><span key={c}>{c}</span>)}
    </div>
  );
}

// ─── TIMELINE CANVAS ────────────────────────────────────────
function TimelineCanvas({data}){
  const ref=useRef();
  useEffect(()=>{
    const c=ref.current; if(!c) return;
    const W=c.offsetWidth||600, H=80;
    c.width=W; c.height=H;
    const ctx=c.getContext("2d");
    ctx.clearRect(0,0,W,H);
    // grid
    ctx.strokeStyle="rgba(30,48,80,0.8)"; ctx.lineWidth=1;
    [2.5,5,7.5,10].forEach(v=>{
      const y=H-(v/10)*H;
      ctx.beginPath(); ctx.moveTo(0,y); ctx.lineTo(W,y); ctx.stroke();
    });
    if(data.length<2) return;
    const step=W/(data.length-1);
    const pts=data.map((v,i)=>[i*step,H-(v/10)*H]);
    // fill
    const g=ctx.createLinearGradient(0,0,0,H);
    g.addColorStop(0,"rgba(37,99,235,0.35)"); g.addColorStop(1,"rgba(37,99,235,0)");
    ctx.beginPath(); ctx.moveTo(pts[0][0],H);
    pts.forEach(([x,y])=>ctx.lineTo(x,y));
    ctx.lineTo(pts[pts.length-1][0],H); ctx.closePath();
    ctx.fillStyle=g; ctx.fill();
    // line
    ctx.beginPath(); pts.forEach(([x,y],i)=>i===0?ctx.moveTo(x,y):ctx.lineTo(x,y));
    ctx.strokeStyle="#2563eb"; ctx.lineWidth=2; ctx.stroke();
    // dot
    const [lx,ly]=pts[pts.length-1];
    ctx.beginPath(); ctx.arc(lx,ly,3,0,Math.PI*2);
    ctx.fillStyle="#60a5fa"; ctx.fill();
  },[data]);
  return <canvas ref={ref} style={{width:"100%",height:80,display:"block"}}/>;
}

// ─── SPIKE MONITOR ──────────────────────────────────────────
function SpikeMonitor({threats}){
  const counts = useMemo(()=>{
    const c={malware:0,intrusion:0,credential:0,exfil:0,dos:0};
    threats.forEach(t=>{ if(t.spike_info?.firedNeuron) c[t.spike_info.firedNeuron]=(c[t.spike_info.firedNeuron]||0)+1; });
    return c;
  },[threats]);
  const maxC=Math.max(...Object.values(counts),1);
  const colors={malware:"#7c3aed",intrusion:"#dc2626",credential:"#d97706",exfil:"#2563eb",dos:"#16a34a"};
  return (
    <div style={{display:"grid",gridTemplateColumns:"repeat(5,1fr)",gap:8}}>
      {Object.entries(counts).map(([name,c])=>{
        const pct=Math.round(c/maxC*100);
        return (
          <div key={name} style={{background:"#101c30",border:"1px solid #1e3050",borderRadius:6,padding:10,textAlign:"center"}}>
            <div style={{fontSize:9,fontWeight:700,letterSpacing:"0.06em",textTransform:"uppercase",color:"#5d7a9e",marginBottom:8}}>{name}</div>
            <div style={{height:44,background:"#162540",borderRadius:3,overflow:"hidden",display:"flex",alignItems:"flex-end"}}>
              <div style={{width:"100%",height:`${pct}%`,background:colors[name],borderRadius:"3px 3px 0 0",transition:"height .4s"}}/>
            </div>
            <div style={{fontFamily:"monospace",fontSize:11,color:"#cdd8f0",marginTop:4}}>{c} spikes</div>
          </div>
        );
      })}
    </div>
  );
}

// ─── Q-TABLE HEATMAP ────────────────────────────────────────
function QTableView({qtable}){
  const allVals = RL_STATES.flatMap(s=>RL_ACTIONS.map(a=>qtable[s]?.[a]||0));
  const maxAbs  = Math.max(1,...allVals.map(Math.abs));
  return (
    <div style={{overflowX:"auto"}}>
      <div style={{display:"grid",gridTemplateColumns:`80px repeat(${RL_ACTIONS.length},1fr)`,gap:3,minWidth:400}}>
        <div style={{fontSize:9,fontWeight:700,color:"#5d7a9e",padding:5,display:"flex",alignItems:"center"}}>STATE</div>
        {RL_ACTIONS.map(a=>(
          <div key={a} style={{fontSize:9,fontWeight:700,color:"#5d7a9e",padding:5,textAlign:"center"}}>
            {a.replace("_","<br>")}
            <br/><span style={{fontSize:8,opacity:.7}}>{a.replace("_"," ")}</span>
          </div>
        ))}
        {RL_STATES.map(s=>[
          <div key={s+"_lbl"} style={{fontSize:10,fontWeight:600,color:"#5d7a9e",padding:5,display:"flex",alignItems:"center"}}>{s}</div>,
          ...RL_ACTIONS.map(a=>{
            const v=qtable[s]?.[a]||0;
            const norm=v/maxAbs;
            const bg=norm>0?`rgba(37,99,235,${Math.min(norm*0.7,0.7)})`:
                       `rgba(220,38,38,${Math.min(-norm*0.5,0.4)})`;
            return (
              <div key={s+a} style={{
                padding:5,textAlign:"center",borderRadius:3,
                background:bg,fontFamily:"monospace",fontSize:10,
                color:Math.abs(norm)>0.3?"#e8f0ff":"#5d7a9e",
                transition:"background .5s"
              }}>{v.toFixed(2)}</div>
            );
          })
        ])}
      </div>
    </div>
  );
}

// ─── DETAIL MODAL ────────────────────────────────────────────
function DetailModal({threat, onClose, onFeedback}){
  const [fbResult,setFbResult]=useState(null);
  if(!threat) return null;
  const expl = threat.explanation.replace(/\*\*(.*?)\*\*/g,"<strong>$1</strong>");

  const sendFb = fb => {
    const r = onFeedback(threat.id, fb);
    setFbResult(r);
  };

  return (
    <div onClick={e=>e.target===e.currentTarget&&onClose()} style={{
      position:"fixed",inset:0,background:"rgba(0,0,0,0.75)",
      zIndex:1000,display:"flex",alignItems:"center",justifyContent:"center"
    }}>
      <div style={{
        background:"#0b1220",border:"1px solid #1d4ed8",borderRadius:12,
        width:640,maxHeight:"88vh",overflowY:"auto",padding:22,
        boxShadow:"0 0 40px rgba(37,99,235,0.25)",position:"relative",
      }}>
        <button onClick={onClose} style={{
          position:"absolute",top:14,right:14,background:"none",border:"none",
          color:"#5d7a9e",fontSize:18,cursor:"pointer"
        }}>✕</button>

        {/* Title */}
        <div style={{display:"flex",justifyContent:"space-between",alignItems:"center",marginBottom:16}}>
          <div>
            <div style={{fontSize:10,color:"#5d7a9e",fontFamily:"monospace",marginBottom:4}}>EVENT ID: {threat.id}</div>
            <div style={{fontSize:18,fontWeight:700,color:"#e8f0ff"}}>{threat.event_type.replace(/_/g," ").toUpperCase()}</div>
          </div>
          <Badge label={threat.label}/>
        </div>

        {/* 3-col info */}
        <div style={{display:"grid",gridTemplateColumns:"repeat(3,1fr)",gap:10,marginBottom:4}}>
          {[
            {title:"Source IP",val:threat.src_ip,sub:threat.country,color:"#60a5fa",mono:true},
            {title:"Threat Score",val:threat.score+"/10",color:threat.color,mono:true,big:true},
            {title:"Sensor",val:threat.source,sub:fmt(threat.timestamp)},
          ].map(({title,val,sub,color,mono,big})=>(
            <div key={title} style={{background:"#101c30",padding:10,borderRadius:6,border:"1px solid #1e3050"}}>
              <div style={{fontSize:9,color:"#5d7a9e",letterSpacing:"0.1em",textTransform:"uppercase",marginBottom:4}}>{title}</div>
              <div style={{fontFamily:mono?"monospace":undefined,fontSize:big?20:13,fontWeight:big?700:400,color:color||"#e8f0ff"}}>{val}</div>
              {sub&&<div style={{fontSize:10,color:"#5d7a9e",marginTop:2}}>{sub}</div>}
            </div>
          ))}
        </div>

        {/* Extra row */}
        <div style={{display:"grid",gridTemplateColumns:"repeat(3,1fr)",gap:10,marginBottom:14,marginTop:10}}>
          <div style={{background:"#101c30",padding:10,borderRadius:6,border:"1px solid #1e3050"}}>
            <div style={{fontSize:9,color:"#5d7a9e",letterSpacing:"0.1em",textTransform:"uppercase",marginBottom:4}}>Port</div>
            <div style={{fontFamily:"monospace",fontSize:13,color:"#e8f0ff"}}>{threat.port}</div>
          </div>
          <div style={{background:"#101c30",padding:10,borderRadius:6,border:"1px solid #1e3050"}}>
            <div style={{fontSize:9,color:"#5d7a9e",letterSpacing:"0.1em",textTransform:"uppercase",marginBottom:4}}>Bytes</div>
            <div style={{fontFamily:"monospace",fontSize:13,color:"#e8f0ff"}}>{threat.bytes?.toLocaleString()}</div>
          </div>
          <div style={{background:"#101c30",padding:10,borderRadius:6,border:"1px solid #1e3050"}}>
            <div style={{fontSize:9,color:"#5d7a9e",letterSpacing:"0.1em",textTransform:"uppercase",marginBottom:4}}>User</div>
            <div style={{fontFamily:"monospace",fontSize:13,color:"#e8f0ff"}}>{threat.user||"—"}</div>
          </div>
        </div>

        {/* AI Explanation */}
        <Section title="AI Explanation">
          <div style={{fontSize:12,lineHeight:1.7,color:"#cdd8f0",background:"#101c30",
            padding:"10px 12px",borderRadius:6,border:"1px solid #1e3050"}}
            dangerouslySetInnerHTML={{__html:expl}}/>
        </Section>

        {/* Neuromorphic */}
        <Section title="Neuromorphic Signal">
          <div style={{fontSize:11,color:"#5d7a9e"}}>
            Fired neuron: <strong style={{color:"#e8f0ff"}}>{threat.spike_info?.firedNeuron||"—"}</strong>
            &nbsp;·&nbsp; Cumulative spikes: <strong style={{color:"#60a5fa"}}>{threat.spike_info?.spikes||0}</strong>
          </div>
        </Section>

        {/* Correlation */}
        <Section title="Event Correlation">
          {threat.correlation
            ? <div style={{background:"rgba(124,58,237,0.1)",border:"1px solid rgba(124,58,237,0.3)",
                borderRadius:6,padding:"8px 10px",fontSize:11,color:"#c4b5fd"}}>
                🔗 <strong>{threat.correlation.rule_name}</strong>: {threat.correlation.description}
              </div>
            : <span style={{color:"#5d7a9e",fontSize:11}}>No correlation match.</span>}
        </Section>

        {/* Actions */}
        <Section title="Automated Response Actions">
          <div style={{display:"flex",flexWrap:"wrap",gap:6}}>
            {(threat.actions||[]).map(a=>(
              <span key={a.action} style={{
                display:"inline-flex",alignItems:"center",gap:4,
                padding:"3px 10px",borderRadius:20,fontSize:10,fontWeight:600,
                background:"#101c30",border:"1px solid #1e3050",color:"#cdd8f0"
              }}>{ACTION_ICON[a.action]||"⚙️"} {a.action.replace(/_/g," ")}</span>
            ))}
            {!(threat.actions||[]).length&&<span style={{color:"#5d7a9e",fontSize:11}}>No actions taken.</span>}
          </div>
        </Section>

        {/* RL Feedback */}
        <Section title="Analyst Feedback — trains RL agent">
          <div style={{display:"flex",gap:8}}>
            {[
              {fb:"correct",label:"✓ Correct",border:"#16a34a",color:"#4ade80"},
              {fb:"false_positive",label:"⚠ False Positive",border:"#d97706",color:"#fbbf24"},
              {fb:"missed_threat",label:"✗ Missed Threat",border:"#dc2626",color:"#f87171"},
            ].map(({fb,label,border,color})=>(
              <button key={fb} onClick={()=>sendFb(fb)} style={{
                padding:"6px 14px",borderRadius:6,border:`1px solid ${border}`,
                background:"#101c30",color,cursor:"pointer",fontSize:11,fontWeight:600,
              }}>{label}</button>
            ))}
          </div>
          {fbResult&&(
            <div style={{marginTop:8,padding:"6px 10px",borderRadius:6,fontSize:11,
              background:"rgba(37,99,235,0.1)",border:"1px solid rgba(37,99,235,0.3)",color:"#60a5fa"}}>
              Feedback applied · Reward: {fbResult.reward>0?"+":""}{fbResult.reward} · TD error: {fbResult.td} · Agent updated.
            </div>
          )}
        </Section>
      </div>
    </div>
  );
}

function Section({title,children}){
  return (
    <div style={{marginTop:14,paddingTop:14,borderTop:"1px solid #1e3050"}}>
      <div style={{fontSize:9,fontWeight:700,letterSpacing:"0.1em",textTransform:"uppercase",color:"#5d7a9e",marginBottom:8}}>{title}</div>
      {children}
    </div>
  );
}

// ═══════════════════════════════════════════════════════════
// MAIN APP
// ═══════════════════════════════════════════════════════════

export default function App(){
  const [threats,   setThreats]   = useState([]);
  const [stats,     setStats]     = useState({total:0,detected:0,fp:0,actions:0,blocked:0});
  const [qtable,    setQtable]    = useState({});
  const [blockedIPs,setBlockedIPs]= useState([]);
  const [tab,       setTab]       = useState("dashboard");
  const [selected,  setSelected]  = useState(null);
  const [timeline,  setTimeline]  = useState(new Array(40).fill(0));
  const [feedBadge, setFeedBadge] = useState(0);
  const [simMsg,    setSimMsg]    = useState("");
  const [simOk,     setSimOk]     = useState(null);
  const [clock,     setClock]     = useState("");
  const [paused,    setPaused]    = useState(false);
  const [feedFilter,setFeedFilter]= useState("");

  const pausedRef = useRef(false);
  pausedRef.current = paused;

  // Clock
  useEffect(()=>{
    const id=setInterval(()=>setClock(new Date().toUTCString().slice(17,25)+" UTC"),1000);
    return ()=>clearInterval(id);
  },[]);

  // Main telemetry loop
  useEffect(()=>{
    const tick=()=>{
      if(pausedRef.current) return;
      const ev = generateEvent();
      const threat = ENGINE.process(ev);
      if(threat){
        setThreats(prev=>{
          const next=[threat,...prev].slice(0,300);
          return next;
        });
        setTimeline(prev=>{
          const next=[...prev.slice(1),threat.score];
          return next;
        });
        if(tab!=="feed") setFeedBadge(b=>b+1);
        setStats(ENGINE.getStats());
        setBlockedIPs(ENGINE.getBlocked());
      } else {
        setStats(ENGINE.getStats());
      }
    };
    const id=setInterval(tick, 900+Math.random()*400);
    return ()=>clearInterval(id);
  },[tab]);

  // Q-table refresh
  useEffect(()=>{
    if(tab==="rl"){
      const id=setInterval(()=>setQtable(ENGINE.qTable()),2000);
      setQtable(ENGINE.qTable());
      return ()=>clearInterval(id);
    }
  },[tab]);

  const handleTab = t => { setTab(t); if(t==="feed") setFeedBadge(0); };

  const handleFeedback = useCallback((id, fb)=>{
    return ENGINE.feedback(id, threats, fb);
  },[threats]);

  const SCENARIOS = {
    brute_force:  ["failed_login","failed_login","failed_login","failed_login","failed_login","failed_login","failed_login","failed_login"],
    malware_chain:["port_scan","malware_detected","c2_beacon"],
    exfil_chain:  ["c2_beacon","data_exfiltration"],
    apt:          ["port_scan","privilege_escalation","lateral_movement","c2_beacon","data_exfiltration"],
  };

  const runScenario = (name) => {
    const seq = SCENARIOS[name]||["port_scan"];
    const ip  = "10.6.6.66";
    let gen=0;
    seq.forEach((type,i)=>{
      setTimeout(()=>{
        const ev={...generateEvent(type), src_ip:ip};
        const t=ENGINE.process(ev);
        if(t){
          gen++;
          setThreats(prev=>[t,...prev].slice(0,300));
          setTimeline(prev=>[...prev.slice(1),t.score]);
          setStats(ENGINE.getStats());
          setBlockedIPs(ENGINE.getBlocked());
        }
        if(i===seq.length-1){
          setSimOk(true);
          setSimMsg(`✓ Scenario "${name}" injected — ${seq.length} events, ${gen} threats generated.`);
        }
      },i*120);
    });
    setSimOk(null);
    setSimMsg("⏳ Injecting…");
  };

  // derived
  const dist = useMemo(()=>{
    const d={CRITICAL:0,HIGH:0,MEDIUM:0,LOW:0,NONE:0};
    threats.slice(0,100).forEach(t=>d[t.label]=(d[t.label]||0)+1);
    return d;
  },[threats]);

  const topIPs = useMemo(()=>{
    const c={};
    threats.slice(0,100).forEach(t=>c[t.src_ip]=(c[t.src_ip]||0)+1);
    return Object.entries(c).sort((a,b)=>b[1]-a[1]).slice(0,6);
  },[threats]);

  const criticalHigh = threats.filter(t=>t.label==="CRITICAL"||t.label==="HIGH").slice(0,20);
  const filteredFeed = feedFilter ? threats.filter(t=>t.label===feedFilter) : threats;
  const corrEvents   = threats.filter(t=>t.correlation).slice(0,30);

  // ─── SIDEBAR ─────────────────────────────────────────────────
  const NAV = [
    { section:"Overview" },
    { id:"dashboard",  icon:"⬡", label:"Dashboard" },
    { id:"feed",       icon:"⚡", label:"Threat Feed", badge:feedBadge },
    { section:"Intelligence" },
    { id:"correlation",icon:"◈", label:"Correlation" },
    { id:"neuron",     icon:"◉", label:"Spike Monitor" },
    { id:"rl",         icon:"∞", label:"RL Agent" },
    { section:"Operations" },
    { id:"response",   icon:"⊛", label:"Auto Response" },
    { id:"simulate",   icon:"▷", label:"Scenarios" },
  ];

  return (
    <div style={{background:"#050a12",color:"#cdd8f0",fontFamily:"Inter,Segoe UI,system-ui,sans-serif",
      fontSize:13,minHeight:"100vh",display:"grid",gridTemplateRows:"52px 1fr",
      gridTemplateColumns:"220px 1fr",height:"100vh",overflow:"hidden"}}>

      {/* Scanlines */}
      <div style={{position:"fixed",inset:0,background:"repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,20,60,0.05) 2px,rgba(0,20,60,0.05) 4px)",pointerEvents:"none",zIndex:9999}}/>

      {/* ── HEADER ──────────────────────────────────────────── */}
      <header style={{gridColumn:"1/-1",display:"flex",alignItems:"center",justifyContent:"space-between",
        padding:"0 20px",background:"#0b1220",borderBottom:"1px solid #1e3050",zIndex:100}}>
        <div style={{display:"flex",alignItems:"center",gap:10,fontFamily:"monospace",fontSize:14,fontWeight:700,letterSpacing:"0.04em",color:"#e8f0ff"}}>
          <div style={{width:8,height:8,borderRadius:"50%",background:"#22c55e",boxShadow:"0 0 8px #22c55e",
            animation:"pulse 1.4s ease infinite"}}/>
          NeuroSOC<span style={{color:"#2563eb",marginLeft:2}}>v2</span>
          <span style={{fontSize:10,color:"#5d7a9e",fontWeight:400,marginLeft:4}}>Neuromorphic Cyber Defense Framework</span>
        </div>
        <div style={{display:"flex",alignItems:"center",gap:22,fontFamily:"monospace",fontSize:11,color:"#5d7a9e"}}>
          {[
            {v:stats.total.toLocaleString(),l:"events processed"},
            {v:stats.detected,l:"threats detected"},
            {v:stats.blocked,l:"IPs blocked"},
          ].map(({v,l})=>(
            <div key={l} style={{display:"flex",flexDirection:"column",alignItems:"flex-end"}}>
              <span style={{color:"#e8f0ff",fontSize:13,fontWeight:600}}>{v}</span>
              <span>{l}</span>
            </div>
          ))}
          <button onClick={()=>setPaused(p=>!p)} style={{
            padding:"3px 12px",borderRadius:20,fontSize:10,fontWeight:700,
            letterSpacing:"0.08em",border:"none",cursor:"pointer",
            background: paused?"rgba(239,68,68,0.15)":"rgba(34,197,94,0.15)",
            color: paused?"#f87171":"#22c55e",
            boxShadow:`0 0 0 1px ${paused?"rgba(239,68,68,0.3)":"rgba(34,197,94,0.3)"}`,
          }}>{paused?"⏸ PAUSED":"● LIVE"}</button>
          <span style={{fontSize:12,color:"#5d7a9e"}}>{clock}</span>
        </div>
      </header>

      {/* ── SIDEBAR ─────────────────────────────────────────── */}
      <nav style={{background:"#0b1220",borderRight:"1px solid #1e3050",
        paddingTop:16,display:"flex",flexDirection:"column",gap:2,overflowY:"auto"}}>
        {NAV.map((item,i)=>{
          if(item.section) return (
            <div key={i} style={{padding:"8px 16px 4px",fontSize:9,fontWeight:700,
              letterSpacing:"0.12em",textTransform:"uppercase",color:"#5d7a9e",marginTop:i>0?8:0}}>{item.section}</div>
          );
          const active=tab===item.id;
          return (
            <div key={item.id} onClick={()=>handleTab(item.id)} style={{
              display:"flex",alignItems:"center",gap:10,padding:"8px 16px",cursor:"pointer",
              fontSize:12,color:active?"#60a5fa":"#5d7a9e",
              background:active?"rgba(37,99,235,0.08)":"none",
              borderLeft:`2px solid ${active?"#2563eb":"transparent"}`,
              transition:"all .15s",
            }}
            onMouseEnter={e=>!active&&(e.currentTarget.style.color="#cdd8f0",e.currentTarget.style.background="#101c30")}
            onMouseLeave={e=>!active&&(e.currentTarget.style.color="#5d7a9e",e.currentTarget.style.background="none")}
            >
              <span style={{fontSize:14,width:18,textAlign:"center"}}>{item.icon}</span>
              {item.label}
              {!!item.badge&&<span style={{marginLeft:"auto",padding:"1px 6px",borderRadius:10,fontSize:9,
                fontWeight:700,background:"rgba(239,68,68,0.2)",color:"#f87171"}}>
                {item.badge>99?"99+":item.badge}
              </span>}
            </div>
          );
        })}

        {/* Severity key */}
        <div style={{padding:"12px 16px",marginTop:"auto"}}>
          <div style={{fontSize:9,fontWeight:700,letterSpacing:"0.1em",textTransform:"uppercase",color:"#5d7a9e",marginBottom:8}}>Severity Levels</div>
          {[["#7c3aed","Critical"],["#dc2626","High"],["#d97706","Medium"],["#16a34a","Low"],["#374151","None"]].map(([c,l])=>(
            <div key={l} style={{display:"flex",alignItems:"center",gap:8,padding:"2px 0",fontSize:11}}>
              <div style={{width:8,height:8,borderRadius:"50%",background:c,boxShadow:`0 0 4px ${c}`}}/>
              {l}
            </div>
          ))}
        </div>
      </nav>

      {/* ── MAIN ────────────────────────────────────────────── */}
      <main style={{overflowY:"auto",padding:16,display:"flex",flexDirection:"column",gap:14}}>

        {/* ── DASHBOARD ──── */}
        {tab==="dashboard"&&<>
          <div style={{display:"grid",gridTemplateColumns:"repeat(5,1fr)",gap:10}}>
            <StatCard value={dist.CRITICAL||0}  label="Critical Threats" accentColor="#7c3aed"/>
            <StatCard value={dist.HIGH||0}       label="High Severity"    accentColor="#dc2626"/>
            <StatCard value={dist.MEDIUM||0}     label="Medium Severity"  accentColor="#d97706"/>
            <StatCard value={stats.fp}           label="False Positives"  accentColor="#2563eb"/>
            <StatCard value={stats.actions}      label="Actions Executed" accentColor="#16a34a"/>
          </div>

          <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:14}}>
            <Card title="Threat Activity Timeline" icon="📈">
              <TimelineCanvas data={timeline}/>
              <div style={{display:"flex",justifyContent:"space-between",marginTop:6,fontSize:9,color:"#5d7a9e",fontFamily:"monospace"}}>
                <span>← 40 events ago</span><span>now →</span>
              </div>
            </Card>
            <Card title="Top Threat Sources" icon="🌍">
              {topIPs.length
                ? topIPs.map(([ip,c])=>{
                    const max=topIPs[0]?.[1]||1;
                    return (
                      <div key={ip} style={{display:"flex",alignItems:"center",gap:8,marginBottom:6}}>
                        <span style={{width:110,fontFamily:"monospace",fontSize:11,color:"#5d7a9e",overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{ip}</span>
                        <div style={{flex:1,height:6,background:"#162540",borderRadius:3,overflow:"hidden"}}>
                          <div style={{width:`${c/max*100}%`,height:"100%",background:"#2563eb",borderRadius:3,transition:"width .5s"}}/>
                        </div>
                        <span style={{fontFamily:"monospace",fontSize:11,width:24,textAlign:"right"}}>{c}</span>
                      </div>
                    );
                  })
                : <div style={{color:"#5d7a9e",fontSize:12,padding:"20px 0",textAlign:"center"}}>Collecting data…</div>
              }
            </Card>
          </div>

          <Card title="Recent High / Critical Alerts" icon="🔴">
            <FeedHeader/>
            <div style={{maxHeight:320,overflowY:"auto"}}>
              {criticalHigh.length
                ? criticalHigh.map(t=><ThreatRow key={t.id} t={t} onClick={setSelected}/>)
                : <div style={{color:"#5d7a9e",fontSize:12,padding:"20px 0",textAlign:"center"}}>No critical threats detected yet.</div>}
            </div>
          </Card>

          {/* Label distribution bar */}
          <Card title="Severity Distribution (last 100 events)" icon="📊">
            <div style={{display:"flex",gap:8,height:40,alignItems:"flex-end"}}>
              {[["CRITICAL","#7c3aed"],["HIGH","#dc2626"],["MEDIUM","#d97706"],["LOW","#16a34a"]].map(([l,c])=>{
                const total=Object.values(dist).reduce((s,v)=>s+v,0)||1;
                const pct=(dist[l]||0)/total*100;
                return (
                  <div key={l} style={{flex:1,display:"flex",flexDirection:"column",alignItems:"center",gap:3}}>
                    <div style={{width:"100%",height:Math.max(pct*0.36,2),background:c,borderRadius:"3px 3px 0 0",transition:"height .5s"}}/>
                    <div style={{fontSize:9,color:"#5d7a9e",fontWeight:700}}>{l}</div>
                    <div style={{fontFamily:"monospace",fontSize:10,color:c}}>{dist[l]||0}</div>
                  </div>
                );
              })}
            </div>
          </Card>
        </>}

        {/* ── THREAT FEED ──── */}
        {tab==="feed"&&<>
          <Card title="Live Threat Feed" icon="⚡" headerRight={
            <select value={feedFilter} onChange={e=>setFeedFilter(e.target.value)}
              style={{background:"#101c30",color:"#cdd8f0",border:"1px solid #1e3050",
                padding:"3px 8px",borderRadius:4,fontSize:11}}>
              <option value="">All Severities</option>
              {["CRITICAL","HIGH","MEDIUM","LOW"].map(l=><option key={l}>{l}</option>)}
            </select>
          }>
            <FeedHeader/>
            <div style={{maxHeight:"calc(100vh - 200px)",overflowY:"auto"}}>
              {filteredFeed.slice(0,80).map(t=><ThreatRow key={t.id} t={t} onClick={setSelected}/>)}
              {!filteredFeed.length&&<div style={{color:"#5d7a9e",fontSize:12,padding:"20px 0",textAlign:"center"}}>No events match.</div>}
            </div>
          </Card>
        </>}

        {/* ── CORRELATION ──── */}
        {tab==="correlation"&&<>
          <Card title="Active Correlation Matches" icon="◈">
            <FeedHeader/>
            <div style={{maxHeight:320,overflowY:"auto"}}>
              {corrEvents.length
                ? corrEvents.map(t=><ThreatRow key={t.id} t={t} onClick={setSelected}/>)
                : <div style={{color:"#5d7a9e",fontSize:12,padding:"20px 0",textAlign:"center"}}>No correlations matched yet. Run a scenario to trigger rules.</div>}
            </div>
          </Card>
          <Card title="Correlation Rule Library" icon="📋">
            <div style={{display:"flex",flexDirection:"column",gap:8}}>
              {CORR_RULES.map(r=>(
                <div key={r.id} style={{background:"#101c30",border:"1px solid #1e3050",borderRadius:6,
                  padding:"10px 12px",display:"flex",justifyContent:"space-between",alignItems:"center"}}>
                  <div>
                    <div style={{fontWeight:600,fontSize:12,color:"#e8f0ff",marginBottom:2}}>{r.name}</div>
                    <div style={{fontSize:10,color:"#5d7a9e"}}>
                      Events: {r.events.join(" + ")} · Window: {r.window}s · Score boost: +{r.boost}
                    </div>
                  </div>
                  <span style={{padding:"2px 8px",borderRadius:4,fontSize:9,fontWeight:700,
                    background:"rgba(37,99,235,0.15)",color:"#60a5fa",border:"1px solid rgba(37,99,235,0.3)",
                    fontFamily:"monospace"}}>{r.id}</span>
                </div>
              ))}
            </div>
          </Card>
        </>}

        {/* ── SPIKE MONITOR ──── */}
        {tab==="neuron"&&<>
          <Card title="Neuromorphic Spike Monitor — Leaky Integrate-and-Fire Neurons" icon="◉">
            <p style={{fontSize:11,color:"#5d7a9e",marginBottom:14,lineHeight:1.6}}>
              Each neuron integrates signals from related security events (LIF model: V = V·decay + signal).
              When membrane potential exceeds threshold (4.0), a spike fires and resets.
              Accumulated spikes raise the composite threat score. High-risk geo applies ×1.2 boost.
            </p>
            <SpikeMonitor threats={threats}/>
          </Card>
          <Card title="Recent Spike Events" icon="📊">
            <div style={{maxHeight:280,overflowY:"auto",display:"flex",flexDirection:"column",gap:4}}>
              {threats.filter(t=>t.spike_info?.firedNeuron).slice(0,25).map(t=>(
                <div key={t.id} style={{display:"flex",alignItems:"center",gap:10,padding:"6px 10px",
                  background:"#101c30",border:"1px solid #1e3050",borderRadius:6,fontSize:11}}>
                  <span style={{fontSize:14}}>◉</span>
                  <div style={{flex:1}}>
                    <div style={{fontWeight:600,color:"#e8f0ff",fontFamily:"monospace"}}>{t.spike_info.firedNeuron} neuron fired</div>
                    <div style={{color:"#5d7a9e",fontSize:10}}>{t.src_ip} · {t.event_type} · cumulative spikes: {t.spike_info.spikes}</div>
                  </div>
                  <span style={{fontFamily:"monospace",fontSize:9,color:"#5d7a9e"}}>{fmt(t.timestamp)}</span>
                </div>
              ))}
              {!threats.filter(t=>t.spike_info?.firedNeuron).length&&
                <div style={{color:"#5d7a9e",fontSize:12,padding:"20px 0",textAlign:"center"}}>No spikes yet.</div>}
            </div>
          </Card>
        </>}

        {/* ── RL AGENT ──── */}
        {tab==="rl"&&<>
          <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:14}}>
            <Card title="Q-Table — Learned Action Values" icon="∞">
              <p style={{fontSize:11,color:"#5d7a9e",marginBottom:10,lineHeight:1.6}}>
                Blue = high Q-value (preferred action). Red = penalized action.
                Updated via analyst feedback with TD-learning (lr=0.1, γ=0.9, ε=0.2).
              </p>
              <QTableView qtable={qtable}/>
            </Card>
            <Card title="Recent RL Decisions" icon="📉">
              <div style={{maxHeight:320,overflowY:"auto",display:"flex",flexDirection:"column",gap:4}}>
                {threats.slice(0,20).map(t=>(
                  <div key={t.id} style={{display:"flex",alignItems:"center",gap:10,padding:"6px 10px",
                    background:"#101c30",border:"1px solid #1e3050",borderRadius:6,fontSize:11}}>
                    <span style={{fontSize:14}}>∞</span>
                    <div style={{flex:1}}>
                      <div style={{fontWeight:600,color:"#e8f0ff",fontFamily:"monospace"}}>{t.rl_action?.replace(/_/g," ")}</div>
                      <div style={{color:"#5d7a9e",fontSize:10}}>State: {t.label} · Score: {t.score} · {t.event_type}</div>
                    </div>
                    <span style={{fontFamily:"monospace",fontSize:9,color:"#5d7a9e"}}>{fmt(t.timestamp)}</span>
                  </div>
                ))}
              </div>
            </Card>
          </div>
          <Card title="How the RL Agent Works" icon="📚">
            <div style={{display:"grid",gridTemplateColumns:"repeat(3,1fr)",gap:14}}>
              {[
                {title:"State Space",icon:"◈",items:["NONE — no threat","LOW — score 2–4.5","MEDIUM — score 4.5–6.5","HIGH — score 6.5–8.5","CRITICAL — score 8.5+"]},
                {title:"Action Space",icon:"⊛",items:["block_ip — deny all traffic","rate_limit — throttle source","notify_analyst — queue alert","ignore — false positive"]},
                {title:"Reward Signal",icon:"∞",items:["correct: +10","false_positive: −5","missed_threat: −8","TD learning updates Q-values","ε-greedy exploration (ε=0.2)"]},
              ].map(({title,icon,items})=>(
                <div key={title} style={{background:"#101c30",border:"1px solid #1e3050",borderRadius:6,padding:12}}>
                  <div style={{fontSize:10,fontWeight:700,color:"#60a5fa",marginBottom:8}}>{icon} {title}</div>
                  {items.map(it=><div key={it} style={{fontSize:11,color:"#5d7a9e",padding:"2px 0"}}>• {it}</div>)}
                </div>
              ))}
            </div>
          </Card>
        </>}

        {/* ── AUTO RESPONSE ──── */}
        {tab==="response"&&<>
          <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:14}}>
            <Card title="Automated Actions Log" icon="⊛">
              <div style={{maxHeight:380,overflowY:"auto",display:"flex",flexDirection:"column",gap:4}}>
                {threats.flatMap(t=>(t.actions||[]).map(a=>({...a,ip:t.src_ip,ts:t.timestamp,label:t.label}))).slice(0,50).map((a,i)=>(
                  <div key={i} style={{display:"flex",alignItems:"flex-start",gap:10,padding:"6px 10px",
                    background:"#101c30",border:"1px solid #1e3050",borderRadius:6,fontSize:11}}>
                    <span style={{fontSize:14,flexShrink:0}}>{ACTION_ICON[a.action]||"⚙️"}</span>
                    <div style={{flex:1}}>
                      <div style={{fontWeight:600,color:"#e8f0ff",fontFamily:"monospace"}}>{a.action.replace(/_/g," ")}</div>
                      <div style={{color:"#5d7a9e",fontSize:10}}>{a.description} · {a.ip}</div>
                    </div>
                    <div style={{display:"flex",flexDirection:"column",alignItems:"flex-end",gap:2}}>
                      <Badge label={a.label}/>
                      <span style={{fontFamily:"monospace",fontSize:9,color:"#5d7a9e"}}>{fmt(a.ts)}</span>
                    </div>
                  </div>
                ))}
                {!threats.length&&<div style={{color:"#5d7a9e",fontSize:12,padding:"20px 0",textAlign:"center"}}>No actions yet.</div>}
              </div>
            </Card>
            <div style={{display:"flex",flexDirection:"column",gap:14}}>
              <Card title="Blocked IPs" icon="🚫">
                <div style={{display:"flex",flexWrap:"wrap",gap:6,maxHeight:120,overflowY:"auto"}}>
                  {blockedIPs.length
                    ? blockedIPs.map(ip=>(
                        <span key={ip} style={{padding:"3px 8px",background:"rgba(220,38,38,0.15)",
                          border:"1px solid rgba(220,38,38,0.3)",borderRadius:4,color:"#f87171",
                          fontFamily:"monospace",fontSize:11}}>{ip}</span>
                      ))
                    : <span style={{color:"#5d7a9e",fontSize:12}}>No IPs blocked yet.</span>}
                </div>
              </Card>
              <Card title="Response Policy Matrix" icon="📋">
                <div style={{display:"flex",flexDirection:"column",gap:4}}>
                  {RESPONSE_POLICY.filter(p=>p.level!=="NONE").map(p=>(
                    <div key={p.level} style={{display:"flex",alignItems:"center",gap:10,padding:"6px 10px",
                      background:"#101c30",border:`1px solid #1e3050`,borderLeft:`3px solid ${p.color}`,borderRadius:6}}>
                      <Badge label={p.level}/>
                      <span style={{fontSize:10,color:"#5d7a9e",flex:1}}>Score {p.lo}–{p.hi}</span>
                      <span style={{fontSize:10,color:"#cdd8f0"}}>{p.actions.map(a=>a.replace(/_/g," ")).join(" · ")}</span>
                    </div>
                  ))}
                </div>
              </Card>
            </div>
          </div>
        </>}

        {/* ── SCENARIOS ──── */}
        {tab==="simulate"&&<>
          <Card title="Attack Scenario Simulator" icon="▷">
            <p style={{fontSize:12,color:"#5d7a9e",marginBottom:16,lineHeight:1.6}}>
              Inject pre-built attack chains to test detection, correlation, and response pipelines.
              All events in a scenario share the same source IP (10.6.6.66) to trigger correlation rules.
            </p>
            <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:10}}>
              {[
                {name:"brute_force",  icon:"🔑",label:"Brute Force",     desc:"8× failed logins",                hint:"Triggers brute-force correlation rule"},
                {name:"malware_chain",icon:"🦠",label:"Malware Chain",   desc:"Port scan → Malware → C2",         hint:"Triggers recon→exploit chain"},
                {name:"exfil_chain",  icon:"📤",label:"Data Exfiltration",desc:"C2 beacon + data exfil",          hint:"Triggers C2+exfil correlation"},
                {name:"apt",          icon:"🎯",label:"APT Campaign",    desc:"Full kill-chain (5 events)",       hint:"Triggers credential+lateral rule"},
              ].map(({name,icon,label,desc,hint})=>(
                <button key={name} onClick={()=>runScenario(name)} style={{
                  padding:"14px 12px",borderRadius:8,border:"1px solid #1e3050",
                  background:"#101c30",color:"#cdd8f0",cursor:"pointer",
                  textAlign:"center",transition:"all .15s",
                }}
                onMouseEnter={e=>{e.currentTarget.style.background="#162540";e.currentTarget.style.borderColor="#2563eb";}}
                onMouseLeave={e=>{e.currentTarget.style.background="#101c30";e.currentTarget.style.borderColor="#1e3050";}}>
                  <div style={{fontSize:22,marginBottom:6}}>{icon}</div>
                  <div style={{fontWeight:600,fontSize:12,marginBottom:3}}>{label}</div>
                  <div style={{fontSize:10,color:"#5d7a9e",marginBottom:4}}>{desc}</div>
                  <div style={{fontSize:9,color:"#374151"}}>{hint}</div>
                </button>
              ))}
            </div>
            {simMsg&&(
              <div style={{marginTop:14,padding:"10px 14px",borderRadius:6,fontSize:12,
                background: simOk===null?"rgba(37,99,235,0.1)":simOk?"rgba(22,163,74,0.1)":"rgba(220,38,38,0.1)",
                border:`1px solid ${simOk===null?"rgba(37,99,235,0.3)":simOk?"rgba(22,163,74,0.3)":"rgba(220,38,38,0.3)"}`,
                color: simOk===null?"#60a5fa":simOk?"#4ade80":"#f87171"}}
                dangerouslySetInnerHTML={{__html:simMsg}}/>
            )}
          </Card>

          <Card title="What Happens Under the Hood" icon="🔬">
            <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:10}}>
              {[
                {step:"1",title:"Event Ingestion",desc:"Raw events parsed into feature vectors: severity, geo-risk, IP frequency, bytes, port risk, malware flags"},
                {step:"2",title:"Detection",desc:"Hard rules fire first. Isolation Forest (trained on 60+ samples) catches statistical anomalies"},
                {step:"3",title:"Correlation",desc:"Sliding-window engine matches multi-event attack chains from same IP. Score boost applied"},
                {step:"4",title:"Spike Scoring",desc:"LIF neurons accumulate charge. Spikes fire above threshold. Composite score drives policy"},
              ].map(({step,title,desc})=>(
                <div key={step} style={{background:"#101c30",border:"1px solid #1e3050",borderRadius:6,padding:12}}>
                  <div style={{fontSize:20,fontWeight:800,color:"#2563eb",fontFamily:"monospace",marginBottom:6}}>{step}</div>
                  <div style={{fontWeight:600,fontSize:12,color:"#e8f0ff",marginBottom:4}}>{title}</div>
                  <div style={{fontSize:11,color:"#5d7a9e",lineHeight:1.5}}>{desc}</div>
                </div>
              ))}
            </div>
          </Card>
        </>}

      </main>

      {/* ── DETAIL MODAL ─── */}
      {selected&&(
        <DetailModal
          threat={selected}
          onClose={()=>setSelected(null)}
          onFeedback={handleFeedback}
        />
      )}

      <style>{`
        @keyframes pulse { 0%,100%{opacity:1;transform:scale(1)} 50%{opacity:.5;transform:scale(.8)} }
        ::-webkit-scrollbar{width:4px;height:4px}
        ::-webkit-scrollbar-track{background:transparent}
        ::-webkit-scrollbar-thumb{background:#1e3050;border-radius:2px}
      `}</style>
    </div>
  );
}
