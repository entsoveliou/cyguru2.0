"use client";
import { useState, useRef, useEffect } from "react";
import { BrainCircuit, Send, Trash2, Zap, User, AlertTriangle } from "lucide-react";
import { api } from "@/lib/api";

const C = { card:"#131D2D",secondary:"#182438",border:"#243247",critical:"#EF4444",high:"#F97316",medium:"#F59E0B",low:"#3B82F6",healthy:"#22C55E",accent:"#3B82F6",txPrimary:"#E5E7EB",txSecondary:"#94A3B8",txMuted:"#64748B" };

interface Msg { role:"user"|"assistant"; content:string; ts:string; }
interface ChatStatus { provider:string; model:string; ready:boolean; error?:string; }

const QUICK_PROMPTS = [
  "What does a Wazuh alert level 10+ mean and how should I respond?",
  "Explain MITRE technique T1078 (Valid Accounts) and indicators to watch for.",
  "What are the most important Wazuh rules to monitor for ransomware activity?",
  "Walk me through investigating a privilege escalation alert step by step.",
  "What is the difference between Wazuh FIM and SCA modules?",
  "How do I interpret a syscheck alert and determine if it is malicious?",
  "What network ports and traffic patterns indicate C2 communication?",
  "Explain lateral movement techniques and how Wazuh detects them.",
];

function MarkdownText({ text }: { text: string }) {
  const html = text
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/`([^`]+)`/g, '<code style="background:#060C15;padding:1px 5px;border-radius:3px;color:#86EFAC;font-size:11px">$1</code>')
    .replace(/\*\*([^*]+)\*\*/g, '<strong style="color:#E5E7EB">$1</strong>')
    .replace(/\n/g, "<br/>");
  return <span dangerouslySetInnerHTML={{ __html: html }}/>;
}

export default function AIAnalystPage() {
  const [messages, setMessages]   = useState<Msg[]>([]);
  const [input, setInput]         = useState("");
  const [streaming, setStreaming] = useState(false);
  const [status, setStatus]       = useState<ChatStatus|null>(null);
  const [currentReply, setCurrentReply] = useState("");
  const bottomRef  = useRef<HTMLDivElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    api.get<ChatStatus>("/chat/status").then(setStatus).catch(()=>{});
  }, []);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior:"smooth" });
  }, [messages, currentReply]);

  async function send(text?: string) {
    const content = (text ?? input).trim();
    if (!content || streaming) return;
    setInput("");

    const userMsg: Msg = { role:"user", content, ts: new Date().toISOString() };
    const history = [...messages, userMsg];
    setMessages(history);
    setStreaming(true);
    setCurrentReply("");

    const token = localStorage.getItem("access_token");
    let accumulated = "";

    try {
      const resp = await fetch("/api/v1/chat/stream", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
        body: JSON.stringify({ messages: history.map(m => ({ role: m.role, content: m.content })) }),
      });

      const reader = resp.body!.getReader();
      const decoder = new TextDecoder();

      outer: while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const chunk = decoder.decode(value);
        for (const line of chunk.split("\n")) {
          if (!line.startsWith("data: ")) continue;
          try {
            const ev = JSON.parse(line.slice(6));
            if (ev.content) { accumulated += ev.content; setCurrentReply(accumulated); }
            if (ev.done || ev.error) {
              if (ev.error) accumulated = `Error: ${ev.error}`;
              break outer;
            }
          } catch { /* skip malformed */ }
        }
      }
    } catch (err) {
      accumulated = `Connection error: ${(err as Error).message}`;
    }

    setMessages(prev => [...prev, { role:"assistant", content:accumulated, ts: new Date().toISOString() }]);
    setCurrentReply("");
    setStreaming(false);
  }

  function clear() {
    if (streaming) return;
    setMessages([]); setCurrentReply(""); setInput("");
  }

  return (
    <div style={{ padding:"20px 24px",display:"flex",flexDirection:"column",gap:"12px",height:"calc(100vh - 60px)" }}>
      {/* Header */}
      <div style={{ display:"flex",justifyContent:"space-between",alignItems:"center",flexShrink:0 }}>
        <div style={{ display:"flex",alignItems:"center",gap:"10px" }}>
          <div style={{ width:"38px",height:"38px",borderRadius:"10px",background:`${C.accent}1a`,border:`1px solid ${C.accent}30`,display:"flex",alignItems:"center",justifyContent:"center" }}>
            <BrainCircuit size={20} style={{ color:C.accent }}/>
          </div>
          <div>
            <h1 style={{ fontSize:"17px",fontWeight:800,color:C.txPrimary,margin:0 }}>AI Analyst</h1>
            <p style={{ fontSize:"12px",color:C.txMuted,margin:0 }}>CyAI · Cybersecurity intelligence assistant</p>
          </div>
        </div>
        <div style={{ display:"flex",gap:"8px",alignItems:"center" }}>
          {status && (
            <div style={{ display:"flex",alignItems:"center",gap:"5px",padding:"4px 10px",background:status.ready?`${C.healthy}18`:`${C.medium}18`,borderRadius:"5px",border:`1px solid ${status.ready?C.healthy:C.medium}30` }}>
              <div style={{ width:"6px",height:"6px",borderRadius:"50%",background:status.ready?C.healthy:C.medium }}/>
              <span style={{ fontSize:"10px",color:status.ready?C.healthy:C.medium,fontWeight:600 }}>{status.provider} · {status.model}</span>
            </div>
          )}
          <button onClick={clear} disabled={streaming||messages.length===0}
            style={{ display:"flex",alignItems:"center",gap:"5px",padding:"7px 12px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"6px",color:messages.length===0?C.border:C.txMuted,fontSize:"11px",cursor:messages.length===0||streaming?"default":"pointer",fontFamily:"inherit" }}>
            <Trash2 size={12}/> Clear
          </button>
        </div>
      </div>

      {/* Not-ready warning */}
      {status && !status.ready && (
        <div style={{ display:"flex",gap:"8px",padding:"10px 12px",background:`${C.medium}0d`,border:`1px solid ${C.medium}30`,borderRadius:"6px",flexShrink:0 }}>
          <AlertTriangle size={13} style={{ color:C.medium,flexShrink:0,marginTop:"1px" }}/>
          <span style={{ fontSize:"11px",color:C.txSecondary,lineHeight:1.6 }}>
            {status.provider === "anthropic"
              ? "ANTHROPIC_API_KEY not set. Add it to your .env file to enable AI Analyst."
              : `Ollama is not reachable. Start Ollama or add ANTHROPIC_API_KEY to .env to use the Claude API instead.`}
          </span>
        </div>
      )}

      {/* Chat area */}
      <div style={{ flex:1,background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",display:"flex",flexDirection:"column",overflow:"hidden",minHeight:0 }}>
        <div style={{ flex:1,overflowY:"auto",padding:"16px",display:"flex",flexDirection:"column",gap:"12px" }}>
          {messages.length === 0 && !streaming && (
            <div style={{ display:"flex",flexDirection:"column",alignItems:"center",justifyContent:"center",height:"100%",gap:"20px" }}>
              <BrainCircuit size={40} style={{ color:`${C.accent}50` }}/>
              <div style={{ textAlign:"center" }}>
                <div style={{ fontSize:"14px",fontWeight:700,color:C.txPrimary,marginBottom:"6px" }}>Ask CyAI anything</div>
                <div style={{ fontSize:"12px",color:C.txMuted }}>Cybersecurity analysis, threat investigation, alert triage</div>
              </div>
              <div style={{ display:"grid",gridTemplateColumns:"1fr 1fr",gap:"8px",maxWidth:"520px",width:"100%" }}>
                {QUICK_PROMPTS.slice(0,4).map((p,i)=>(
                  <button key={i} onClick={()=>send(p)}
                    style={{ padding:"10px 12px",background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txSecondary,fontSize:"11px",cursor:"pointer",fontFamily:"inherit",textAlign:"left",lineHeight:1.5 }}>
                    <Zap size={10} style={{ color:C.accent,marginRight:"5px",verticalAlign:"middle" }}/>{p}
                  </button>
                ))}
              </div>
            </div>
          )}

          {messages.map((m,i) => (
            <div key={i} style={{ display:"flex",flexDirection:m.role==="user"?"row-reverse":"row",gap:"8px",alignItems:"flex-start" }}>
              <div style={{ width:"28px",height:"28px",borderRadius:"7px",background:m.role==="user"?`${C.accent}18`:`${C.low}18`,border:`1px solid ${m.role==="user"?C.accent:C.low}30`,display:"flex",alignItems:"center",justifyContent:"center",flexShrink:0 }}>
                {m.role==="user"?<User size={12} style={{ color:C.accent }}/>:<BrainCircuit size={12} style={{ color:C.low }}/>}
              </div>
              <div style={{ maxWidth:"80%",background:m.role==="user"?`${C.accent}12`:C.secondary,border:`1px solid ${m.role==="user"?C.accent+"30":C.border}`,borderRadius:m.role==="user"?"10px 2px 10px 10px":"2px 10px 10px 10px",padding:"10px 13px" }}>
                <div style={{ fontSize:"12px",color:C.txPrimary,lineHeight:1.7 }}>
                  <MarkdownText text={m.content}/>
                </div>
                <div style={{ fontSize:"9px",color:C.txMuted,marginTop:"4px" }}>{new Date(m.ts).toLocaleTimeString()}</div>
              </div>
            </div>
          ))}

          {/* Streaming response */}
          {streaming && (
            <div style={{ display:"flex",gap:"8px",alignItems:"flex-start" }}>
              <div style={{ width:"28px",height:"28px",borderRadius:"7px",background:`${C.low}18`,border:`1px solid ${C.low}30`,display:"flex",alignItems:"center",justifyContent:"center",flexShrink:0 }}>
                <BrainCircuit size={12} style={{ color:C.low }}/>
              </div>
              <div style={{ maxWidth:"80%",background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"2px 10px 10px 10px",padding:"10px 13px" }}>
                {currentReply ? (
                  <div style={{ fontSize:"12px",color:C.txPrimary,lineHeight:1.7 }}>
                    <MarkdownText text={currentReply}/>
                    <span style={{ display:"inline-block",width:"8px",height:"14px",background:C.accent,marginLeft:"2px",verticalAlign:"middle" }}/>
                  </div>
                ) : (
                  <div style={{ display:"flex",gap:"4px",alignItems:"center" }}>
                    {[0,1,2].map(i=><div key={i} style={{ width:"6px",height:"6px",borderRadius:"50%",background:C.accent }}/>)}
                  </div>
                )}
              </div>
            </div>
          )}
          <div ref={bottomRef}/>
        </div>

        {/* Input */}
        <div style={{ borderTop:`1px solid ${C.border}`,padding:"12px 14px",display:"flex",gap:"8px",alignItems:"flex-end",flexShrink:0 }}>
          <div style={{ flex:1,position:"relative" }}>
            <textarea
              ref={textareaRef}
              value={input}
              onChange={e=>setInput(e.target.value)}
              onKeyDown={e=>{ if(e.key==="Enter"&&!e.shiftKey){ e.preventDefault(); send(); } }}
              placeholder="Ask CyAI a question… (Enter to send, Shift+Enter for newline)"
              rows={1}
              style={{ width:"100%",background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"7px",padding:"9px 12px",fontSize:"12px",color:C.txPrimary,outline:"none",fontFamily:"inherit",resize:"none",lineHeight:1.5,boxSizing:"border-box",maxHeight:"120px",overflowY:"auto" }}
              onInput={e=>{ const t = e.currentTarget; t.style.height="auto"; t.style.height=t.scrollHeight+"px"; }}
            />
          </div>
          <button onClick={()=>send()} disabled={!input.trim()||streaming}
            style={{ padding:"9px 14px",background:(!input.trim()||streaming)?C.secondary:C.accent,border:`1px solid ${(!input.trim()||streaming)?C.border:C.accent}`,borderRadius:"7px",color:(!input.trim()||streaming)?C.txMuted:"#fff",cursor:(!input.trim()||streaming)?"default":"pointer",display:"flex",alignItems:"center",gap:"5px",fontSize:"11px",fontWeight:600,fontFamily:"inherit",flexShrink:0,transition:"all 0.15s" }}>
            <Send size={13}/> Send
          </button>
        </div>
      </div>

      {/* Quick prompts strip when in conversation */}
      {messages.length > 0 && (
        <div style={{ display:"flex",gap:"6px",flexWrap:"wrap",flexShrink:0 }}>
          {QUICK_PROMPTS.slice(4).map((p,i)=>(
            <button key={i} onClick={()=>send(p)} disabled={streaming}
              style={{ padding:"5px 10px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"5px",color:C.txMuted,fontSize:"10px",cursor:streaming?"default":"pointer",fontFamily:"inherit",whiteSpace:"nowrap",overflow:"hidden",textOverflow:"ellipsis",maxWidth:"260px" }}>
              {p}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
