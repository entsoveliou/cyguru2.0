"use client";

import { useState, useRef, useEffect, useCallback } from "react";
import { BrainCircuit, Minus, X, Send, ChevronUp, RotateCcw } from "lucide-react";

const C = {
  card: "#131D2D", secondary: "#182438", border: "#243247",
  accent: "#3B82F6", txPrimary: "#E5E7EB", txSecondary: "#94A3B8", txMuted: "#64748B",
  bg: "#090E18",
};

type Msg = { role: "user" | "assistant"; content: string };
type ChatState = "closed" | "minimized" | "open";

const WELCOME = "Ask me about alerts, MITRE techniques, incident response steps, or anything security-related.";

function bubble(role: "user" | "assistant") {
  return {
    maxWidth: "86%",
    padding: "8px 12px",
    borderRadius: role === "user" ? "14px 14px 3px 14px" : "14px 14px 14px 3px",
    background: role === "user" ? C.accent : C.secondary,
    color: C.txPrimary,
    fontSize: "13px",
    lineHeight: "1.55",
    wordBreak: "break-word" as const,
    whiteSpace: "pre-wrap" as const,
  };
}

export default function FloatingChat() {
  const [chatState, setChatState] = useState<ChatState>("closed");
  const [messages, setMessages] = useState<Msg[]>([]);
  const [input, setInput] = useState("");
  const [streaming, setStreaming] = useState(false);
  const [currentReply, setCurrentReply] = useState("");
  const [unread, setUnread] = useState(0);
  const scrollRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, currentReply]);

  useEffect(() => {
    if (chatState === "open") {
      setUnread(0);
      setTimeout(() => inputRef.current?.focus(), 50);
    }
  }, [chatState]);

  const send = useCallback(async () => {
    if (!input.trim() || streaming) return;
    const text = input.trim();
    setInput("");
    const userMsg: Msg = { role: "user", content: text };
    const history: Msg[] = [...messages, userMsg];
    setMessages(history);
    setStreaming(true);
    setCurrentReply("");

    const token = typeof window !== "undefined" ? localStorage.getItem("access_token") : "";
    try {
      const resp = await fetch("/api/v1/chat/stream", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ messages: history }),
      });

      if (!resp.ok || !resp.body) {
        throw new Error(`HTTP ${resp.status}`);
      }

      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let reply = "";
      let buffer = "";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split("\n");
        buffer = lines.pop() ?? "";
        for (const line of lines) {
          if (!line.startsWith("data: ")) continue;
          try {
            const d = JSON.parse(line.slice(6));
            if (d.content) {
              reply += d.content;
              setCurrentReply(reply);
            }
            if (d.done || d.error) {
              const finalContent = d.error ? `Error: ${d.error}` : reply;
              setMessages(prev => [...prev, { role: "assistant", content: finalContent }]);
              setCurrentReply("");
              setStreaming(false);
              if (chatState !== "open") setUnread(u => u + 1);
            }
          } catch { /* skip bad lines */ }
        }
      }
    } catch (err) {
      setMessages(prev => [...prev, { role: "assistant", content: "Could not reach CyAI — check that Ollama or Anthropic is configured." }]);
      setCurrentReply("");
      setStreaming(false);
    }
  }, [input, streaming, messages, chatState]);

  // ── FAB (closed) ────────────────────────────────────────────────────────────
  if (chatState === "closed") {
    return (
      <button
        onClick={() => setChatState("open")}
        title="Open CyAI Analyst"
        style={{
          position: "fixed", bottom: "24px", right: "24px", zIndex: 9999,
          width: "52px", height: "52px", borderRadius: "50%",
          background: C.accent, border: "none", cursor: "pointer",
          display: "flex", alignItems: "center", justifyContent: "center",
          boxShadow: "0 4px 24px rgba(59,130,246,0.45)",
          transition: "transform 0.15s, box-shadow 0.15s",
        }}
        onMouseEnter={e => { (e.currentTarget as HTMLButtonElement).style.transform = "scale(1.08)"; (e.currentTarget as HTMLButtonElement).style.boxShadow = "0 6px 32px rgba(59,130,246,0.6)"; }}
        onMouseLeave={e => { (e.currentTarget as HTMLButtonElement).style.transform = "scale(1)"; (e.currentTarget as HTMLButtonElement).style.boxShadow = "0 4px 24px rgba(59,130,246,0.45)"; }}
      >
        <BrainCircuit size={24} color="#fff" />
        {unread > 0 && (
          <div style={{
            position: "absolute", top: "2px", right: "2px",
            width: "18px", height: "18px", borderRadius: "50%",
            background: "#EF4444", color: "#fff", fontSize: "10px",
            fontWeight: 700, display: "flex", alignItems: "center", justifyContent: "center",
            border: `2px solid ${C.bg}`,
          }}>{unread}</div>
        )}
      </button>
    );
  }

  // ── Minimized tab ────────────────────────────────────────────────────────────
  if (chatState === "minimized") {
    return (
      <div style={{
        position: "fixed", bottom: "0", right: "80px", zIndex: 9999,
        background: C.card, border: `1px solid ${C.border}`, borderBottom: "none",
        borderRadius: "10px 10px 0 0", padding: "9px 16px",
        display: "flex", alignItems: "center", gap: "10px",
        boxShadow: "0 -4px 24px rgba(0,0,0,0.35)", cursor: "pointer",
      }}
        onClick={() => setChatState("open")}
      >
        <BrainCircuit size={16} color={C.accent} />
        <span style={{ color: C.txPrimary, fontSize: "13px", fontWeight: 600 }}>CyAI Analyst</span>
        {unread > 0 && (
          <div style={{
            background: "#EF4444", color: "#fff", fontSize: "10px", fontWeight: 700,
            width: "16px", height: "16px", borderRadius: "50%",
            display: "flex", alignItems: "center", justifyContent: "center",
          }}>{unread}</div>
        )}
        <div style={{ width: "1px", height: "14px", background: C.border }} />
        <button
          onClick={e => { e.stopPropagation(); setChatState("open"); }}
          style={{ background: "none", border: "none", cursor: "pointer", color: C.txSecondary, display: "flex", padding: "2px" }}>
          <ChevronUp size={15} />
        </button>
        <button
          onClick={e => { e.stopPropagation(); setChatState("closed"); }}
          style={{ background: "none", border: "none", cursor: "pointer", color: C.txMuted, display: "flex", padding: "2px" }}>
          <X size={14} />
        </button>
      </div>
    );
  }

  // ── Open panel ────────────────────────────────────────────────────────────────
  return (
    <div style={{
      position: "fixed", bottom: "24px", right: "24px", zIndex: 9999,
      width: "390px", height: "540px",
      display: "flex", flexDirection: "column",
      background: C.card, border: `1px solid ${C.border}`, borderRadius: "14px",
      boxShadow: "0 12px 48px rgba(0,0,0,0.6)",
      overflow: "hidden",
    }}>
      {/* Header */}
      <div style={{
        display: "flex", alignItems: "center", gap: "10px",
        padding: "12px 16px", borderBottom: `1px solid ${C.border}`,
        background: C.secondary, flexShrink: 0,
      }}>
        <div style={{
          width: "30px", height: "30px", borderRadius: "8px",
          background: `${C.accent}22`, border: `1px solid ${C.accent}44`,
          display: "flex", alignItems: "center", justifyContent: "center",
        }}>
          <BrainCircuit size={16} color={C.accent} />
        </div>
        <div style={{ flex: 1 }}>
          <div style={{ color: C.txPrimary, fontWeight: 700, fontSize: "13px" }}>CyAI Analyst</div>
          <div style={{ color: C.txMuted, fontSize: "10px" }}>Powered by {typeof window !== "undefined" && "Ollama · llama3"}</div>
        </div>
        {messages.length > 0 && (
          <button
            onClick={() => setMessages([])}
            title="Clear conversation"
            style={{ background: "none", border: "none", cursor: "pointer", color: C.txMuted, display: "flex", padding: "4px" }}>
            <RotateCcw size={13} />
          </button>
        )}
        <button
          onClick={() => setChatState("minimized")}
          title="Minimize"
          style={{ background: "none", border: "none", cursor: "pointer", color: C.txMuted, display: "flex", padding: "4px" }}>
          <Minus size={15} />
        </button>
        <button
          onClick={() => setChatState("closed")}
          title="Close"
          style={{ background: "none", border: "none", cursor: "pointer", color: C.txMuted, display: "flex", padding: "4px" }}>
          <X size={15} />
        </button>
      </div>

      {/* Messages */}
      <div
        ref={scrollRef}
        style={{
          flex: 1, overflowY: "auto", padding: "14px",
          display: "flex", flexDirection: "column", gap: "10px",
        }}>
        {messages.length === 0 && (
          <div style={{ textAlign: "center", marginTop: "60px", padding: "0 16px" }}>
            <div style={{
              width: "52px", height: "52px", borderRadius: "14px",
              background: `${C.accent}18`, border: `1px solid ${C.accent}30`,
              display: "flex", alignItems: "center", justifyContent: "center",
              margin: "0 auto 14px",
            }}>
              <BrainCircuit size={26} color={C.accent} />
            </div>
            <div style={{ color: C.txSecondary, fontSize: "13px", fontWeight: 600, marginBottom: "6px" }}>CyAI Analyst</div>
            <div style={{ color: C.txMuted, fontSize: "12px", lineHeight: "1.6" }}>{WELCOME}</div>
          </div>
        )}

        {messages.map((m, i) => (
          <div key={i} style={{ display: "flex", justifyContent: m.role === "user" ? "flex-end" : "flex-start" }}>
            <div style={bubble(m.role)}>{m.content}</div>
          </div>
        ))}

        {streaming && (
          <div style={{ display: "flex", justifyContent: "flex-start" }}>
            <div style={bubble("assistant")}>
              {currentReply
                ? <>{currentReply}<span style={{ opacity: 0.4, fontStyle: "normal" }}>▍</span></>
                : <span style={{ color: C.txMuted, fontSize: "12px" }}>Thinking<span style={{ opacity: 0.5 }}>…</span></span>
              }
            </div>
          </div>
        )}
      </div>

      {/* Input */}
      <div style={{
        padding: "10px 12px", borderTop: `1px solid ${C.border}`,
        display: "flex", gap: "8px", flexShrink: 0,
        background: C.secondary,
      }}>
        <input
          ref={inputRef}
          value={input}
          onChange={e => setInput(e.target.value)}
          onKeyDown={e => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); } }}
          placeholder="Ask CyAI..."
          disabled={streaming}
          style={{
            flex: 1, padding: "9px 13px", borderRadius: "9px",
            background: C.card, border: `1px solid ${C.border}`,
            color: C.txPrimary, fontSize: "13px", outline: "none",
            fontFamily: "inherit",
          }}
        />
        <button
          onClick={send}
          disabled={streaming || !input.trim()}
          style={{
            padding: "9px 13px", borderRadius: "9px", border: "none",
            background: !streaming && input.trim() ? C.accent : C.border,
            color: "#fff", cursor: !streaming && input.trim() ? "pointer" : "default",
            display: "flex", alignItems: "center", justifyContent: "center",
            transition: "background 0.15s",
          }}>
          <Send size={15} />
        </button>
      </div>
    </div>
  );
}
