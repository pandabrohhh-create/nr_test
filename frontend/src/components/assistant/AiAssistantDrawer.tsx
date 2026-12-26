import {
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import {
  AlertCircle,
  AlertTriangle,
  ArrowUpRight,
  Check,
  Copy,
  Loader2,
  RotateCcw,
  SendHorizontal,
  Settings,
  ShieldCheck,
  ShieldOff,
  Sparkles,
  Trash2,
  X,
} from "lucide-react";
import type { ChatMessage } from "../../api/types";
import { isTopOverlay, popOverlay, pushOverlay } from "../ui/overlays";
import { Badge, Button, SPRING_OVERLAY, copyText } from "../ui/primitives";

const QUICK_PROMPTS: { text: string; hint: string }[] = [
  { text: "讲讲这次问题是怎么一步步发生的", hint: "把 DU、CU 和信令的时间线串起来说明" },
  { text: "为什么判断不是其他模块的问题？", hint: "对照日志说说排除核心网、传输等方向的理由" },
  { text: "帮我写一份给研发的提单描述", hint: "整理好现象、影响范围、关键日志和排查建议" },
  { text: "下次复现需要多抓哪些日志？", hint: "推荐要开的日志开关和重点观察项" },
];

const INLINE_TOKEN_RE = /(`[^`\n]+`|\*\*[^*\n]+\*\*|\[E\d+\])/g;
const CITE_ONLY_RE = /(\[E\d+\])/g;

function renderCitationOrText(
  text: string,
  validSet: Set<string>,
  onJump: (id: string) => void,
  keyPrefix: string,
): ReactNode[] {
  return text.split(CITE_ONLY_RE).map((part, idx) => {
    const m = part.match(/^\[(E\d+)\]$/);
    if (!m) return <span key={`${keyPrefix}-t-${idx}`}>{part}</span>;
    const eid = m[1];
    if (validSet.has(eid)) {
      return (
        <button
          key={`${keyPrefix}-c-${idx}`}
          type="button"
          onClick={() => onJump(eid)}
          title={`跳转到证据溯源 ${eid}`}
          className="inline-flex items-center px-2 py-0 mx-0.5 rounded-full bg-[rgba(29,155,240,0.12)] text-[#1A8CD8] hover:bg-[#1D9BF0] hover:text-white border border-[rgba(29,155,240,0.24)] font-mono-code text-[11.5px] font-semibold leading-[19px] tabular-nums cursor-pointer spring-press active:scale-95 align-baseline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D9BF0]/40"
        >
          [{eid}]
        </button>
      );
    }
    return (
      <span
        key={`${keyPrefix}-u-${idx}`}
        title="这个编号不在本次诊断结果里"
        className="inline-flex items-center px-1.5 py-0 mx-0.5 rounded-full bg-[rgba(245,166,35,0.16)] text-[#9A6206] border border-[rgba(245,166,35,0.34)] font-mono-code text-[11.5px] font-semibold leading-[19px] tabular-nums align-baseline"
      >
        [{eid}]
      </span>
    );
  });
}

function renderInline(
  text: string,
  validSet: Set<string>,
  onJump: (id: string) => void,
  keyPrefix: string,
): ReactNode[] {
  return text.split(INLINE_TOKEN_RE).map((seg, idx) => {
    if (!seg) return null;
    if (seg.startsWith("`") && seg.endsWith("`") && seg.length >= 2) {
      return (
        <code
          key={`${keyPrefix}-code-${idx}`}
          className="px-1.5 py-0.5 mx-0.5 rounded-[6px] bg-white border border-[#E6EBEE] font-mono-code text-[12px] text-[#0F1419]"
        >
          {seg.slice(1, -1)}
        </code>
      );
    }
    if (seg.startsWith("**") && seg.endsWith("**") && seg.length >= 4) {
      return (
        <strong key={`${keyPrefix}-b-${idx}`} className="font-bold text-[#0F1419]">
          {renderCitationOrText(seg.slice(2, -2), validSet, onJump, `${keyPrefix}-b-${idx}`)}
        </strong>
      );
    }
    if (/^\[E\d+\]$/.test(seg)) {
      return (
        <span key={`${keyPrefix}-e-${idx}`}>
          {renderCitationOrText(seg, validSet, onJump, `${keyPrefix}-e-${idx}`)}
        </span>
      );
    }
    return <span key={`${keyPrefix}-p-${idx}`}>{seg}</span>;
  });
}

function AssistantMessageBody({
  content,
  validSet,
  onJumpEvidence,
}: {
  content: string;
  validSet: Set<string>;
  onJumpEvidence: (id: string) => void;
}) {
  const blocks = useMemo(() => {
    const out: { type: "code" | "lines"; text: string }[] = [];
    const fenceParts = content.split(/```(?:[a-zA-Z0-9_-]+)?\r?\n?/);
    fenceParts.forEach((part, idx) => {
      if (idx % 2 === 1) {
        out.push({ type: "code", text: part.replace(/\r?\n$/, "") });
      } else if (part.trim()) {
        out.push({ type: "lines", text: part });
      }
    });
    return out;
  }, [content]);

  return (
    <div className="space-y-2 text-[13.5px] leading-[1.6] text-[#0F1419] break-words">
      {blocks.map((blk, bIdx) => {
        if (blk.type === "code") {
          return (
            <pre
              key={`blk-${bIdx}`}
              className="rounded-[12px] bg-white border border-[#E6EBEE] px-3 py-2 text-[12px] font-mono-code text-[#0F1419] overflow-x-auto whitespace-pre"
            >
              {blk.text}
            </pre>
          );
        }
        const lines = blk.text.split(/\r?\n/);
        return (
          <div key={`blk-${bIdx}`} className="space-y-1.5">
            {lines.map((rawLine, lIdx) => {
              const line = rawLine.trim();
              if (!line) return <div key={`l-${lIdx}`} className="h-1" />;

              const headingMatch = line.match(/^#{1,4}\s+(.+)$/);
              if (headingMatch) {
                return (
                  <div key={`l-${lIdx}`} className="pt-1 text-[13.5px] font-extrabold text-[#0F1419]">
                    {renderInline(headingMatch[1], validSet, onJumpEvidence, `${bIdx}-${lIdx}`)}
                  </div>
                );
              }

              const bulletMatch = line.match(/^[-*•]\s+(.+)$/);
              if (bulletMatch) {
                return (
                  <div key={`l-${lIdx}`} className="flex items-start gap-2 pl-0.5">
                    <span className="mt-[9px] h-1.5 w-1.5 rounded-full bg-[#1D9BF0] shrink-0" />
                    <div className="min-w-0 flex-1">
                      {renderInline(bulletMatch[1], validSet, onJumpEvidence, `${bIdx}-${lIdx}`)}
                    </div>
                  </div>
                );
              }

              const numMatch = line.match(/^(\d+[.)、])\s*(.+)$/);
              if (numMatch) {
                return (
                  <div key={`l-${lIdx}`} className="flex items-start gap-1.5 pl-0.5">
                    <span className="font-semibold text-[#1A8CD8] tabular-nums shrink-0">{numMatch[1]}</span>
                    <div className="min-w-0 flex-1">
                      {renderInline(numMatch[2], validSet, onJumpEvidence, `${bIdx}-${lIdx}`)}
                    </div>
                  </div>
                );
              }

              return (
                <p key={`l-${lIdx}`}>
                  {renderInline(line, validSet, onJumpEvidence, `${bIdx}-${lIdx}`)}
                </p>
              );
            })}
          </div>
        );
      })}
    </div>
  );
}

function CopyReplyButton({ content, onNotify }: { content: string; onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error", durationMs?: number) => void }) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    };
  }, []);

  const handleCopy = async () => {
    const ok = await copyText(content);
    if (ok) {
      setCopied(true);
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = window.setTimeout(() => setCopied(false), 1800);
    } else {
      onNotify("复制失败，请手动选中复制", "error");
    }
  };

  return (
    <button
      type="button"
      onClick={() => void handleCopy()}
      title="复制整条回答"
      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-white border border-[#E6EBEE] hover:border-[#1D9BF0] hover:text-[#1D9BF0] text-[11.5px] font-semibold text-[#536471] cursor-pointer spring-press active:scale-95 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D9BF0]/40"
    >
      {copied ? (
        <>
          <Check className="h-3 w-3 text-[#00BA7C]" />
          <span className="text-[#00754F]">已复制</span>
        </>
      ) : (
        <>
          <Copy className="h-3 w-3" />
          <span>复制</span>
        </>
      )}
    </button>
  );
}

export function AiAssistantDrawer({
  open,
  messages,
  sending,
  pendingQuestion,
  error,
  lastFailedQuestion,
  apiKeySet,
  model,
  maskIp,
  evidenceIds,
  domainLabel,
  onClose,
  onSend,
  onReset,
  onDismissError,
  onJumpEvidence,
  onGoSettings,
  onNotify,
}: {
  open: boolean;
  messages: ChatMessage[];
  sending: boolean;
  pendingQuestion: string | null;
  error: string | null;
  lastFailedQuestion: string | null;
  apiKeySet: boolean;
  model: string;
  maskIp: boolean;
  evidenceIds: string[];
  domainLabel: string;
  onClose: () => void;
  onSend: (question: string) => Promise<boolean>;
  onReset: () => void;
  onDismissError: () => void;
  onJumpEvidence: (id: string) => void;
  onGoSettings: () => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error", durationMs?: number) => void;
}) {
  const reducedMotion = useReducedMotion();
  const [draft, setDraft] = useState("");
  const panelRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLTextAreaElement | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLElement | null>(null);

  const validEvidenceSet = useMemo(() => new Set(evidenceIds), [evidenceIds]);

  // 接入全局浮层栈：多浮层叠加时 Esc 仅关闭栈顶，关闭后恢复焦点
  useEffect(() => {
    if (!open) return;
    const oid = pushOverlay();
    triggerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    window.requestAnimationFrame(() => {
      if (apiKeySet && inputRef.current) {
        inputRef.current.focus({ preventScroll: true });
      } else {
        panelRef.current?.focus({ preventScroll: true });
      }
    });
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && isTopOverlay(oid)) {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      popOverlay(oid);
      const prev = triggerRef.current;
      triggerRef.current = null;
      if (prev && prev.isConnected) {
        window.requestAnimationFrame(() => prev.focus({ preventScroll: true }));
      }
    };
  }, [open, onClose, apiKeySet]);

  // 有新消息或开始发送时自动滚动到底部
  useEffect(() => {
    if (!open) return;
    const el = scrollRef.current;
    if (!el) return;
    el.scrollTop = el.scrollHeight;
  }, [open, messages.length, sending, pendingQuestion, error]);

  const submitQuestion = async (raw: string, clearDraft = false) => {
    const q = raw.trim();
    if (!q || sending) return;
    if (!apiKeySet) {
      onNotify("请先在「AI 接口设置」中配置并保存有效密钥。", "warn", 4200);
      return;
    }
    if (q.length > 2000) {
      onNotify("追问内容不能超过 2000 字。", "warn");
      return;
    }
    if (clearDraft) setDraft("");
    const ok = await onSend(q);
    if (!ok) {
      setDraft((prev) => (prev.trim() ? prev : q));
    }
  };

  const handleKeyDown = (e: ReactKeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
      e.preventDefault();
      void submitQuestion(draft, true);
    }
  };

  const hasConversation = messages.length > 0 || Boolean(pendingQuestion);

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: reducedMotion ? 0 : 0.16 }}
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) onClose();
          }}
          className="fixed inset-0 z-50 flex justify-end bg-[#0F1419]/22"
        >
          <motion.div
            ref={panelRef}
            tabIndex={-1}
            role="dialog"
            aria-modal="true"
            aria-label="AI 诊断助手"
            initial={reducedMotion ? { opacity: 1, x: 0 } : { opacity: 0.96, x: 48 }}
            animate={{ opacity: 1, x: 0 }}
            exit={reducedMotion ? { opacity: 0 } : { opacity: 0.96, x: 48 }}
            transition={reducedMotion ? { duration: 0 } : SPRING_OVERLAY}
            className="w-[min(92vw,460px)] h-full bg-white border-l border-[#E6EBEE] rounded-l-[22px] shadow-[-12px_0_38px_rgba(15,20,25,0.14)] flex flex-col overflow-hidden focus:outline-none"
          >
            {/* 顶栏 */}
            <div className="px-4 py-3.5 border-b border-[#EFF3F4] bg-white shrink-0 space-y-2">
              <div className="flex items-center justify-between gap-2 min-w-0">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="h-8 w-8 rounded-full bg-[rgba(120,86,255,0.12)] text-[#7856FF] inline-flex items-center justify-center shrink-0">
                    <Sparkles className="h-4 w-4" />
                  </span>
                  <h2 className="text-[15.5px] font-extrabold text-[#0F1419] whitespace-nowrap">
                    AI 诊断助手
                  </h2>
                  {apiKeySet ? (
                    <Badge tone="purple" className="max-w-[148px] truncate text-[11px] py-0">
                      <span className="truncate">{model || "AI 模型"}</span>
                    </Badge>
                  ) : (
                    <button
                      type="button"
                      onClick={() => {
                        onClose();
                        onGoSettings();
                      }}
                      className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-[rgba(245,166,35,0.14)] border border-[rgba(245,166,35,0.32)] text-[11.5px] font-semibold text-[#9A6206] hover:bg-[rgba(245,166,35,0.22)] cursor-pointer whitespace-nowrap spring-press active:scale-95"
                    >
                      <Settings className="h-3 w-3" />
                      未配置密钥 · 去设置
                    </button>
                  )}
                </div>

                <div className="flex items-center gap-1 shrink-0">
                  <Button
                    size="xs"
                    variant="ghost"
                    disabled={messages.length === 0 || sending}
                    onClick={onReset}
                    title="清空当前诊断的追问会话"
                    className="px-2.5 text-[12px]"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    清空对话
                  </Button>
                  <button
                    type="button"
                    aria-label="关闭 AI 诊断助手"
                    title="关闭 (Esc)"
                    onClick={onClose}
                    className="p-1.5 rounded-full text-[#536471] hover:bg-[#F0F3F4] hover:text-[#0F1419] cursor-pointer spring-press active:scale-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D9BF0]/40"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>
              </div>

              {/* 副标：隐私态 + 已载入证据范围 */}
              <div className="flex items-center justify-between gap-2 text-[11.5px] text-[#64748B] flex-wrap">
                <span className="inline-flex items-center gap-1">
                  {maskIp ? (
                    <>
                      <ShieldCheck className="h-3.5 w-3.5 text-[#00BA7C] shrink-0" />
                      <span>已自动隐藏内网 IP</span>
                    </>
                  ) : (
                    <>
                      <ShieldOff className="h-3.5 w-3.5 text-[#F5A623] shrink-0" />
                      <span>显示原始内网 IP</span>
                    </>
                  )}
                </span>
                <span className="tabular-nums font-medium">
                  已载入 {evidenceIds.length} 条证据 · {domainLabel}
                </span>
              </div>
            </div>

            {/* 对话主体区 */}
            <div ref={scrollRef} className="flex-1 min-h-0 overflow-y-auto px-4 py-4 space-y-3.5 bg-white">
              {!hasConversation ? (
                <div className="space-y-4 pt-2">
                  <div className="rounded-[18px] bg-[#F7F9F9] border border-[#E6EBEE] p-4 space-y-1.5">
                    <div className="text-[14px] font-bold text-[#0F1419]">
                      关于这次诊断，可以直接接着问我
                    </div>
                    <p className="text-[12.5px] text-[#536471] leading-5">
                      我会结合刚才分析出的日志和信令结果来回答。回复里的 <code className="font-mono-code text-[#1A8CD8]">[E#]</code> 编号都可以直接点，能跳回对应的原始证据。
                    </p>
                  </div>

                  <div className="space-y-2">
                    <div className="text-[12px] font-bold text-[#536471] px-1">快捷追问</div>
                    <div className="grid grid-cols-1 gap-2">
                      {QUICK_PROMPTS.map((item) => (
                        <button
                          key={item.text}
                          type="button"
                          disabled={sending || !apiKeySet}
                          onClick={() => void submitQuestion(item.text, false)}
                          className="group text-left rounded-[16px] bg-white border border-[#E6EBEE] hover:border-[rgba(120,86,255,0.42)] hover:bg-[rgba(120,86,255,0.04)] px-3.5 py-2.5 flex items-center justify-between gap-2.5 cursor-pointer disabled:opacity-55 disabled:cursor-not-allowed transition-colors duration-[160ms] spring-press active:scale-[0.98] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#7856FF]/35"
                        >
                          <div className="min-w-0">
                            <div className="text-[13.5px] font-semibold text-[#0F1419] group-hover:text-[#3D2F7A]">
                              {item.text}
                            </div>
                            <div className="text-[11.5px] text-[#64748B] mt-0.5">{item.hint}</div>
                          </div>
                          <ArrowUpRight className="h-4 w-4 text-[#8B98A5] group-hover:text-[#7856FF] shrink-0" />
                        </button>
                      ))}
                    </div>
                  </div>
                </div>
              ) : (
                <>
                  {messages.map((msg) => {
                    if (msg.role === "user") {
                      return (
                        <div key={msg.id} className="flex flex-col items-end gap-1">
                          <div className="max-w-[86%] rounded-[18px] rounded-br-[6px] bg-[#1D9BF0] text-white px-3.5 py-2.5 text-[13.5px] leading-6 whitespace-pre-wrap break-words shadow-[0_3px_12px_rgba(29,155,240,0.20)]">
                            {msg.content}
                          </div>
                          <span className="text-[11px] text-[#8B98A5] tabular-nums pr-1">{msg.created_at}</span>
                        </div>
                      );
                    }

                    const msgValidSet = new Set([...validEvidenceSet, ...msg.valid_citations]);
                    const totalTok = msg.usage?.total_tokens;
                    const tokTip = msg.usage
                      ? `输入 ${msg.usage.prompt_tokens ?? 0} / 输出 ${msg.usage.completion_tokens ?? 0} / 总计 ${totalTok ?? 0} tokens`
                      : "";

                    return (
                      <div key={msg.id} className="flex flex-col items-start gap-1">
                        <div className="w-full max-w-[96%] rounded-[18px] rounded-bl-[6px] bg-[#F7F9F9] border border-[#E6EBEE] px-4 py-3 space-y-2.5">
                          <AssistantMessageBody
                            content={msg.content}
                            validSet={msgValidSet}
                            onJumpEvidence={onJumpEvidence}
                          />

                          <div className="pt-2 border-t border-[#EFF3F4] flex items-center justify-between gap-2 flex-wrap">
                            <div className="flex items-center gap-1.5 flex-wrap min-w-0">
                              {msg.invalid_citations.length > 0 ? (
                                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-[rgba(245,166,35,0.14)] border border-[rgba(245,166,35,0.32)] text-[11px] font-semibold text-[#9A6206] tabular-nums">
                                  <AlertTriangle className="h-3 w-3 text-[#F5A623] shrink-0" />
                                  以下编号未在本次证据中找到：{msg.invalid_citations.map((id) => `[${id}]`).join("、")}
                                </span>
                              ) : (
                                <span className="text-[11px] text-[#8B98A5] tabular-nums">{msg.created_at}</span>
                              )}
                            </div>

                            <div className="flex items-center gap-2 shrink-0 ml-auto">
                              {typeof totalTok === "number" && totalTok > 0 && (
                                <span
                                  title={tokTip}
                                  className="text-[11px] font-mono-code text-[#64748B] tabular-nums"
                                >
                                  {totalTok} tok
                                </span>
                              )}
                              <CopyReplyButton content={msg.content} onNotify={onNotify} />
                            </div>
                          </div>
                        </div>
                      </div>
                    );
                  })}

                  {sending && pendingQuestion && (
                    <>
                      <div className="flex flex-col items-end gap-1">
                        <div className="max-w-[86%] rounded-[18px] rounded-br-[6px] bg-[#1D9BF0]/85 text-white px-3.5 py-2.5 text-[13.5px] leading-6 whitespace-pre-wrap break-words">
                          {pendingQuestion}
                        </div>
                      </div>
                      <div className="flex flex-col items-start">
                        <div className="rounded-[18px] rounded-bl-[6px] bg-[#F7F9F9] border border-[#E6EBEE] px-4 py-3 inline-flex items-center gap-2.5 text-[13px] text-[#536471]">
                          <Loader2 className="h-4 w-4 animate-spin text-[#7856FF] shrink-0" />
                          <span>正在翻看日志组织回答…</span>
                        </div>
                      </div>
                    </>
                  )}
                </>
              )}
            </div>

            {/* 底部输入区 */}
            <div className="px-4 py-3 border-t border-[#EFF3F4] bg-white shrink-0 space-y-2">
              {error && (
                <div className="rounded-[14px] bg-[rgba(249,24,128,0.08)] border border-[rgba(249,24,128,0.24)] px-3 py-2 flex items-start justify-between gap-2 text-[12.5px] text-[#C4006B]">
                  <span className="inline-flex items-start gap-1.5 min-w-0 flex-1">
                    <AlertCircle className="h-4 w-4 text-[#F91880] shrink-0 mt-0.5" />
                    <span className="break-words">{error}</span>
                  </span>
                  <div className="flex items-center gap-1 shrink-0">
                    {lastFailedQuestion && apiKeySet && (
                      <button
                        type="button"
                        disabled={sending}
                        onClick={() => void submitQuestion(lastFailedQuestion, false)}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-white border border-[rgba(249,24,128,0.28)] text-[#C4006B] hover:bg-[#FFF0F6] text-[11.5px] font-semibold cursor-pointer"
                      >
                        <RotateCcw className="h-3 w-3" />
                        重试
                      </button>
                    )}
                    <button
                      type="button"
                      aria-label="关闭错误提示"
                      onClick={onDismissError}
                      className="p-0.5 rounded-full hover:bg-[rgba(249,24,128,0.14)] cursor-pointer"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              )}

              {/* 有对话后将 4 个快捷追问收为输入框上方一行轻胶囊 */}
              {hasConversation && (
                <div className="flex items-center gap-1.5 overflow-x-auto pb-0.5">
                  {QUICK_PROMPTS.map((item) => (
                    <button
                      key={item.text}
                      type="button"
                      disabled={sending || !apiKeySet}
                      onClick={() => void submitQuestion(item.text, false)}
                      className="px-2.5 py-1 rounded-full bg-[#F7F9F9] hover:bg-[rgba(120,86,255,0.10)] border border-[#E6EBEE] hover:border-[rgba(120,86,255,0.32)] text-[11.5px] font-medium text-[#536471] hover:text-[#3D2F7A] whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed transition-colors duration-[160ms] spring-press active:scale-95"
                    >
                      {item.text}
                    </button>
                  ))}
                </div>
              )}

              <div className="flex items-end gap-2 rounded-[18px] bg-[#F7F9F9] border border-[#E6EBEE] focus-within:bg-white focus-within:border-[#7856FF] focus-within:ring-2 focus-within:ring-[#7856FF]/20 px-3 py-2 transition-colors duration-[160ms]">
                <textarea
                  ref={inputRef}
                  rows={2}
                  maxLength={2000}
                  value={draft}
                  disabled={sending}
                  onChange={(e) => setDraft(e.target.value)}
                  onKeyDown={handleKeyDown}
                  placeholder={
                    apiKeySet
                      ? "接着问点什么…（Enter 发送，Shift+Enter 换行）"
                      : "请先在「AI 接口设置」中配置密钥后再追问"
                  }
                  className="flex-1 min-w-0 resize-none bg-transparent text-[13.5px] leading-5 text-[#0F1419] placeholder:text-[#8B98A5] focus:outline-none max-h-28"
                />
                <div className="flex flex-col items-end gap-1 shrink-0">
                  {draft.length > 1500 && (
                    <span className="text-[10.5px] text-[#64748B] tabular-nums">
                      {draft.length}/2000
                    </span>
                  )}
                  <Button
                    variant="ai"
                    size="sm"
                    disabled={sending || !draft.trim() || !apiKeySet}
                    onClick={() => void submitQuestion(draft, true)}
                    aria-label="发送追问"
                    className="h-8 px-3"
                  >
                    {sending ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <SendHorizontal className="h-3.5 w-3.5" />
                    )}
                    发送
                  </Button>
                </div>
              </div>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
