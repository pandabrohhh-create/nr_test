import { type FormEvent, useCallback, useEffect, useState } from "react";
import { AlertCircle, AlertTriangle, CheckCircle2, Copy, KeyRound, Loader2, RefreshCw, Save, Sparkles } from "lucide-react";
import { ApiError, api } from "../../api/client";
import type { AiMeta } from "../../api/types";
import { Badge, Button, Card, StaggerSection, copyText } from "../ui/primitives";

const FIELD_LABELS: Record<string, string> = {
  base_url: "接口地址 (base_url)",
  model: "模型 ID (model)",
  api_key: "接口密钥 (api_key)",
};

export function SettingsView({
  aiMeta,
  onApiKeyStatusChange,
  onNotify,
}: {
  aiMeta: AiMeta | null;
  onApiKeyStatusChange: (isSet: boolean) => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error", durationMs?: number) => void;
}) {
  const [baseUrl, setBaseUrl] = useState("");
  const [model, setModel] = useState("");
  const [apiKeyInput, setApiKeyInput] = useState("");
  const [apiKeySet, setApiKeySet] = useState(false);
  const [apiKeyMasked, setApiKeyMasked] = useState("");
  const [overridden, setOverridden] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [savedTip, setSavedTip] = useState(false);

  const loadSettings = useCallback(() => {
    let alive = true;
    setLoading(true);
    setLoadError(null);
    api
      .getSettings()
      .then((cfg) => {
        if (!alive) return;
        setBaseUrl(cfg.base_url);
        setModel(cfg.model);
        setApiKeySet(cfg.api_key_set);
        setApiKeyMasked(cfg.api_key_masked);
        onApiKeyStatusChange(cfg.api_key_set);
      })
      .catch((err) => {
        if (!alive) return;
        const msg = err instanceof ApiError ? err.message : "加载 AI 设置失败";
        setLoadError(msg);
        onNotify(msg, "error");
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [onApiKeyStatusChange, onNotify]);

  useEffect(() => loadSettings(), [loadSettings]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (loadError) return;
    const url = baseUrl.trim();
    const mdl = model.trim();
    if (!url.startsWith("https://")) {
      onNotify("接口地址必须以 https:// 开头", "warn");
      return;
    }
    if (!mdl) {
      onNotify("模型 ID 不能为空", "warn");
      return;
    }
    setSaving(true);
    setSavedTip(false);
    try {
      const payload = apiKeyInput.trim()
        ? { base_url: url, model: mdl, api_key: apiKeyInput.trim() }
        : { base_url: url, model: mdl };
      const res = await api.saveSettings(payload);
      setBaseUrl(res.base_url);
      setModel(res.model);
      setApiKeySet(res.api_key_set);
      setApiKeyMasked(res.api_key_masked);
      setApiKeyInput("");
      setOverridden(res.overridden || []);
      setSavedTip(true);
      onApiKeyStatusChange(res.api_key_set);
      onNotify("本地 AI 配置已保存", "success");
    } catch (err) {
      onNotify(err instanceof ApiError ? err.message : "保存配置失败", "error");
    } finally {
      setSaving(false);
    }
  };

  const handleCopyReply = async () => {
    if (!aiMeta?.raw_response) return;
    const ok = await copyText(aiMeta.raw_response);
    onNotify(ok ? "已复制最近一次 AI 原始回复" : "复制失败", ok ? "success" : "error");
  };

  const usage = aiMeta?.usage || {};

  return (
    <div className="space-y-5 min-w-0 pb-6">
      <StaggerSection index={0}>
        <h1 className="text-[22px] font-extrabold text-[#0F1419] tracking-tight">AI 接口设置</h1>
        <p className="text-[13px] text-[#536471] mt-0.5">
          OpenAI 兼容接口仅保存在本机配置文件（config/settings.local.json），环境变量与 .env 优先级更高；前端不缓存或明文回显已存密钥。
        </p>
      </StaggerSection>

      <StaggerSection index={1}>
        <Card>
          {loading ? (
            <div className="flex items-center gap-2 py-8 justify-center text-[#536471] text-[13px]">
              <Loader2 className="h-4 w-4 animate-spin text-[#1D9BF0]" />
              正在读取当前脱敏配置…
            </div>
          ) : loadError ? (
            <div className="py-6 flex flex-col items-center gap-3 text-center">
              <div className="inline-flex items-center gap-2 px-4 py-2.5 rounded-[14px] bg-[rgba(249,24,128,0.10)] border border-[rgba(249,24,128,0.22)] text-[13px] text-[#C4006B] font-medium">
                <AlertCircle className="h-4 w-4 text-[#F91880] shrink-0" />
                配置读取失败（已锁定保存防止覆盖本机配置）：{loadError}
              </div>
              <Button size="sm" variant="primary" onClick={() => loadSettings()}>
                <RefreshCw className="h-3.5 w-3.5" />
                重试加载
              </Button>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <label className="block space-y-1.5">
                  <span className="text-[13px] font-semibold text-[#0F1419]">
                    接口地址 <span className="text-[#536471] font-normal">（须以 https:// 开头）</span>
                  </span>
                  <input
                    type="url"
                    required
                    value={baseUrl}
                    onChange={(e) => {
                      setBaseUrl(e.target.value);
                      setSavedTip(false);
                    }}
                    placeholder="https://cn-beijing.maas.qianwenaiapi.com/compatible-mode/v1"
                    className="h-10 w-full rounded-[14px] border border-[#E6EBEE] bg-[#F7F9F9] px-3.5 text-[13px] font-mono-code text-[#0F1419] placeholder:text-[#8B98A5] focus:bg-white focus:border-[#1D9BF0] focus:outline-none focus:ring-2 focus:ring-[#1D9BF0]/20 transition-colors"
                  />
                </label>

                <label className="block space-y-1.5">
                  <span className="text-[13px] font-semibold text-[#0F1419]">模型 ID</span>
                  <input
                    type="text"
                    required
                    value={model}
                    onChange={(e) => {
                      setModel(e.target.value);
                      setSavedTip(false);
                    }}
                    placeholder="例如：qwen4-35b"
                    className="h-10 w-full rounded-[14px] border border-[#E6EBEE] bg-[#F7F9F9] px-3.5 text-[13px] font-mono-code text-[#0F1419] placeholder:text-[#8B98A5] focus:bg-white focus:border-[#1D9BF0] focus:outline-none focus:ring-2 focus:ring-[#1D9BF0]/20 transition-colors"
                  />
                </label>
              </div>

              <label className="block space-y-1.5">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="text-[13px] font-semibold text-[#0F1419] inline-flex items-center gap-1.5">
                    <KeyRound className="h-4 w-4 text-[#536471]" />
                    接口密钥
                  </span>
                  {apiKeySet ? (
                    <Badge tone="green" className="font-mono-code">
                      已配置：{apiKeyMasked}
                    </Badge>
                  ) : (
                    <Badge tone="amber">未配置密钥</Badge>
                  )}
                </div>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={apiKeyInput}
                  onChange={(e) => {
                    setApiKeyInput(e.target.value);
                    setSavedTip(false);
                  }}
                  placeholder={apiKeySet ? "留空保持当前已保存密钥不变" : "输入新 API 密钥"}
                  className="h-10 w-full rounded-[14px] border border-[#E6EBEE] bg-[#F7F9F9] px-3.5 text-[13px] font-mono-code text-[#0F1419] placeholder:text-[#8B98A5] focus:bg-white focus:border-[#1D9BF0] focus:outline-none focus:ring-2 focus:ring-[#1D9BF0]/20 transition-colors"
                />
                <span className="text-[12px] text-[#536471]">
                  仅修改接口地址或模型 ID 时请留空密钥框，系统绝不会覆盖已保存的本机密钥。
                </span>
              </label>

              {overridden.length > 0 && (
                <div className="flex items-start gap-2.5 px-4 py-3 rounded-[14px] bg-[rgba(245,166,35,0.14)] border border-[rgba(245,166,35,0.28)] text-[13px] text-[#9A6206]">
                  <AlertTriangle className="h-4 w-4 text-[#F5A623] shrink-0 mt-0.5" />
                  <div>
                    <strong>检测到 .env 或系统环境变量覆盖：</strong>
                    {overridden.map((k) => FIELD_LABELS[k] || k).join("、")}。表单已更新为当前实际生效值。
                  </div>
                </div>
              )}

              <div className="flex items-center gap-3 pt-1">
                <Button type="submit" variant="primary" size="md" disabled={saving || Boolean(loadError)}>
                  {saving ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}
                  保存至本地配置
                </Button>
                {savedTip && (
                  <span className="text-[13px] text-[#00754F] font-medium inline-flex items-center gap-1.5">
                    <CheckCircle2 className="h-4 w-4 text-[#00BA7C]" />
                    已保存并生效
                  </span>
                )}
              </div>
            </form>
          )}
        </Card>
      </StaggerSection>

      {/* 最近一次 AI 原始回复 */}
      <StaggerSection index={2}>
        <Card className="space-y-3.5">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <h2 className="text-[15px] font-bold text-[#0F1419] inline-flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-[#7856FF]" />
              最近一次 AI 原始回复
            </h2>
            {aiMeta?.raw_response && (
              <Button size="xs" variant="secondary" onClick={handleCopyReply}>
                <Copy className="h-3.5 w-3.5" />
                复制原始回复
              </Button>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-[12.5px]">
            <div className="rounded-[14px] bg-[#F7F9F9] border border-[#EFF3F4] px-3.5 py-2.5">
              <div className="text-[11.5px] text-[#536471]">请求 ID</div>
              <div
                className="font-mono-code font-semibold text-[#0F1419] truncate tabular-nums mt-0.5"
                title={aiMeta?.request_id || "—"}
              >
                {aiMeta?.request_id || "—"}
              </div>
            </div>
            <div className="rounded-[14px] bg-[#F7F9F9] border border-[#EFF3F4] px-3.5 py-2.5">
              <div className="text-[11.5px] text-[#536471]">实际模型</div>
              <div className="font-mono-code font-semibold text-[#0F1419] truncate mt-0.5">
                {aiMeta?.response_model || "—"}
              </div>
            </div>
            <div className="rounded-[14px] bg-[#F7F9F9] border border-[#EFF3F4] px-3.5 py-2.5">
              <div className="text-[11.5px] text-[#536471]">Token 用量（输入 / 输出 / 合计）</div>
              <div className="font-mono-code font-semibold text-[#0F1419] tabular-nums mt-0.5">
                {usage.prompt_tokens ?? "—"} / {usage.completion_tokens ?? "—"} / {usage.total_tokens ?? "—"}
              </div>
            </div>
          </div>

          <textarea
            readOnly
            rows={8}
            value={aiMeta?.raw_response || "（尚未执行 AI 模式诊断，离线规则模式不产生大模型原始回复）"}
            className="w-full rounded-[14px] border border-[#EFF3F4] bg-[#F7F9F9] px-4 py-3 text-[12.5px] font-mono-code text-[#0F1419] leading-relaxed focus:outline-none"
          />
        </Card>
      </StaggerSection>
    </div>
  );
}
