import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { motion, useReducedMotion, useSpring } from "motion/react";
import {
  Activity,
  BarChart3,
  FileSearch,
  Gauge,
  Radio,
  SlidersHorizontal,
  Waves,
} from "lucide-react";
import { SPRING_NAV, cn } from "../ui/primitives";

export type NavKey =
  | "overview"
  | "evidence"
  | "charts"
  | "phy"
  | "ping"
  | "decoder"
  | "settings";

const NAV_ITEMS: { key: NavKey; label: string; icon: typeof Activity }[] = [
  { key: "overview", label: "诊断总览", icon: Activity },
  { key: "evidence", label: "证据溯源", icon: FileSearch },
  { key: "charts", label: "图表快览", icon: BarChart3 },
  { key: "phy", label: "PHY 频偏", icon: Waves },
  { key: "ping", label: "Ping 画图", icon: Gauge },
  { key: "decoder", label: "信令解码器", icon: Radio },
  { key: "settings", label: "AI 接口设置", icon: SlidersHorizontal },
];

export function Sidebar({
  active,
  alertCount,
  width,
  onSelect,
}: {
  active: NavKey;
  alertCount: number;
  width: number;
  onSelect: (key: NavKey) => void;
}) {
  const [hovered, setHovered] = useState<NavKey | null>(null);
  const [ready, setReady] = useState(false);
  const reducedMotion = useReducedMotion();

  const btnRefs = useRef<Partial<Record<NavKey, HTMLButtonElement | null>>>({});
  const pillRefs = useRef<Partial<Record<NavKey, HTMLSpanElement | null>>>({});
  const snappedRef = useRef(false);

  const springY = useSpring(0, SPRING_NAV);
  const springW = useSpring(0, SPRING_NAV);

  const targetKey = hovered ?? active;

  const syncCapsule = useCallback(
    (key: NavKey, immediate = false) => {
      const btn = btnRefs.current[key];
      const pill = pillRefs.current[key];
      if (!btn || !pill) return;
      const nextY = btn.offsetTop + Math.round((btn.offsetHeight - 48) / 2);
      const nextW = pill.offsetWidth;
      if (immediate || reducedMotion) {
        springY.jump(nextY);
        springW.jump(nextW);
      } else {
        springY.set(nextY);
        springW.set(nextW);
      }
      if (!ready) setReady(true);
    },
    [ready, reducedMotion, springW, springY],
  );

  useLayoutEffect(() => {
    const immediate = !snappedRef.current;
    snappedRef.current = true;
    syncCapsule(targetKey, immediate);
  }, [targetKey, alertCount, width, syncCapsule]);

  return (
    <aside
      style={{ width }}
      className="shrink-0 h-full bg-white border-r border-[#E6EBEE] flex flex-col select-none overflow-hidden"
    >
      {/* 顶部品牌区 */}
      <div className="px-5 pt-5 pb-4 flex items-center gap-3">
        <div className="h-10 w-10 rounded-[12px] bg-[#1D9BF0] text-white flex items-center justify-center shrink-0 shadow-[0_4px_14px_rgba(29,155,240,0.26)]">
          <Radio className="h-5 w-5" strokeWidth={2.2} />
        </div>
        <div className="min-w-0">
          <div className="text-[16px] font-extrabold text-[#0F1419] leading-tight tracking-tight truncate">
            NR 诊断工作台
          </div>
          <div className="text-[12px] text-[#536471] leading-snug mt-0.5 truncate">
            5G 日志智能诊断
          </div>
        </div>
      </div>

      {/* 扁平 7 项导航 + 磁吸弹簧胶囊 */}
      <nav
        aria-label="主功能导航"
        onMouseLeave={() => setHovered(null)}
        className="relative flex-1 px-3 py-1 flex flex-col gap-0.5 overflow-y-auto"
      >
        <motion.div
          aria-hidden="true"
          style={{ y: springY, width: springW }}
          className={cn(
            "pointer-events-none absolute left-3 top-0 h-[48px] rounded-full transition-colors duration-150",
            !ready && "opacity-0",
            hovered && hovered !== active
              ? "bg-[#F0F3F4]"
              : "bg-[rgba(29,155,240,0.10)]",
          )}
        />

        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = active === item.key;
          const showBadge = item.key === "evidence" && alertCount > 0;
          return (
            <button
              key={item.key}
              ref={(el) => {
                btnRefs.current[item.key] = el;
              }}
              type="button"
              onMouseEnter={() => setHovered(item.key)}
              onFocus={() => setHovered(item.key)}
              onBlur={() => setHovered(null)}
              onClick={() => onSelect(item.key)}
              aria-current={isActive ? "page" : undefined}
              className={cn(
                "relative z-10 h-[52px] w-full flex items-center text-left rounded-full cursor-pointer spring-press active:scale-[0.97]",
                "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D9BF0]/45",
              )}
            >
              <span
                ref={(el) => {
                  pillRefs.current[item.key] = el;
                }}
                className="inline-flex items-center gap-3.5 h-[48px] px-4 rounded-full"
              >
                <Icon
                  className={cn(
                    "h-6 w-6 shrink-0 transition-colors",
                    isActive ? "text-[#1D9BF0]" : "text-[#0F1419]",
                  )}
                  strokeWidth={isActive ? 2.25 : 1.75}
                />
                <span
                  className={cn(
                    "text-[16px] whitespace-nowrap transition-colors",
                    isActive ? "font-extrabold text-[#0F1419]" : "font-medium text-[#0F1419]",
                  )}
                >
                  {item.label}
                </span>
                {showBadge && (
                  <span className="ml-0.5 inline-flex items-center justify-center min-w-[22px] h-[20px] px-1.5 rounded-full bg-[#F91880] text-white text-[11.5px] font-bold tabular-nums leading-none">
                    {alertCount > 99 ? "99+" : alertCount}
                  </span>
                )}
              </span>
            </button>
          );
        })}
      </nav>
    </aside>
  );
}
