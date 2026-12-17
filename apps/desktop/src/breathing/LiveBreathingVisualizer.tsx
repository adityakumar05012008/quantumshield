import { useEffect, useRef } from "react";
import { BreathingEngine } from "./engine";
import { DEFAULT_BREATHING, type BreathingOptions, type Mood } from "./surface";
import "./breathing.css";

export { DEFAULT_BREATHING, type BreathingOptions, type Mood } from "./surface";

export interface LiveBreathingVisualizerProps extends Partial<BreathingOptions> {
  className?: string;
  /**
   * What the connection is doing now: "idle" breathes calmly, "connecting" a little more
   * actively, "connected" steadily. Pass only what is really happening.
   */
  mood?: Mood;
  /** Transfers being sent and received now. Light travels across the surface while either is above zero. */
  sending?: number;
  receiving?: number;
  /** Completed transfers so far. Each increase brightens the surface once, briefly and softly. */
  completions?: number;
  /** Phones and tablets: fewer dots and a lower pixel-ratio cap. */
  mobile?: boolean;
}

const OPTION_KEYS = Object.keys(DEFAULT_BREATHING) as (keyof BreathingOptions)[];

/**
 * A softly lit, folded sheet of tiny dots that breathes: slow overlapping waves, a hint of a
 * screen's sub-pixel colours, depth and soft edges on near-black. Drawn in real time with WebGL;
 * a still picture where WebGL is not available or the system asks to reduce motion. It reacts
 * gently to the pointer, clicks and scrolling, and to the app's real state through its props.
 *
 * Decorative only: hidden from assistive technology, and it never takes pointer events from the
 * interface on top of it. It fills its container; size the container with CSS.
 */
export function LiveBreathingVisualizer({
  className,
  mood = "idle",
  sending = 0,
  receiving = 0,
  completions = 0,
  mobile = false,
  ...rest
}: LiveBreathingVisualizerProps) {
  const host = useRef<HTMLDivElement>(null);
  const engine = useRef<BreathingEngine | null>(null);
  const options: Partial<BreathingOptions> = {};
  for (const k of OPTION_KEYS) {
    const v = rest[k];
    if (v !== undefined) options[k] = v;
  }
  const optionsKey = JSON.stringify(options);
  const latest = useRef({ options, mood, sending, receiving });
  latest.current = { options, mood, sending, receiving };

  useEffect(() => {
    const el = host.current;
    if (!el) return;
    const now = latest.current;
    const e = new BreathingEngine(el, now.options, { mobile });
    e.setMood(now.mood);
    e.setTransfers(now.sending, now.receiving);
    engine.current = e;
    // Development builds: `document.querySelector(".breathing").breathing.stats()`.
    if (import.meta.env.DEV) (el as HTMLDivElement & { breathing?: BreathingEngine }).breathing = e;
    return () => {
      e.destroy();
      engine.current = null;
    };
  }, [mobile]);

  useEffect(() => {
    engine.current?.setOptions(latest.current.options);
  }, [optionsKey]);

  useEffect(() => {
    engine.current?.setMood(mood);
  }, [mood]);

  useEffect(() => {
    engine.current?.setTransfers(sending, receiving);
  }, [sending, receiving]);

  // Only real increases brighten it, never the first value seen.
  const seenCompletions = useRef(completions);
  useEffect(() => {
    if (completions > seenCompletions.current) engine.current?.brighten();
    seenCompletions.current = completions;
  }, [completions]);

  return <div ref={host} className={className ? `breathing ${className}` : "breathing"} aria-hidden="true" />;
}
