import { useEffect, useRef } from "react";
import { DEFAULT_GALAXY, GalaxyEngine, type GalaxyOptions } from "./engine";
import "./galaxy.css";

export { DEFAULT_GALAXY, DEFAULT_PALETTE, type GalaxyOptions } from "./engine";

export interface GalaxyVisualizerProps extends Partial<GalaxyOptions> {
  className?: string;
  /**
   * Devices connected now. Each increase sends a soft ring out from the core. Leave it
   * undefined until the real count is known, so loading it does not look like a connection.
   */
  connections?: number;
  /** Transfers being received now. Light travels inwards along the arms while above zero. */
  receiving?: number;
  /** Transfers being sent now. Light travels outwards along the arms while above zero. */
  sending?: number;
  /** Completed transfers so far. Each increase plays a brief sparkle at the core. */
  completions?: number;
}

const OPTION_KEYS = Object.keys(DEFAULT_GALAXY) as (keyof GalaxyOptions)[];

/**
 * An animated spiral galaxy on a canvas, decorative only (hidden from assistive technology).
 * It fills its container; size the container with CSS. With "reduce motion" set in the
 * system, it draws one still frame and plays no effects.
 */
export function GalaxyVisualizer({
  className,
  connections,
  receiving = 0,
  sending = 0,
  completions = 0,
  ...rest
}: GalaxyVisualizerProps) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const engine = useRef<GalaxyEngine | null>(null);
  const options: Partial<GalaxyOptions> = {};
  for (const k of OPTION_KEYS) {
    if (rest[k] !== undefined) (options as Record<string, unknown>)[k] = rest[k];
  }
  const optionsKey = JSON.stringify(options);
  const latest = useRef(options);
  latest.current = options;

  useEffect(() => {
    if (!canvas.current) return;
    const e = new GalaxyEngine(canvas.current, latest.current);
    engine.current = e;
    // Development builds: `document.querySelector("canvas.galaxy").galaxy.stats()`.
    if (import.meta.env.DEV) (canvas.current as HTMLCanvasElement & { galaxy?: GalaxyEngine }).galaxy = e;
    return () => {
      e.destroy();
      engine.current = null;
    };
  }, []);

  useEffect(() => {
    engine.current?.setOptions(latest.current);
  }, [optionsKey]);

  useEffect(() => {
    engine.current?.setStreams(receiving, sending);
  }, [receiving, sending]);

  // Effects only for real increases, never for the first value seen.
  const seenConnections = useRef(connections);
  useEffect(() => {
    if (connections === undefined) return;
    const seen = seenConnections.current;
    if (seen !== undefined && connections > seen) engine.current?.pulse();
    seenConnections.current = connections;
  }, [connections]);
  const seenCompletions = useRef(completions);
  useEffect(() => {
    if (completions > seenCompletions.current) engine.current?.sparkle();
    seenCompletions.current = completions;
  }, [completions]);

  return <canvas ref={canvas} className={className ? `galaxy ${className}` : "galaxy"} aria-hidden="true" />;
}
