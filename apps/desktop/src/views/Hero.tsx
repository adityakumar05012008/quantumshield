import { useEffect, useState, type ReactNode } from "react";
import { api, type MeInfo, type PeerInfo, type TransferInfo } from "../api";
import { LiveBreathingVisualizer, type Mood } from "../breathing/LiveBreathingVisualizer";
import { isMobile } from "../platform";

/** Unlock and setup: the breathing surface behind the card, lit from the top left. */
export function SpaceScreen({ children }: { children: ReactNode }) {
  return (
    <div className="space-screen space">
      <LiveBreathingVisualizer className="space-surface" mobile={isMobile()} focusX={0.34} focusY={0.34} />
      <div className="space-content">{children}</div>
    </div>
  );
}

/**
 * The banner above Devices, Send and Transfers: connection, transfer and security status over the
 * breathing surface, which breathes calmly when nothing is connected, a little more actively while
 * a connection is being made and steadily once one is up; light travels across it while files
 * move, and it brightens once when a transfer completes. All of it from the app's real state.
 */
export function Hero({
  me,
  peers,
  transfers,
  completions,
  loaded,
  connecting,
}: {
  me: MeInfo;
  peers: PeerInfo[];
  transfers: TransferInfo[];
  completions: number;
  /** The device list has been read at least once. */
  loaded: boolean;
  /** A connection or a pairing is being made now. */
  connecting: boolean;
}) {
  const [logIntact, setLogIntact] = useState<boolean | null>(null);
  useEffect(() => {
    api.securityLog().then(
      (s) => setLogIntact(s.available && !s.problem),
      () => setLogIntact(null),
    );
  }, []);

  const connected = peers.filter((p) => p.connected).length;
  const running = transfers.filter((t) => t.state.kind === "running");
  const receiving = running.filter((t) => t.direction === "receive").length;
  const sending = running.length - receiving;
  const headline =
    peers.length === 0
      ? "Pair a device to begin"
      : connected === 0
        ? "No devices connected right now"
        : `${connected} of ${peers.length} device${peers.length === 1 ? "" : "s"} connected`;
  const moving = [receiving > 0 && `Receiving ${receiving}`, sending > 0 && `Sending ${sending}`].filter(Boolean).join(" · ");
  const mood: Mood = connecting ? "connecting" : loaded && connected > 0 ? "connected" : "idle";
  const mobile = isMobile();

  return (
    <div className="hero space">
      {/* The lit fold sits on the right, away from the text. */}
      <LiveBreathingVisualizer
        className="hero-surface"
        mobile={mobile}
        focusX={mobile ? 0.8 : 0.72}
        focusY={0.42}
        intensity={mobile ? 0.85 : 1}
        mood={mood}
        sending={sending}
        receiving={receiving}
        completions={completions}
      />
      <div className="hero-text">
        <p className="hero-kicker">{me.name}</p>
        <h2>{headline}</h2>
        <p className="hero-sub">{moving ? `${moving} transfer${running.length === 1 ? "" : "s"}` : "Hybrid post-quantum, end-to-end encrypted"}</p>
        <p className="hero-status">
          <span className={logIntact === false ? "hero-dot warn" : "hero-dot"} />
          {logIntact === false ? "Security log changed: see Activity" : me.profile}
        </p>
      </div>
    </div>
  );
}
