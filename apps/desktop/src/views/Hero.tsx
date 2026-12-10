import { useEffect, useState, type ReactNode } from "react";
import { api, type MeInfo, type PeerInfo, type TransferInfo } from "../api";
import { GalaxyVisualizer } from "../galaxy/GalaxyVisualizer";

/** Unlock and setup: the galaxy behind the card. */
export function SpaceScreen({ children }: { children: ReactNode }) {
  return (
    <div className="space-screen space">
      <GalaxyVisualizer className="space-galaxy" particleCount={7000} size={0.85} tilt={0.48} />
      <div className="space-content">{children}</div>
    </div>
  );
}

/**
 * The banner above Devices, Send and Transfers: connection, transfer and security status over
 * the galaxy, which reacts when a device connects, while files move and when a transfer
 * completes.
 */
export function Hero({
  me,
  peers,
  transfers,
  completions,
  loaded,
}: {
  me: MeInfo;
  peers: PeerInfo[];
  transfers: TransferInfo[];
  completions: number;
  /** The device list has been read at least once. */
  loaded: boolean;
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

  return (
    <div className="hero space">
      <GalaxyVisualizer
        className="hero-galaxy"
        particleCount={3800}
        size={0.62}
        centerX={0.7}
        centerY={0.52}
        tilt={0.68}
        connections={loaded ? connected : undefined}
        receiving={receiving}
        sending={sending}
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
