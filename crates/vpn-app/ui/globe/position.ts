// Where this device is, for the Home page's globe: the webview's geolocation (the system's
// location services, roughly: a city is enough), asked once per run and again when the app comes
// back after a while. Kept in memory only. Without it (denied, unavailable, no location
// services), the globe just has no device on it.
import { useEffect, useState } from "react";

export interface DevicePosition {
  lat: number;
  lon: number;
}

/** How old a position may get before it is asked again (when the app is shown again). */
const MAX_AGE = 10 * 60_000;

let known: { at: DevicePosition; time: number } | null = null;
/** The user said no, or the device has no location: not asked again this run. */
let refused = false;
let asking = false;
const listeners = new Set<(p: DevicePosition) => void>();

function ask() {
  if (refused || asking || !("geolocation" in navigator)) return;
  if (known && Date.now() - known.time < MAX_AGE) return;
  asking = true;
  navigator.geolocation.getCurrentPosition(
    (pos) => {
      asking = false;
      const at = { lat: pos.coords.latitude, lon: pos.coords.longitude };
      known = { at, time: Date.now() };
      for (const l of listeners) l(at);
    },
    (err) => {
      asking = false;
      // A timeout may pass (no fix yet indoors); a refusal or no location services won't.
      if (err.code !== err.TIMEOUT) refused = true;
    },
    { enableHighAccuracy: false, maximumAge: MAX_AGE, timeout: 30_000 },
  );
}

/** Where this device is, once known; asked for while `enabled`. */
export function useDevicePosition(enabled: boolean): DevicePosition | null {
  const [at, setAt] = useState<DevicePosition | null>(known?.at ?? null);
  useEffect(() => {
    if (!enabled) return;
    listeners.add(setAt);
    ask();
    const onShow = () => {
      if (document.visibilityState === "visible") ask();
    };
    document.addEventListener("visibilitychange", onShow);
    return () => {
      listeners.delete(setAt);
      document.removeEventListener("visibilitychange", onShow);
    };
  }, [enabled]);
  return at;
}
