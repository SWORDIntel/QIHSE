import { useEffect, useState } from 'react';
import * as signalR from '@microsoft/signalr';
import type { TelemetryFrame } from '../types';

export function useSignalR(apiToken: string) {
  const [telemetry, setTelemetry] = useState<TelemetryFrame | null>(null);
  const [isConnected, setIsConnected] = useState<boolean>(false);
  const [connectionError, setConnectionError] = useState<string | null>(null);

  useEffect(() => {
    // Replacing/revoking the legacy in-memory credential invalidates every
    // previously displayed frame; never retain a higher-clearance snapshot.
    setTelemetry(null);
    setIsConnected(false);
    setConnectionError(null);
    if (!apiToken) return;

    let stopped = false;
    const abort = new AbortController();
    const connection = new signalR.HubConnectionBuilder()
      .withUrl('/hub/telemetry', {
        accessTokenFactory: () => apiToken,
        // The temporary C# middleware only allows bearer query tickets on
        // actual WebSocket upgrades, never arbitrary URL GETs.
        transport: signalR.HttpTransportType.WebSockets,
        skipNegotiation: true,
      })
      .withAutomaticReconnect([0, 2000, 5000, 10000])
      .configureLogging(signalR.LogLevel.Warning)
      .build();

    connection.on('ReceiveTelemetry', (frame: TelemetryFrame) => {
      if (!stopped) setTelemetry(frame);
    });
    connection.onreconnecting(() => {
      if (!stopped) {
        setIsConnected(false);
        // A disconnected or revoked stream is not proof that the last
        // snapshot is still authorized/current. Do not keep it visible.
        setTelemetry(null);
      }
    });
    connection.onreconnected(() => {
      if (!stopped) {
        setIsConnected(true);
        setConnectionError(null);
      }
    });
    connection.onclose(() => {
      if (!stopped) {
        setIsConnected(false);
        setTelemetry(null);
      }
    });

    connection.start()
      .then(() => {
        if (stopped) {
          void connection.stop();
          return;
        }
        setIsConnected(true);
        setConnectionError(null);
      })
      .catch(() => {
        if (!stopped) {
          setIsConnected(false);
          setConnectionError('Stream unavailable');
        }
      });

    fetch('/api/telemetry/snapshot', {
      headers: { Authorization: `Bearer ${apiToken}` },
      signal: abort.signal,
      cache: 'no-store',
    })
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then((data: TelemetryFrame) => {
        if (!stopped) setTelemetry(data);
      })
      .catch(() => {
        if (!stopped) setConnectionError('Snapshot unavailable');
      });

    return () => {
      stopped = true;
      abort.abort();
      void connection.stop();
    };
  }, [apiToken]);

  return { telemetry, isConnected, connectionError };
}
