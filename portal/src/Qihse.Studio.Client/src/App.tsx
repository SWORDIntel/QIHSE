import { useState } from 'react';
import { useSignalR } from './hooks/useSignalR';
import { Header } from './components/Header';
import { TelemetryView } from './views/TelemetryView';
import { ClusterMeshView } from './views/ClusterMeshView';
import { VectorHnswView } from './views/VectorHnswView';

export default function App() {
  // Legacy shared-bearer bridge while the Rust principal/session API is built.
  // Never persist this credential in localStorage, sessionStorage or the URL.
  const [apiToken, setApiToken] = useState('');
  const [tokenEntry, setTokenEntry] = useState('');
  const { telemetry, isConnected, connectionError } = useSignalR(apiToken);
  const [activeTab, setActiveTab] = useState<string>('telemetry');

  if (!apiToken) {
    return (
      <main className="min-h-screen bg-[#0a0c10] text-slate-100 flex items-center justify-center p-6">
        <form
          className="w-full max-w-md rounded-lg border border-slate-700 bg-[#12151d] p-6 space-y-4"
          onSubmit={(event) => {
            event.preventDefault();
            if (tokenEntry.trim()) {
              setApiToken(tokenEntry.trim());
              setTokenEntry('');
            }
          }}
        >
          <h1 className="text-lg font-bold">QIHSE Studio — authenticated access</h1>
          <p className="text-sm text-slate-400">
            Enter the configured Studio API token. It stays in this page's memory,
            and is not saved to browser storage.
          </p>
          <label htmlFor="studio-token" className="block text-xs font-mono text-slate-300">
            Studio API token
          </label>
          <input
            id="studio-token"
            type="password"
            autoComplete="off"
            value={tokenEntry}
            onChange={(event) => setTokenEntry(event.target.value)}
            className="w-full rounded border border-slate-600 bg-[#0a0c10] px-3 py-2 text-sm"
            required
          />
          <button
            type="submit"
            className="w-full rounded border border-cyan-600/50 bg-cyan-700/30 px-3 py-2 text-sm text-cyan-200"
          >
            Connect
          </button>
        </form>
      </main>
    );
  }

  return (
    <div className="min-h-screen bg-[#0a0c10] text-slate-100 flex flex-col">
      <Header
        telemetry={telemetry}
        isConnected={isConnected}
        activeTab={activeTab}
        setActiveTab={setActiveTab}
      />

      <div className="flex justify-end gap-4 border-b border-slate-800 bg-[#0a0c10] px-6 py-2">
        {connectionError && (
          <span role="alert" className="text-xs text-amber-300">
            Studio connection failed. Check the token or TLS configuration.
          </span>
        )}
        <button
          type="button"
          onClick={() => {
            setApiToken('');
            setTokenEntry('');
          }}
          className="rounded border border-slate-700 px-3 py-1 text-xs text-slate-300"
        >
          Lock Studio
        </button>
      </div>

      <main className="flex-1 max-w-7xl w-full mx-auto p-6">
        {activeTab === 'telemetry' && <TelemetryView telemetry={telemetry} />}
        {activeTab === 'cluster' && <ClusterMeshView telemetry={telemetry} />}
        {activeTab === 'vectors' && <VectorHnswView apiToken={apiToken} />}
      </main>

      <footer className="border-t border-slate-900 bg-[#07090d] py-3 px-6 text-center text-xs text-slate-500 font-mono">
        QIHSE Studio · Temporary authenticated ASP.NET gateway · Rust v2 migration in progress
      </footer>
    </div>
  );
}
