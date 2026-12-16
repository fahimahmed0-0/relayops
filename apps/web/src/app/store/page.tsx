'use client';

import { useEffect, useState } from 'react';
import { CheckCircle2, Database, RefreshCw } from 'lucide-react';
import { TopBar } from '@/components/TopBar';

interface StorePayload {
  workspaceId: string;
  ledgerIntegrity: {
    totalDebitCents: number;
    totalCreditCents: number;
    netDeltaCents: number;
    balanced: boolean;
  };
  orders: Array<{
    id: string;
    orderNumber: string;
    customerEmail: string;
    sku: string;
    quantity: number;
    totalCents: number;
    status: string;
  }>;
  payments: Array<{
    id: string;
    orderId: string;
    providerRef: string;
    capturedCents: number;
    refundedCents: number;
    status: string;
  }>;
  inventoryLocks: Array<{
    id: string;
    orderId: string;
    sku: string;
    quantity: number;
    status: string;
    expiresAt: string;
    releasedAt: string | null;
  }>;
  ledgerEntries: Array<{
    id: string;
    txGroupId: string;
    account: string;
    entryType: string;
    amountCents: number;
    memo: string;
  }>;
}

const usd = (c: number) => `$${(c / 100).toFixed(2)}`;

export default function StoreInspectorPage() {
  const [store, setStore] = useState<StorePayload | null>(null);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/store', { cache: 'no-store' });
      if (res.ok) setStore((await res.json()) as StorePayload);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  return (
    <div className="min-h-screen bg-[#08090f] bg-coord-grid">
      <TopBar workspaceId={store?.workspaceId} />

      <main className="mx-auto max-w-[1440px] space-y-6 px-4 py-8 sm:px-6">
        <div className="flex flex-wrap items-end justify-between gap-4 border-b border-white/10 pb-5">
          <div>
            <p className="font-mono-tabular text-[11px] uppercase tracking-[0.16em] text-[#4f7cff]">
              02 · Live Target Postgres Store
            </p>
            <h1 className="mt-1.5 text-3xl font-semibold tracking-tight text-white">
              Double-Entry Ledger &amp;{' '}
              <span className="font-serif-editorial font-normal italic text-[#b9c8ff]">
                SQL State
              </span>
            </h1>
          </div>

          <button
            type="button"
            onClick={load}
            className="inline-flex items-center gap-1.5 rounded-full border border-white/15 bg-[#0d1018] px-4 py-2 font-mono-tabular text-xs text-white hover:border-white/30"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh SQL State
          </button>
        </div>

        {store && (
          <>
            {/* Ledger Integrity Equation */}
            <div
              data-testid="ledger-integrity-banner"
              className="grid grid-cols-1 gap-px overflow-hidden rounded-xl border border-white/10 bg-white/10 sm:grid-cols-4"
            >
              <div className="bg-[#0d1018] p-4 font-mono-tabular">
                <span className="block text-[10px] uppercase tracking-wider text-[#939bb0]">
                  Total Debits
                </span>
                <span className="mt-1 block text-xl font-semibold text-white">
                  {usd(store.ledgerIntegrity.totalDebitCents)}
                </span>
              </div>
              <div className="bg-[#0d1018] p-4 font-mono-tabular">
                <span className="block text-[10px] uppercase tracking-wider text-[#939bb0]">
                  Total Credits
                </span>
                <span className="mt-1 block text-xl font-semibold text-white">
                  {usd(store.ledgerIntegrity.totalCreditCents)}
                </span>
              </div>
              <div className="bg-[#0d1018] p-4 font-mono-tabular">
                <span className="block text-[10px] uppercase tracking-wider text-[#939bb0]">
                  Net Ledger Delta
                </span>
                <span className="mt-1 block text-xl font-semibold text-emerald-300">
                  {usd(store.ledgerIntegrity.netDeltaCents)}
                </span>
              </div>
              <div className="flex items-center justify-between bg-[#0d1018] p-4 font-mono-tabular">
                <div>
                  <span className="block text-[10px] uppercase tracking-wider text-[#939bb0]">
                    Invariant Proof
                  </span>
                  <span className="mt-1 block text-sm font-semibold text-emerald-300">
                    {store.ledgerIntegrity.balanced ? 'BALANCED (SUM = 0)' : 'IMBALANCE'}
                  </span>
                </div>
                <CheckCircle2 className="h-6 w-6 text-emerald-400" />
              </div>
            </div>

            <div className="grid gap-6 lg:grid-cols-2">
              <div className="overflow-hidden rounded-xl border border-white/10 bg-[#0d1018]">
                <div className="flex items-center gap-2 border-b border-white/10 px-4 py-3 font-mono-tabular text-xs uppercase tracking-wider text-[#939bb0]">
                  <Database className="h-3.5 w-3.5 text-[#4f7cff]" />
                  <span>Payments ({store.payments.length})</span>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left font-mono-tabular text-xs">
                    <thead className="border-b border-white/10 text-[10px] uppercase text-[#939bb0]">
                      <tr>
                        <th className="px-4 py-2.5">Ref</th>
                        <th className="px-4 py-2.5">Captured</th>
                        <th className="px-4 py-2.5">Refunded</th>
                        <th className="px-4 py-2.5">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/[0.06]">
                      {store.payments.map((p) => (
                        <tr key={p.id}>
                          <td className="px-4 py-2.5 text-white">{p.providerRef}</td>
                          <td className="px-4 py-2.5 text-white">{usd(p.capturedCents)}</td>
                          <td className="px-4 py-2.5 text-amber-300">{usd(p.refundedCents)}</td>
                          <td className="px-4 py-2.5 text-emerald-300">{p.status}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="overflow-hidden rounded-xl border border-white/10 bg-[#0d1018]">
                <div className="flex items-center gap-2 border-b border-white/10 px-4 py-3 font-mono-tabular text-xs uppercase tracking-wider text-[#939bb0]">
                  <Database className="h-3.5 w-3.5 text-amber-400" />
                  <span>Inventory Locks ({store.inventoryLocks.length})</span>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left font-mono-tabular text-xs">
                    <thead className="border-b border-white/10 text-[10px] uppercase text-[#939bb0]">
                      <tr>
                        <th className="px-4 py-2.5">SKU</th>
                        <th className="px-4 py-2.5">Qty</th>
                        <th className="px-4 py-2.5">Status</th>
                        <th className="px-4 py-2.5">Released At</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/[0.06]">
                      {store.inventoryLocks.map((l) => (
                        <tr key={l.id}>
                          <td className="px-4 py-2.5 text-white">{l.sku}</td>
                          <td className="px-4 py-2.5 text-white">{l.quantity}</td>
                          <td className="px-4 py-2.5 text-amber-300">{l.status}</td>
                          <td className="px-4 py-2.5 text-[#939bb0]">
                            {l.releasedAt ? new Date(l.releasedAt).toLocaleTimeString() : '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>

            <div className="overflow-hidden rounded-xl border border-white/10 bg-[#0d1018]">
              <div className="border-b border-white/10 px-4 py-3 font-mono-tabular text-xs uppercase tracking-wider text-[#939bb0]">
                Double-Entry Ledger Journal ({store.ledgerEntries.length} rows)
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left font-mono-tabular text-xs">
                  <thead className="border-b border-white/10 text-[10px] uppercase text-[#939bb0]">
                    <tr>
                      <th className="px-4 py-2.5">Tx Group</th>
                      <th className="px-4 py-2.5">Account</th>
                      <th className="px-4 py-2.5">Type</th>
                      <th className="px-4 py-2.5">Amount</th>
                      <th className="px-4 py-2.5">Memo</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.06]">
                    {store.ledgerEntries.map((e) => (
                      <tr key={e.id}>
                        <td className="px-4 py-2.5 text-[#939bb0]">{e.txGroupId}</td>
                        <td className="px-4 py-2.5 text-white">{e.account}</td>
                        <td
                          className={`px-4 py-2.5 ${
                            e.entryType === 'DEBIT' ? 'text-[#7da2ff]' : 'text-emerald-300'
                          }`}
                        >
                          {e.entryType}
                        </td>
                        <td className="px-4 py-2.5 text-white">{usd(e.amountCents)}</td>
                        <td className="px-4 py-2.5 text-[#939bb0]">{e.memo}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}
      </main>
    </div>
  );
}
