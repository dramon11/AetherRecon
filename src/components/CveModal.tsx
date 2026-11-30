import React, { useEffect, useState } from 'react';
import { ExternalLink, Loader2, ShieldAlert, X } from 'lucide-react';
import type { CveDetailResponse } from '../../shared/types';
import { api } from '../lib/api';
import { severityTextClass } from './ScoreGauge';

interface CveModalProps {
  cveId: string | null;
  onClose: () => void;
}

export const CveModal: React.FC<CveModalProps> = ({ cveId, onClose }) => {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [detail, setDetail] = useState<CveDetailResponse | null>(null);

  useEffect(() => {
    if (!cveId) {
      setDetail(null);
      setError(null);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setError(null);
    setDetail(null);

    api
      .lookupCve(cveId)
      .then((res) => {
        if (!cancelled) setDetail(res.cve);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : 'No se pudo consultar el CVE.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [cveId]);

  if (!cveId) return null;

  const fallbackUrl = `https://www.cvedetails.com/cve/${encodeURIComponent(cveId.toUpperCase())}/`;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-end bg-slate-950/70 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={`Detalles de ${cveId}`}
        className="flex h-full w-full max-w-lg flex-col border-l border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 px-6 py-4">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="h-5 w-5 text-rose-500 shrink-0" />
            <h2 className="font-mono text-lg font-bold text-slate-900 dark:text-slate-100">
              {cveId.toUpperCase()}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
            aria-label="Cerrar panel de CVE"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-6">
          {loading && (
            <div className="flex flex-col items-center justify-center py-16 text-center">
              <Loader2 className="h-7 w-7 animate-spin text-sky-500" />
              <p className="mt-3 text-sm text-slate-600 dark:text-slate-400">
                Consultando CVEdetails.com (con respaldo MITRE CVE v5 / NIST NVD)...
              </p>
            </div>
          )}

          {error && !loading && (
            <div className="rounded-lg border border-rose-200 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/30 p-4 text-sm text-rose-700 dark:text-rose-300">
              {error}
            </div>
          )}

          {detail && !loading && (
            <>
              <div className="grid grid-cols-2 gap-4 border-b border-slate-200 dark:border-slate-800 pb-5">
                <div>
                  <p className="text-xs text-slate-500 dark:text-slate-400">Puntuación CVSS</p>
                  <p className="mt-1 font-mono text-2xl font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                    {detail.cvssScore !== null ? detail.cvssScore.toFixed(1) : 'N/D'}
                  </p>
                </div>
                <div>
                  <p className="text-xs text-slate-500 dark:text-slate-400">Severidad</p>
                  <p className={`mt-1 text-base ${severityTextClass(detail.severity)}`}>
                    {detail.severity}
                  </p>
                </div>
                <div>
                  <p className="text-xs text-slate-500 dark:text-slate-400">Fecha de publicación</p>
                  <p className="mt-1 font-mono text-sm text-slate-800 dark:text-slate-200 tabular-nums">
                    {detail.publishedDate || 'No especificada'}
                  </p>
                </div>
                <div>
                  <p className="text-xs text-slate-500 dark:text-slate-400">Clasificación CWE</p>
                  <p className="mt-1 font-mono text-sm text-slate-800 dark:text-slate-200">
                    {detail.cwe || 'No especificada'}
                  </p>
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400 mb-2">
                  <span className="font-medium text-slate-700 dark:text-slate-300">Descripción técnica</span>
                  <span>Fuente: {detail.source}</span>
                </div>
                <p className="text-sm leading-relaxed text-slate-700 dark:text-slate-300 whitespace-pre-line">
                  {detail.description}
                </p>
              </div>
            </>
          )}
        </div>

        <div className="border-t border-slate-200 dark:border-slate-800 px-6 py-4 flex items-center justify-between gap-3">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-300 dark:border-slate-700 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
          >
            Cerrar
          </button>
          <a
            href={detail?.cvedetailsUrl || fallbackUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-2 rounded-lg bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-700 transition-colors"
          >
            Abrir ficha en CVEdetails.com
            <ExternalLink className="h-4 w-4" />
          </a>
        </div>
      </div>
    </div>
  );
};
