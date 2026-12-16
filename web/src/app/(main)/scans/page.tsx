"use client";
import { Suspense, useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { ArrowLeft } from "lucide-react";
import { api } from "@/lib/api";
import { fmtTime, setIfChanged } from "@/lib/fmt";
import { usePolling } from "@/lib/use-polling";
import { FpTags } from "@/components/fp-tags";
import { Checkbox, Empty, Tag } from "@/components/ui";
import { ColSettings, DataTable, useColPrefs, type Col } from "@/components/data-table";

function ScanResults() {
  const router = useRouter();
  const sp = useSearchParams();
  const sid = Number(sp.get("id"));
  const [scan, setScan] = useState<any>(null);
  const [size, setSize] = useState(Number(sp.get("size")) || 20);
  const [onlyAlive, setOnlyAlive] = useState(sp.get("alive") === "1");
  const [scanKw, setScanKw] = useState(sp.get("kw") || "");
  const [resCodeFilter, setResCodeFilter] = useState(sp.get("code") || "");
  const [reverifying, setReverifying] = useState(false);
  const [results, setResults] = useState<any[]>([]);
  const [resultTotal, setResultTotal] = useState(0);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [pager, setPager] = useState<{
    key: string;
    cursor: string | null;
    history: (string | null)[];
  }>({ key: "", cursor: null, history: [] });
  const [resultsLoading, setResultsLoading] = useState(true);
  const resultRequest = useRef(0);
  const wasRunning = useRef(false);
  const deferredKw = useDeferredValue(scanKw.trim());
  const deferredCodeRaw = useDeferredValue(resCodeFilter.trim());
  const codeQuery = /^(\d{3}|[1-5]xx|\d{3}\s*-\s*\d{3})$/i.test(deferredCodeRaw)
    ? deferredCodeRaw
    : "";
  const filterKey = `${sid}:${size}:${onlyAlive ? 1 : 0}:${deferredKw}:${codeQuery}`;
  const activePager = pager.key === filterKey ? pager : { key: filterKey, cursor: null, history: [] };
  const cursor = activePager.cursor;
  const cursorHistory = activePager.history;
  const page = cursorHistory.length + 1;

  const pullOnce = useCallback(async () => {
    const next = await api.scanSummary(sid);
    setIfChanged(setScan, next);
  }, [sid]);

  const loadResults = useCallback(
    async (atCursor: string | null, showLoading = false) => {
      const request = ++resultRequest.current;
      if (showLoading) setResultsLoading(true);
      try {
        const data = await api.scanResults(sid, {
          cursor: atCursor,
          limit: size,
          state: onlyAlive ? "alive" : "all",
          q: deferredKw,
          code: codeQuery,
        });
        if (request !== resultRequest.current) return;
        setResults(data.items || []);
        setResultTotal(data.filtered_total || 0);
        setNextCursor(data.next_cursor || null);
      } finally {
        if (request === resultRequest.current) setResultsLoading(false);
      }
    },
    [sid, size, onlyAlive, deferredKw, codeQuery],
  );

  const scanRunning = ["queued", "running"].includes(scan?.status);

  useEffect(() => {
    pullOnce().catch(() => {});
  }, [pullOnce]);
  usePolling(pullOnce, 3000, scanRunning);

  useEffect(() => {
    loadResults(cursor, true).catch(() => {});
  }, [loadResults, cursor]);

  useEffect(() => {
    if (wasRunning.current && !scanRunning) loadResults(cursor).catch(() => {});
    wasRunning.current = scanRunning;
  }, [scanRunning, loadResults, cursor]);

  usePolling(() => loadResults(cursor), 3000, scanRunning);

  /* URL-synced list state */
  useEffect(() => {
    const q = new URLSearchParams(sp.toString());
    const set = (k: string, v: string, keep: boolean) =>
      keep ? q.set(k, v) : q.delete(k);
    set("id", String(sid), true);
    set("size", String(size), size !== 20);
    set("alive", "1", onlyAlive);
    set("kw", scanKw.trim(), !!scanKw.trim());
    set("code", resCodeFilter.trim(), !!resCodeFilter.trim());
    const qs = q.toString();
    if (qs !== sp.toString()) router.replace(`/scans/?${qs}`, { scroll: false });
  }, [size, onlyAlive, scanKw, resCodeFilter]); // eslint-disable-line react-hooks/exhaustive-deps
  const deadCount = scan?.result_counts?.dead || 0;

  const cols = useMemo<Col<any>[]>(() => [
    { key: "alive", title: "状态", width: 100,
      render: (r) => (
        <>
          <Tag color={r.alive ? "green" : "red"}>{r.alive ? "存活" : "失活"}</Tag>
          {r.protection && <Tag color="volcano" className="ml-1">防护</Tag>}
        </>
      ) },
    { key: "final_url", title: "URL",
      render: (r) => (
        <a href={r.final_url} target="_blank" rel="noopener"
          className="mono text-[12.5px] text-[var(--accent)]"
          style={{ wordBreak: "break-all" }}>{r.final_url}</a>
      ) },
    { key: "status_code", title: "HTTP", width: 70 },
    { key: "title", title: "标题",
      render: (r) => <span className="text-[12.5px]">{r.title}</span> },
    { key: "fps", title: "指纹", render: (r) => <FpTags raw={r.fingerprints} /> },
    { key: "shot", title: "截图", width: 130,
      render: (r) => r.screenshot ? (
        <Link href={`/result/?id=${r.id}`}>
          <img src={`/screenshots/${r.screenshot}`} alt=""
            style={{ width: 110, height: 62, objectFit: "cover", borderRadius: 4,
                     border: "1px solid var(--border)", display: "block" }} />
        </Link>
      ) : <span className="muted">-</span> },
    { key: "detail", title: "操作", width: 70, fixed: true,
      render: (r) => (
        <Link href={`/result/?id=${r.id}`}>
          <button className="btn btn-sm">详情</button>
        </Link>
      ) },
  ], []);

  const { shown, visible, save } = useColPrefs("scan_result_cols", cols, 1);

  return (
    <div>
      <div className="flex items-center gap-2 mb-4">
        <button className="btn btn-sm" onClick={() => router.back()}>
          <ArrowLeft size={13} /> 返回
        </button>
        <span className="muted text-[13px]">
          <Link href="/projects/" className="hover:text-[var(--fg)]">项目</Link>
          <span className="mx-1.5">/</span>
          {scan && (
            <Link href={`/project/?id=${scan.project_id}&tab=scans`}
              className="hover:text-[var(--fg)]">扫描记录</Link>
          )}
          <span className="mx-1.5">/</span>
          <span className="text-[var(--fg-2)]">轮次 #{sid}</span>
        </span>
      </div>

      <div className="card card-pad">
        <div className="flex items-center flex-wrap gap-x-3 gap-y-2 mb-1">
          <span className="font-semibold text-[15px]">
            扫描结果 · 轮次 #{sid}
          </span>
          {scan && (
            <>
              <Tag color={scan.kind === "rescan" ? "purple" : "blue"}>
                {scan.kind === "rescan" ? "二次扫描" : "全量扫描"}
              </Tag>
              <Tag>存活 {scan.alive}/{scan.total}</Tag>
              {["queued", "running"].includes(scan.status) && (
                <Tag color="orange">
                  {scan.status === "queued" ? "排队中" : scan.stage === "reverify" ? "复核中" : "运行中"}
                </Tag>
              )}
            </>
          )}
          {scan && !["queued", "running"].includes(scan.status) && deadCount > 0 && (
            <button className="btn btn-sm" disabled={reverifying}
              onClick={async () => {
                setReverifying(true);
                try { await api.reverifyScan(sid); }
                finally {
                  setReverifying(false);
                  pullOnce().catch(() => {});
                }
              }}>
              {reverifying ? "复核中…" : `复核失活 (${deadCount})`}
            </button>
          )}
          <Checkbox checked={onlyAlive} onChange={setOnlyAlive} label="只看存活" />
          <input className="ipt !py-1 text-[12px] w-44" placeholder="状态码：200 / 200-399 / 4xx"
            value={resCodeFilter} onChange={(e) => setResCodeFilter(e.target.value)} />
          <input className="ipt !py-1 text-[12px] w-56" placeholder="过滤 URL / 标题 / 指纹"
            value={scanKw} onChange={(e) => setScanKw(e.target.value)} />
          <ColSettings cols={cols} visible={visible} onChange={save} />
        </div>
        {scan && (
          <div className="text-[12px] text-[var(--fg-3)] mb-3">
            开始 {fmtTime(scan.started_at)}
            {scan.finished_at && <> · 结束 {fmtTime(scan.finished_at)}</>}
            {scan.options?.screenshot === false && " · 未截图"}
            {scan.options?.fingerprint === false && " · 未指纹识别"}
          </div>
        )}
        <DataTable cols={shown} rows={results} loading={!scan || resultsLoading}
          remotePager={{
            page,
            pageSize: size,
            total: resultTotal,
            hasPrevious: cursorHistory.length > 0,
            hasNext: !!nextCursor,
            onPrevious: () => {
              const previous = cursorHistory[cursorHistory.length - 1] ?? null;
              setPager({
                key: filterKey,
                cursor: previous,
                history: cursorHistory.slice(0, -1),
              });
            },
            onNext: () => {
              if (!nextCursor) return;
              setPager({
                key: filterKey,
                cursor: nextCursor,
                history: [...cursorHistory, cursor],
              });
            },
            onPageSizeChange: setSize,
          }}
          empty={scan ? <Empty text="该轮没有结果" /> : undefined} />
      </div>
    </div>
  );
}

export default function ScansPage() {
  return (
    <Suspense>
      <ScanResults />
    </Suspense>
  );
}
