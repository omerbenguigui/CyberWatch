// Store the latest report and daily aggregates in one atomic asset row.
// Older rows contain only a bare report. Never synthesize their missing history.
const DAY_MS = 86400000;
const HOUR_MS = 3600000;
const dayOf = ms => Math.floor(ms / DAY_MS);
const eventKeys = ["total_events", "login_failed", "login_success", "firewall_block",
  "network_connection", "process_start", "sqli", "xss", "ddos", "open_alerts"];

function unpackAsset(saved, now) {
  if (!saved?.days) return { latest: saved, days: [] };
  return { latest: saved.latest, days: saved.days.filter(d => d.day > dayOf(now) - 90) };
}

function median(values) {
  values.sort((a,b) => a-b);
  const middle = Math.floor(values.length / 2);
  return (values[middle] + values[values.length - 1 - middle]) / 2;
}

function sameFeed(a, b) {
  return a.source === b.source && ("ddos" in (a.counts ?? a)) === ("ddos" in (b.counts ?? b));
}

function compareDays(days, current) {
  const past = days.filter(d => sameFeed(d, current) &&
    d.day < current.day && d.day >= current.day - 30);
  const metrics = [];
  for (const key of [...Object.keys(current.counts), "latency"]) {
    const latency = key === "latency";
    if (latency && !current.responses) continue;
    const rate = d => latency ? d.elapsed / d.responses : d.counts[key] * HOUR_MS / d.coverage;
    const prior = past.filter(d => latency ? d.responses >= 20 :
      d.coverage >= HOUR_MS && (d.counts.requests ?? d.counts.total_events) > 0);
    const ready = latency ? current.responses >= 10 :
      current.coverage >= HOUR_MS / 4 && (current.counts.requests ?? current.counts.total_events) > 0;
    const entry = { key, samples: prior.length, ready };
    if (ready && prior.length >= 7) {
      const values = prior.map(rate);
      const typical = median(values);
      const mad = median(values.map(v => Math.abs(v - typical)));
      const threshold = typical + Math.max(4 * mad, typical, latency ? 200 : 3);
      const value = rate(current);
      Object.assign(entry, { typical, threshold, value,
        elevated: value > threshold && (latency || current.counts[key] >= 3) });
    }
    metrics.push(entry);
  }
  return metrics;
}

function recordAsset(saved, seen, report, now) {
  const { latest, days } = unpackAsset(saved, now);
  const day = dayOf(now);
  const keys = eventKeys.filter(key => key in report);
  if (report.traffic) keys.push("requests","sql_signals","script_signals","bursts");
  let row = days.find(d => d.day === day && sameFeed(d, report));
  if (!row) {
    row = { day, source: report.source, coverage: 0, reports: 0, breaks: 0,
      counts: Object.fromEntries(keys.map(k => [k, 0])),
      responses: 0, failures: 0, rejected: 0, blocked: 0, elapsed: 0, flags: [] };
    days.push(row);
  }
  row.reports++;
  const gap = now - seen;
  const continuous = latest && seen && sameFeed(latest, report) &&
    report.windows?.audit !== "unavailable" && latest.windows?.audit !== "unavailable" &&
    latest.started === report.started && gap > 0 && gap < 90000 &&
    dayOf(seen) === day && latest.skipped === report.skipped &&
    keys.every(k => (report[k] ?? report.traffic[k]) >= (latest[k] ?? latest.traffic[k]));
  if (continuous) {
    row.coverage += gap;
    for (const key of keys) row.counts[key] += (report[key] ?? report.traffic[key]) - (latest[key] ?? latest.traffic[key]);
  } else row.breaks++;
  const health = report.health;
  if (health?.status === "response") {
    row.responses++;
    row.elapsed += health.ms;
    if (health.http >= 500) row.failures++;
    else if (health.http >= 400) row.rejected++;
  } else if (health?.status === "blocked") row.blocked++;
  else if (health) row.failures++;
  for (const metric of compareDays(days, row)) {
    if (metric.elevated && !row.flags.includes(metric.key)) row.flags.push(metric.key);
  }
  return { latest: report, days };
}

function assetView(asset, now) {
  const { latest, days } = unpackAsset(asset.report, now);
  const today = days.find(d => d.day === dayOf(now) && latest && sameFeed(d, latest));
  const fresh = asset.seen && now - asset.seen < 90000;
  const metrics = fresh && today ? compareDays(days, today) : [];
  return { ...asset, report: latest, metrics, days: days.sort((a,b) => b.day - a.day) };
}
