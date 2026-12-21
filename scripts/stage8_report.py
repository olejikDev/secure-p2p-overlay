"""Verify stage-8 raw evidence and rebuild descriptive CSV, SVG and HTML reports."""
import argparse
from collections import Counter
import csv
import hashlib
from html import escape
import json
import math
from pathlib import Path
import statistics
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.stage8_demo import hashes, previous_attempts, read, schedule
from scripts.verify_stage6_evidence import check, verify_scheme

# All durations are local monotonic round-trip measurements, not one-way latency.
METRICS = {
    "convergence_ms": ("Время сходимости", "ms"),
    "lookup_ms": ("Время поиска узла", "ms"),
    "lookup_rpc": ("RPC на поиск", "count"),
    "lookup_iterations": ("Итерации поиска", "count"),
    "lookup_success": ("Успешность контрольных поисков", "%"),
    "holder_read_ms": ("Чтение после отказа хранителя", "ms"),
    "holder_success": ("Чтение после отказа хранителя: успех", "%"),
    "seed_success": ("Работа после отказа seed: успех", "%"),
    "candidate_success": ("Поиск после отказа кандидата: успех", "%"),
    "tunnel_build_ms": ("Построение туннеля", "ms"),
    "cold_delivery_ms": ("Первая доставка с построением", "ms"),
    "active_delivery_ms": ("Доставка с ACK в активном туннеле", "ms"),
    "active_success": ("Активная доставка: успех", "%"),
    "relay_recovery_ms": ("Восстановление после отказа ретранслятора", "ms"),
    "relay_success": ("Восстановление: успех", "%"),
    "nonfull_fraction": ("Доля неполных таблиц маршрутизации", "%"),
}
CHARTS = [key for key, (_, unit) in METRICS.items() if unit != "%"]


def describe(values):
    data = sorted(values)
    check(bool(data) and all(math.isfinite(x) and x >= 0 for x in data), "invalid observation")
    n = len(data)
    return {"n": n, "min": data[0], "max": data[-1], "median": statistics.median(data),
            "mean": statistics.mean(data), "p95": data[math.ceil(.95*n)-1] if n >= 20 else None}


def verify_messages(deliveries, relay, receiver_events, n):
    check(len(deliveries) == n+2, "wrong delivery count")
    check([d["index"] for d in deliveries] == list(range(n+2)), "delivery indices")
    check([d["phase"] for d in deliveries] == ["cold"]+["active"]*n+["after_recovery"], "delivery phases")
    acks = [{k:v for k,v in d.items() if k not in ("phase", "index")} for d in deliveries]
    check(acks == [relay["first"], *relay["active_deliveries"], relay["after"]]
          and acks[1] == relay["active"], "delivery records mismatch")
    first, after = deliveries[0], deliveries[-1]
    ids = {d["message_id"] for d in deliveries}
    check(len(ids) == len(deliveries), "repeated message ID")
    check(all(d["delivered"] and not d["duplicate"] and len(set(d["route"])) == 4
              and math.isfinite(d["duration_ms"]) and d["duration_ms"] >= 0
              for d in deliveries), "delivery failed or invalid")
    check(all(d["route"] == first["route"] and d["tunnel_id"] == first["tunnel_id"]
              and d["attempt"] == 1 for d in deliveries[1:-1]), "active session changed")
    check(after["tunnel_id"] != first["tunnel_id"] and after["route"][0] == first["route"][0]
          and after["route"][-1] == first["route"][-1], "wrong recovery endpoints")
    received = [e for e in receiver_events if e["event"] == "message_received"]
    check(Counter(e["message_id"] for e in received) == Counter(d["message_id"] for d in deliveries),
          "receiver did not process each message exactly once")
    by_id = {e["message_id"]: e for e in received}
    for d in deliveries:
        e = by_id[d["message_id"]]
        check(all(e[k] == d[k] for k in ("sha256","route","tunnel_id","message_id")), "receiver mismatch")
    check(relay["cold_delivery_ms"] == first["duration_ms"]
          and relay["active_delivery_ms"] == deliveries[1]["duration_ms"]
          and 0 <= relay["tunnel_build_ms"] <= first["duration_ms"]
          and 0 <= relay["rebuilt_ms"] <= relay["recovery_ms"], "inconsistent tunnel times")


def collect(root):
    manifest = read(root/"manifest.json")
    config = manifest["experiment"]
    check(manifest["stage"] == 8 and manifest["schedule"] == schedule(config), "invalid schedule")
    profiles = manifest["profiles"]
    check({k:v for k,v in profiles["star"].items() if k != "scheme"}
          == {k:v for k,v in profiles["ring"].items() if k != "scheme"}, "multiple factors changed")
    version = manifest["code_version"]
    digest = hashlib.sha256(json.dumps(version["file_sha256"],sort_keys=True,separators=(",",":")).encode()).hexdigest()
    check(digest == version["source_sha256"], "invalid code fingerprint")
    attempts, rows, all_ids = [], [], set()
    planned = {e["run_id"] for e in manifest["schedule"]}
    check({p.name for p in (root/"runs").iterdir() if p.is_dir()} == planned, "run directories do not match schedule")
    for entry in manifest["schedule"]:
        scheme, run_id = entry["scheme"], entry["run_id"]
        directories = previous_attempts(root/"runs"/run_id)
        completed = []
        for attempt in directories:
            status = read(attempt/"status.json") if (attempt/"status.json").exists() else {"status":"incomplete"}
            attempts.append({"run_id":run_id,"scheme":scheme,"attempt":attempt.name,
                             "status":status["status"],"error":status.get("error","")})
            if (attempt/"raw_hashes.json").exists():
                check(read(attempt/"raw_hashes.json") == hashes(attempt/scheme), f"raw data changed: {run_id}/{attempt.name}")
            if status["status"] == "passed":
                completed.append(attempt)
        check(len(completed) == 1, f"exactly one successful run required: {run_id}; resume the series")
        attempt = completed[0]
        check((attempt/"raw_hashes.json").exists(), "no raw hashes")
        meta = read(attempt/"manifest.json")
        check(all(meta[k] == v for k,v in entry.items()) and meta["attempt_id"] == attempt.name
              and meta["code_version"] == version and meta["profile"] == profiles[scheme]
              and meta["orchestrator_seed"] == config["orchestrator_seed"]
              and meta["active_messages_per_run"] == config["active_messages_per_run"]
              and meta["netem"] == config["netem"] and meta["time_base"].startswith("perf_counter"),
              "run metadata mismatch")
        folder = attempt/scheme
        def raw(name):
            return read(folder/(name+".json"))
        verified = verify_scheme(folder)
        c = raw("configuration")
        check(all(c[k] == v for k,v in profiles[scheme].items()), "actual profile differs")
        ids = [node["node_id"] for node in c["node_configs"]]
        check(ids == meta["node_ids"] and ids[0] == meta["seed_node_id"]
              and c["bootstrap_edges"] == meta["bootstrap_edges"] and not (all_ids & set(ids)),
              "identities reused or metadata mismatch")
        all_ids.update(ids)
        def add(metric, value, observation_id):
            check(type(value) in (float,int) and math.isfinite(value) and value >= 0, "invalid metric value")
            rows.append({"run_id":run_id,"attempt":attempt.name,"scheme":scheme,"metric":metric,
                         "observation_id":observation_id,"value":value,"unit":METRICS[metric][1]})
        rounds = raw("convergence")
        add("convergence_ms",rounds[-1]["elapsed_ms"],"convergence:last")
        lookup = raw("lookup")
        check(len(lookup) == c["control_lookups"], "control lookup count")
        for r in lookup:
            check(r["lookup_alpha"] == c["alpha"] and not r["experimental"] and r["success"] and r["control_pass"],
                  "wrong normal lookup mode")
            for metric, key in (("lookup_ms","duration_ms"),("lookup_rpc","rpc_count"),("lookup_iterations","iteration_count")):
                add(metric,r[key],r["lookup_id"])
            add("lookup_success",100,r["lookup_id"])
        holder = raw("holder_failure")
        add("holder_read_ms",holder["find_value"]["duration_ms"],holder["find_value"]["lookup_id"])
        add("holder_success",100,holder["stopped_node"])
        add("seed_success",100,raw("seed_failure")["stopped_node"])
        add("candidate_success",100,raw("candidate_failure")["stopped_node"])
        relay, deliveries = raw("relay_failure"), raw("message_delivery")
        receiver_id = deliveries[0]["route"][-1]
        receiver = next(n["name"] for n in c["node_configs"] if n["node_id"] == receiver_id)
        events = [json.loads(line) for line in (folder/"events"/(receiver+".jsonl")).read_text(encoding="utf-8-sig").splitlines()]
        verify_messages(deliveries,relay,events,config["active_messages_per_run"])
        for metric, key in (("tunnel_build_ms","tunnel_build_ms"),("cold_delivery_ms","cold_delivery_ms"),
                            ("relay_recovery_ms","recovery_ms")):
            add(metric,relay[key],relay["stopped_node"] if metric == "relay_recovery_ms" else deliveries[0]["tunnel_id"])
        for d in deliveries[1:-1]:
            add("active_delivery_ms",d["duration_ms"],d["message_id"])
            add("active_success",100,d["message_id"])
        add("relay_success",100,relay["stopped_node"])
        add("nonfull_fraction",100*verified["nonfull_fraction"],"routing_before")
    return manifest, attempts, rows


def csv_file(path, rows):
    with path.open("w",encoding="utf-8-sig",newline="") as file:
        writer=csv.DictWriter(file,fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def fmt(value):
    return "—" if value is None else f"{value:.3f}".rstrip("0").rstrip(".")


def svg_chart(metric, series):
    label, unit = METRICS[metric]
    width, height, left, right = 920, 260, 100, 710
    peak = max(max(s) for s in series.values())
    step = 10**math.floor(math.log10(peak/5)) if peak > 0 else 1
    step = next(m*step for m in (1,2,5,10) if m*step >= peak/5)
    limit = max(step, math.ceil(peak/step)*step)
    def x(v): return left+(right-left)*v/limit
    def t(x,y,value,extra=""):
        return f'<text x="{x}" y="{y}" {extra}>{escape(str(value))}</text>'
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
             '<rect width="100%" height="100%" fill="white"/>',
             '<g font-family="Arial,sans-serif" fill="#172b42" font-size="13">',
             t(18,28,label+" ("+unit+")",'font-size="19" font-weight="bold"'),
             t(18,49,"Точки: все наблюдения; линия: min–max; ромб: медиана.")]
    for i in range(round(limit/step)+1):
        v=i*step; xx=x(v)
        parts += [f'<line x1="{xx}" y1="65" x2="{xx}" y2="202" stroke="#e0e6eb"/>',
                  t(xx,222,fmt(v),'text-anchor="middle"')]
    for index,(scheme,color) in enumerate((("star","#2563a6"),("ring","#0b8376"))):
        values=series[scheme]; s=describe(values); y=100+index*66
        parts += [t(18,y+4,scheme.title(),'font-size="15" font-weight="bold"'),
                  f'<line x1="{x(s["min"])}" y1="{y}" x2="{x(s["max"])}" y2="{y}" stroke="{color}" stroke-width="3"/>']
        # Jitter changes only y, preserving the true x coordinate of each observation.
        for j,v in enumerate(values):
            yy=y+(((j*7)%17)-8)*1.6
            parts.append(f'<circle cx="{x(v)}" cy="{yy}" r="2.8" fill="{color}" opacity="0.62"/>')
        xx=x(s["median"])
        parts += [f'<path d="M {xx} {y-8} l 8 8 -8 8 -8 -8 z" stroke="{color}" stroke-width="2" fill="white"/>',
                  t(730,y-4,f'n={s["n"]}, med={fmt(s["median"])}'),
                  t(730,y+13,f'{fmt(s["min"])} – {fmt(s["max"])}')]
    parts += [t(405,245,unit,'text-anchor="middle"'),"</g></svg>"]
    return "\n".join(parts)+"\n"


def make_report(root, output):
    root, output = root.resolve(), output.resolve()
    check(output != root and root/"runs" not in (output,*output.parents)
          and output not in root.parents, "report must not overwrite raw evidence")
    manifest, attempts, rows = collect(root)
    output.mkdir(parents=True,exist_ok=True)
    (output/"charts").mkdir(exist_ok=True)
    csv_file(output/"attempts.csv",attempts)
    csv_file(output/"observations.csv",rows)
    stats, per_run = [], []
    for metric, (_,unit) in METRICS.items():
        series = {}
        for scheme in ("star","ring"):
            group=[r for r in rows if r["scheme"] == scheme and r["metric"] == metric]
            series[scheme]=[r["value"] for r in group]
            stats.append({"metric":metric,"scheme":scheme,"unit":unit,**describe(series[scheme])})
            for run_id in sorted({r["run_id"] for r in group}):
                per_run.append({"metric":metric,"scheme":scheme,"run_id":run_id,"unit":unit,
                                **describe([r["value"] for r in group if r["run_id"] == run_id])})
        if metric in CHARTS:
            (output/"charts"/(metric+".svg")).write_text(svg_chart(metric,series),encoding="utf-8")
    csv_file(output/"statistics.csv",stats)
    csv_file(output/"per_run.csv",per_run)
    index={(s["metric"],s["scheme"]):s for s in stats}
    repeats=manifest["experiment"]["repeats_per_scheme"]
    failed=sum(a["status"] != "passed" for a in attempts)
    summary={"runs_verified":2*repeats,"runs_per_scheme":repeats,
             "lookups_verified":sum(index["lookup_success",s]["n"] for s in ("star","ring")),
             "active_messages_verified":sum(index["active_success",s]["n"] for s in ("star","ring")),
             "holder_faults_verified":2*repeats,"relay_faults_verified":2*repeats,
             "seed_faults_verified":2*repeats,"candidate_faults_verified":2*repeats,
             "nonpassed_attempts":failed}
    (output/"summary.json").write_text(json.dumps(summary,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    paragraphs=[
        f'Стенд: {manifest["platform"]}; Python {manifest["python"]}; {manifest["openssl"]}.',
        f'Проверено {2*repeats} завершённых холодных прогонов ({repeats} на схему), '
        f'{summary["lookups_verified"]} контрольных lookup, {summary["active_messages_verified"]} активных доставок, '
        f'по {2*repeats} отказов seed, хранителя, кандидата и ретранслятора.',
        f'Незавершённых/неуспешных попыток: {failed}; все перечислены в attempts.csv. '
        'Статистика ниже условна для завершённых прогонов, а не оценка вероятности успеха всех запусков. '
        'Исходные сбои не удаляются, если запуск прерывается и затем возобновляется.',
        'Фактор: исключительно схема начальных bootstrap-связей; параметры протокола одинаковы. '
        'Это не физические топологии сети. Все узлы работают на loopback одной машины; netem отключён.',
    ]
    for key in ("convergence_ms","lookup_ms","lookup_rpc","lookup_iterations","holder_read_ms",
                "tunnel_build_ms","cold_delivery_ms","active_delivery_ms","relay_recovery_ms"):
        a,b=index[key,"star"],index[key,"ring"]
        paragraphs.append(f'{METRICS[key][0]}: медианы Star {fmt(a["median"])} и Ring {fmt(b["median"])} {a["unit"]}; '
                          f'разность Ring−Star {fmt(b["median"]-a["median"])} {a["unit"]}.')
    paragraphs += [
        'Все длительности измерены perf_counter (монотонные миллисекунды); UTC и Unix timestamps нужны для аудита. '
        'Время сходимости включает подготовку и старт узлов; время построения включает discovery и TLS; '
        'активная доставка измеряет отправку до ACK, а не одностороннюю задержку. '
        'Время восстановления — от начала остановки ретранслятора до ACK сообщения на новом маршруте.',
        'Графики показывают все наблюдения, min–max и медиану, не доверительные интервалы. '
        'p95 — порядковая статистика nearest rank при n ≥ 20; p99 не вычисляется. Выбросы не исключаются.',
        'Поиск и сообщения внутри одного прогона зависимы; независимых холодных прогонов всего '
        f'{repeats} на схему. per_run.csv содержит отдельную статистику каждого прогона. '
        'Отличия описательные, не доказательство причинного преимущества, статистической значимости или '
        'производительности распределённой сети. Не исследовались внешняя сеть, NAT, мобильность, '
        'нагрузка свыше 15 узлов, анонимность или стойкость против всех атак. '
        'Случайные идентичности и локальная нагрузка меняются между повторами.'
    ]
    columns=["metric","scheme","unit","n","min","max","median","mean","p95"]
    def cells(s):
        return [s["metric"],s["scheme"],s["unit"],str(s["n"]),*[fmt(s[k]) for k in columns[4:]]]
    markdown=["# Этап 8. Результаты эксперимента","",*sum(([p,""] for p in paragraphs),[]),
              "| "+" | ".join(columns)+" |","|"+"|".join(["---"]*len(columns))+"|"]
    markdown += ["| "+" | ".join(cells(s))+" |" for s in stats]
    markdown += ["","## Графики",""]+[f'![{METRICS[k][0]}](charts/{k}.svg)\n' for k in CHARTS]
    (output/"report.md").write_text("\n".join(markdown)+"\n",encoding="utf-8")
    html=['<!doctype html><html lang="ru"><meta charset="utf-8"><title>Этап 8 — результаты</title>',
          '<style>body{font:16px/1.5 Arial,sans-serif;color:#142a40;max-width:1020px;margin:32px auto;padding:0 20px} '
          'h1,h2{color:#163d67} table{width:100%;border-collapse:collapse;font-size:13px} td,th{border-bottom:1px solid #d5e0e9;padding:7px;text-align:right} '
          'td:first-child,th:first-child{text-align:left} th{background:#e8f0f7} img{max-width:100%;height:auto} figure{margin:24px 0}</style>',
          '<body><h1>Этап 8. Результаты эксперимента</h1>',
          *[f'<p>{escape(p)}</p>' for p in paragraphs],
          '<h2>Описательная статистика</h2><table><thead><tr>',
          *[f'<th>{k}</th>' for k in columns],'</tr></thead><tbody>']
    html += ['<tr>'+''.join(f'<td>{escape(v)}</td>' for v in cells(s))+'</tr>' for s in stats]
    html += ['</tbody></table><h2>Сравнение Star и Ring</h2>',
             *[f'<figure><img src="charts/{k}.svg" alt="{escape(METRICS[k][0])}"></figure>' for k in CHARTS],
             '</body></html>']
    (output/"report.html").write_text("\n".join(html)+"\n",encoding="utf-8")
    return summary


if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("directory",type=Path)
    p.add_argument("--report-dir",type=Path)
    a=p.parse_args()
    summary=make_report(a.directory,a.report_dir or a.directory/"analysis")
    print(json.dumps(summary,ensure_ascii=False,indent=2))
    print("STAGE 8 REPORT OK")
