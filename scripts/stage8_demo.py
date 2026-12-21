"""Balanced repeated stage-6 experiments with immutable raw evidence and resume."""
import argparse
import asyncio
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import random
import ssl
import subprocess
import sys
import time
import uuid

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from scripts.stage2_demo import dump
from scripts.stage6_demo import load_profile, scenario
from scripts.verify_stage6_evidence import verify_scheme


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def hashes(folder):
    folder=Path(folder)
    return {p.relative_to(folder).as_posix():sha256(p) for p in
            sorted(folder.rglob("*")) if p.is_file()}


def code_version():
    paths=[*ROOT.glob("overlay/*.py"),*ROOT.glob("scripts/*.py"),*ROOT.glob("configs/stage6/*.json"),
           *ROOT.glob("configs/stage8/*.json"),ROOT/"main.py",ROOT/"requirements.txt"]
    files={p.relative_to(ROOT).as_posix():sha256(p) for p in sorted(paths)}
    digest=hashlib.sha256(json.dumps(files,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    try:
        commit=subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True,
                                        stderr=subprocess.DEVNULL,timeout=10).strip()
    except (OSError,subprocess.SubprocessError):
        commit=None
    return {"base_git_commit":commit,"source_sha256":digest,"file_sha256":files,
            "note":"source digest identifies actual working code, even before Git commit"}


def schedule(config):
    if (config["schemes"]!=["star","ring"] or config["repeats_per_scheme"]<5
            or config["active_messages_per_run"]<30 or type(config["orchestrator_seed"]) is not int):
        raise ValueError("experiment requires at least five runs of each scheme and 30 active messages per run")
    rng=random.Random(config["orchestrator_seed"])
    start=rng.randrange(2)
    result=[]
    for i in range(1,config["repeats_per_scheme"]+1):
        seed=rng.getrandbits(64)
        order=["star","ring"] if (i-1+start)%2==0 else ["ring","star"]
        for scheme in order:
            result.append({"run_id":f"rep{i:02d}_{scheme}","replicate":i,"scheme":scheme,"workload_seed":seed})
    return result


def previous_attempts(path):
    return sorted(p for p in path.glob("attempt_*") if p.is_dir())


async def execute(output, manifest):
    config=manifest["experiment"]
    for entry in manifest["schedule"]:
        scheme=entry["scheme"]
        run=output/"runs"/entry["run_id"]
        run.mkdir(parents=True,exist_ok=True)
        attempts=previous_attempts(run)
        passed=[a for a in attempts if (a/"status.json").exists() and read(a/"status.json")["status"]=="passed"]
        if passed:
            if len(passed)!=1:
                raise RuntimeError("more than one completed attempt in planned run")
            # Verify preserved files before skipping a completed run.
            saved=read(passed[0]/"raw_hashes.json")
            if saved!=hashes(passed[0]/scheme):
                raise RuntimeError("previous raw evidence was changed")
            verify_scheme(passed[0]/scheme)
            print("RESUME SKIP",entry["run_id"],flush=True)
            continue
        attempt=run/f"attempt_{len(attempts)+1:02d}"
        attempt.mkdir()
        state=ROOT/"state"/"stage8"/manifest["run_id"]/entry["run_id"]/attempt.name
        meta={**entry,"attempt_id":attempt.name,"started_utc":utc_now(),
              "code_version":manifest["code_version"],"profile":manifest["profiles"][scheme],
              "orchestrator_seed":config["orchestrator_seed"],"netem":config["netem"],
              "active_messages_per_run":config["active_messages_per_run"],
              "time_base":"perf_counter milliseconds; UTC timestamps for lifecycle/audit",
              "identity_seed":"fresh OS cryptographic randomness; not fixed by workload_seed"}
        dump(attempt/"manifest.json",meta)
        dump(attempt/"status.json",{"status":"running"})
        print("RUN",entry["run_id"],attempt.name,flush=True)
        try:
            result=await scenario(attempt,state,manifest["profiles"][scheme],
                                  active_messages=config["active_messages_per_run"],lookup_seed=entry["workload_seed"])
            verified=verify_scheme(attempt/scheme)
            data=read(attempt/scheme/"configuration.json")
            meta["bootstrap_edges"]=data["bootstrap_edges"]
            meta["seed_node_id"]=data["node_configs"][0]["node_id"]
            meta["node_ids"]=[n["node_id"] for n in data["node_configs"]]
            meta["ended_utc"]=utc_now()
            dump(attempt/"manifest.json",meta)
            dump(attempt/"raw_hashes.json",hashes(attempt/scheme))
            dump(attempt/"status.json",{"status":"passed","result":result,"verified":verified})
            print(json.dumps({"run_id":entry["run_id"],"result":result},ensure_ascii=False),flush=True)
        except BaseException as exc:
            # A failed/incomplete attempt is retained, never silently replaced.
            dump(attempt/"status.json",{"status":"failed","error":f"{type(exc).__name__}: {exc}",
                                         "ended_utc":utc_now()})
            if (attempt/scheme).exists():
                dump(attempt/"raw_hashes.json",hashes(attempt/scheme))
            raise
    print("STAGE 8 SERIES OK:",output)


async def main(args):
    config=read(ROOT/"configs"/"stage8"/"experiment.json")
    version=code_version()
    if args.resume:
        if not args.output:
            raise ValueError("--resume requires --output")
        output=Path(args.output)
        manifest=read(output/"manifest.json")
        if (manifest["experiment"]!=config or manifest["code_version"]["source_sha256"]!=version["source_sha256"]
                or manifest["schedule"]!=schedule(config)):
            raise ValueError("resume requires the same code and configuration; use a new output directory")
    else:
        run_id=time.strftime("%Y%m%d_%H%M%S")+"_"+uuid.uuid4().hex[:6]
        output=Path(args.output) if args.output else ROOT/"results"/f"stage8_run_{run_id}"
        output.mkdir(parents=True,exist_ok=False)
        profiles={s:load_profile(ROOT/"configs"/"stage6"/f"{s}.json") for s in config["schemes"]}
        if {k:v for k,v in profiles["star"].items() if k!="scheme"}!={k:v for k,v in profiles["ring"].items() if k!="scheme"}:
            raise ValueError("only bootstrap scheme may change")
        manifest={"stage":8,"run_id":run_id,"started_utc":utc_now(),"platform":platform.platform(),
                  "python":platform.python_version(),"openssl":ssl.OPENSSL_VERSION,
                  "code_version":version,"experiment":config,"profiles":profiles,"schedule":schedule(config),
                  "time_base":"perf_counter milliseconds; UTC timestamps for audit",
                  "convergence":"two consecutive >=95% successful fixed workload rounds, <=10% contact drift, min 1s window",
                  "underlay":"loopback; independent logical nodes; no physical topology claim"}
        dump(output/"manifest.json",manifest)
    await execute(output,manifest)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--output",help="new public raw evidence directory")
    p.add_argument("--resume",action="store_true",help="resume completed plan, retaining prior incomplete attempts")
    asyncio.run(main(p.parse_args()))
