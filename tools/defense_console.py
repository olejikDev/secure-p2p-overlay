"""Interactive operator console for the local educational overlay (bounded experimental parameters)."""
import argparse
import asyncio
from dataclasses import replace
import hashlib
import importlib.metadata
import json
from pathlib import Path
import platform
import shlex
import ssl
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from overlay.records import NodeRecord, record_key, MIN_TTL, MAX_TTL
from overlay.routing import validate_id, validate_address
from overlay.tunnel import TunnelNode, MAX_TEXT
from overlay.protocol import ProtocolError
from scripts.stage2_demo import dump
from scripts.stage4_demo import events
from scripts.stage5_demo import RelayCapture, wait_rebuilt
from scripts.stage6_demo import ScalePilot, load_profile, converge, nondegenerate
from scripts.stage8_demo import code_version, utc_now, hashes
from scripts.verify_stage5_capture import verify

HELP = """Commands (quote text containing spaces):
nodes | buckets SOURCE | unknown SOURCE | missing
lookup SOURCE TARGET [1|3] | referrals SOURCE PEER TARGET
ping SOURCE HOST PORT EXPECTED_NODEID
store OWNER [TTL] [HOST PORT] | find READER OWNER_OR_RAW_KEY | holders OWNER_OR_RAW_KEY
stop NODE [NODE ...] | restart NODE | add NEW_NAME BOOTSTRAP [PORT]
timeout SOURCE SECONDS | limits SOURCE | route SOURCE
set-k NODE K | set-r OWNER R | set-relays SOURCE COUNT  (experimental mode)
send SOURCE TARGET "text" | size SOURCE TARGET BYTE_COUNT
replay SOURCE | restart-replay SOURCE
failrelay SOURCE RELAY_INDEX "new text" | capture SOURCE
wrong-pin SOURCE EXPECTED_NODE ACTUAL_NODE
wait SECONDS | refresh SOURCE | quit
Aliases are resolved only by the operator to NodeIDs, not fed into routing.
Default k=3, R=3, two relays. Start with --experimental-parameters to change them."""
def ensure(ok, message):
    if not ok:
        raise ValueError(message)

class Console:
    def __init__(self, pilot, folder):
        self.pilot, self.folder = pilot, folder
        self.capture = RelayCapture()
        self.last = {}
        self.counter = 0

    def node(self, name, live=True):
        n = next((x for x in self.pilot.nodes if x.c.name == name or x.identity.node_id == name),None)
        ensure(n is not None, "unknown node name/ID; run nodes")
        ensure(not live or n.server is not None, "node is offline")
        return n

    def nid(self, alias):
        n = next((n for n in self.pilot.nodes if n.c.name == alias),None)
        return n.identity.node_id if n else validate_id(alias)

    def key(self, token):
        n = next((n for n in self.pilot.nodes if n.c.name == token),None)
        return record_key(n.identity.node_id) if n else validate_id(token)

    def names(self, ids):
        names = {n.identity.node_id:n.c.name for n in self.pilot.nodes}
        return [names.get(n,n) for n in ids]

    def pin_port(self,n):
        n.c = replace(n.c,port=n.contact.port)
        n.config = replace(n.config,transport=n.c)
        n.relay_observer = self.capture

    async def restart(self,n):
        before=n.contact.as_dict()
        if n.server is not None:
            await n.stop()
        await n.start()
        ensure(n.contact.as_dict()==before,"restart unexpectedly changed identity/address")
        await n.join()
        return {"node":n.c.name,"contact":n.contact.as_dict(),"same_identity_endpoint":True}

    async def send(self,source,target,phrase,mid=None):
        target=self.nid(target)
        if len(phrase.encode("utf-8")) > MAX_TEXT:
            # Exercise the real validation without emitting oversized network data.
            return await source.manager.send(target,phrase,mid)
        delivery=await source.manager.send(target,phrase,mid)
        self.last[source.c.name]=(target,phrase,delivery)
        return {**delivery,"route_names":self.names(delivery["route"])}

    async def command(self,line,where):
        parts=shlex.split(line)
        if not parts:
            return {}
        op,*a=parts
        if op=="help" and not a: print(HELP,flush=True);return {}
        if op=="nodes" and not a:
            return [{"name":n.c.name,"live":n.server is not None,"node_id":n.identity.node_id,
                     "host":n.contact.host,"port":n.contact.port,
                     "record_key":record_key(n.identity.node_id),
                     "contacts":len(n.routing.all_contacts())} for n in self.pilot.nodes]
        if op=="buckets" and len(a)==1: return self.node(a[0]).export()
        if op=="unknown" and len(a)==1:
            source=self.node(a[0])
            return [{"name":n.c.name,"node_id":n.identity.node_id} for n in self.pilot.online()
                    if n is not source and not source.routing.contains(n.identity.node_id)]
        if op=="missing" and not a:
            # Fresh random syntactically valid target, not in this stand.
            return {"node_id":hashlib.sha256(uuid.uuid4().bytes).hexdigest()}
        if op=="lookup" and len(a) in (2,3):
            source=self.node(a[0])
            return (await source.lookup_node(self.nid(a[1]),experimental_alpha=int(a[2]) if len(a)==3 else None)).as_dict()
        if op=="referrals" and len(a)==3:
            source,peer=self.node(a[0]),self.node(a[1])
            # Use explicit operator-selected address only in this direct RPC test,
            # never in normal iterative lookup.
            sender, contacts=await source.find_node(peer.contact,self.nid(a[2]))
            return {"responder":sender.as_dict(),"count":len(contacts),"configured_k":source.config.k,
                    "contacts":[c.as_dict() for c in contacts]}
        if op=="ping" and len(a)==4:
            source=self.node(a[0])
            host,port=validate_address(a[1],int(a[2]))
            ensure(host=="127.0.0.1","local stand only")
            expected=self.nid(a[3])
            # Explicit pin test; no modification to the routing table/config.
            old=source.pins.get((host,port))
            source.pins[(host,port)]=expected
            try:
                peer=await source.ping(host,port)
                return {"authenticated":True,"peer":peer.as_dict()}
            finally:
                if old is None: source.pins.pop((host,port),None)
                else: source.pins[(host,port)]=old
        if op=="store" and len(a) in (1,2,4):
            owner=self.node(a[0]); ttl=int(a[1]) if len(a)>=2 else owner.config.record_ttl
            endpoint=(owner.contact.host,owner.contact.port)
            if len(a)==4:
                endpoint=validate_address(a[2],int(a[3]))
                ensure(endpoint[0]=="127.0.0.1","local stand only")
            ensure(MIN_TTL<=ttl<=MAX_TTL,"TTL must be 120..300 seconds")
            # Real signature from owner and ordinary STORE lookup; no arbitrary
            # key is allowed because key = SHA256('node:' + owner NodeID).
            record=NodeRecord.create(owner.identity,(endpoint,),owner.sequence.next(),ttl)
            owner.records.remember(record.key,record)
            outcome=await owner.put_record(record.key,record)
            return {"key":record.key,"record":record.as_dict(),"store":outcome.as_dict(),
                    "holders":self.names([n.identity.node_id for n in self.pilot.online() if n.records.get(record.key)==record])}
        if op=="find" and len(a)==2: return (await self.node(a[0]).lookup_value(self.key(a[1]))).as_dict()
        if op=="holders" and len(a)==1:
            key=self.key(a[0])
            return {"key":key,"live_holders":[n.c.name for n in self.pilot.online() if n.records.get(key) is not None]}
        if op=="stop" and a:
            nodes=[self.node(name) for name in a]
            ensure(len({n.c.name for n in nodes})==len(nodes),"duplicate node selection")
            for n in nodes: await n.stop()
            return {"stopped":[n.c.name for n in nodes],"live":len(self.pilot.online())}
        if op=="restart" and len(a)==1: return await self.restart(self.node(a[0],False))
        if op=="add" and len(a) in (2,3):
            name,seed=a[0],self.node(a[1])
            ensure(name.isascii() and name.isalnum() and len(name)<=24,"new name must be ASCII alphanumeric")
            ensure(not any(n.c.name==name for n in self.pilot.nodes),"name already exists")
            ensure(len(self.pilot.online())<16,"demo allows at most 16 live nodes")
            port=int(a[2]) if len(a)==3 else 0
            ensure(port==0 or 1024<=port<=65535,"invalid port")
            state=self.pilot.state/name
            self.pilot.ca.issue(state,"127.0.0.1")
            pin=(seed.contact.host,seed.contact.port,seed.identity.node_id)
            config=replace(seed.config,state_dir=state,transport=replace(seed.c,name=name,port=port),
                           bootstrap=(pin[:2],),bootstrap_pins=(pin,))
            n=TunnelNode(config,relay_observer=self.capture,heartbeat=seed.manager.heartbeat,ttl=seed.manager.ttl)
            self.pilot.nodes.append(n)
            await n.start(); self.pin_port(n); await n.join()
            self.pilot.node_configs.append({"name":name,"node_id":n.identity.node_id,"host":n.contact.host,
                                            "port":n.contact.port,"state_name":name,
                                            "bootstrap":[{"host":pin[0],"port":pin[1],"node_id":pin[2]}]})
            return {"joined":n.export(),"bootstrap":seed.c.name}
        if op=="timeout" and len(a)==2:
            n=self.node(a[0]); seconds=float(a[1])
            ensure(n.manager.heartbeat<seconds<=30,"timeout must exceed heartbeat and be <=30s")
            old=n.c.timeout
            n.c=replace(n.c,timeout=seconds);n.config=replace(n.config,transport=n.c)
            # New outgoing RPCs use new timeout; existing streams and server
            # listener handshake setting retain original config until restart.
            return {"old_seconds":old,"new_outgoing_rpc_seconds":seconds}
        if op=="set-k" and len(a)==2:
            n=self.node(a[0]); k=int(a[1])
            ensure(n.config.experimental_parameters,"start with --experimental-parameters")
            config=replace(n.config,k=k)  # validate all bounds before changing state
            old=n.config.k
            removed=await n.routing.resize(k)
            n.config=config
            n.event("parameter_changed",parameter="k",old=old,new=k,removed=removed)
            return {"node":n.c.name,"old_k":old,"new_k":k,"removed":removed,
                    "bucket_sizes":[len(b) for b in n.routing.buckets if b],
                    "max_bucket_size":max(map(len,n.routing.buckets))}
        if op=="set-r" and len(a)==2:
            n=self.node(a[0]); r=int(a[1])
            ensure(n.config.experimental_parameters,"start with --experimental-parameters")
            old=n.config.replication_factor
            n.config=replace(n.config,replication_factor=r)
            n.event("parameter_changed",parameter="R",old=old,new=r)
            return {"node":n.c.name,"old_R":old,"new_R":r,
                    "quorum":r//2+1,"applies_to":"subsequent STORE; existing replicas expire normally"}
        if op=="set-relays" and len(a)==2:
            n=self.node(a[0]); count=int(a[1])
            ensure(n.config.experimental_parameters,"start with --experimental-parameters")
            old=await n.manager.set_relay_count(count)
            n.event("parameter_changed",parameter="relays",old=old,new=count)
            return {"node":n.c.name,"old_relays":old,"new_relays":count,
                    "applies_to":"next tunnel; previous active tunnel closed if count changed"}
        if op=="limits" and len(a)==1:
            n=self.node(a[0])
            return {"k":n.config.k,"alpha":n.config.alpha,"R":n.config.replication_factor,
                    "relays":n.manager.relay_count,"experimental_parameters":n.config.experimental_parameters,"max_rpc_payload":n.c.MAX_FRAME_PAYLOAD,"max_text_utf8_bytes":MAX_TEXT,
                    "timeout":n.c.timeout,"heartbeat":n.manager.heartbeat,
                    "record_ttl":n.config.record_ttl}
        if op=="route" and len(a)==1:
            n=self.node(a[0])
            r=n.manager.route
            return {"state":n.manager.state,"tunnel":r.as_dict() if r else None,
                    "route_names":self.names(r.ids) if r else [],"states":events(n,"tunnel_state")}
        if op=="send" and len(a)==3: return await self.send(self.node(a[0]),a[1],a[2])
        if op=="size" and len(a)==3:
            count=int(a[2]); ensure(1<=count<=131072,"requested test size out of range")
            return await self.send(self.node(a[0]),a[1],"X"*count)
        if op in ("replay","restart-replay") and len(a)==1:
            source=self.node(a[0]);ensure(source.c.name in self.last,"send a message first")
            target,phrase,old=self.last[source.c.name]
            if op=="restart-replay":
                await source.manager.stop()
                await self.restart(self.node(target,False))
            result=await self.send(source,target,phrase,old["message_id"])
            ensure(result["duplicate"],"duplicate was not rejected for processing")
            if op=="restart-replay": ensure(old["tunnel_id"]!=result["tunnel_id"],"new tunnel required")
            return result
        if op=="failrelay" and len(a)==3:
            source=self.node(a[0]); idx=int(a[1])
            ensure(source.manager.state=="ACTIVE" and 1<=idx<len(source.manager.route.ids)-1,"choose index of an active relay")
            old=source.manager.route
            victim=self.node(old.ids[idx])
            start=time.perf_counter()
            await victim.stop()
            rebuilt=await wait_rebuilt(source,old.tunnel_id,timeout=60)
            ensure(victim.identity.node_id not in rebuilt.ids,"stopped relay reused")
            ensure(len(rebuilt.ids)==source.manager.relay_count+2,"rebuilt with wrong relay count")
            result=await self.send(source,rebuilt.ids[-1],a[2])
            states=events(source,"tunnel_state")
            ensure(any(e["state"]=="DEGRADED" and e["tunnel_id"]==old.tunnel_id for e in states),"missing DEGRADED")
            return {"stopped":victim.c.name,"old_route":self.names(old.ids),"new_route":self.names(rebuilt.ids),
                    "old_tunnel":old.tunnel_id,"new_tunnel":rebuilt.tunnel_id,
                    "recovery_ms":(time.perf_counter()-start)*1000,"send":result,"states":states}
        if op=="capture" and len(a)==1:
            source=self.node(a[0]);ensure(source.c.name in self.last,"send first")
            target,phrase,d=self.last[source.c.name]
            out=[]
            # Reconstruct actual inner TLS records captured during forwarding at every relay.
            for nid in d["route"][1:-1]:
                n=self.node(nid,False);folder=where/n.c.name
                self.capture.export(folder,nid,d["tunnel_id"],[phrase.encode()] if len(phrase.encode())>=8 else [])
                pcap=(folder/"inner_tls.pcap").read_bytes()
                out.append({**verify(folder),"pcap":str(folder/"inner_tls.pcap"),
                            "exact_phrase_absent":phrase.encode() not in pcap,
                            "marker_length":len(phrase.encode()),"capture_kind":"actual inner TLS records USER0"})
            return out
        if op=="wrong-pin" and len(a)==3:
            src,expected,actual=(self.node(name) for name in a)
            ensure(len({src.c.name,expected.c.name,actual.c.name})==3,"choose three distinct nodes")
            try:
                conn=await src.open_rpc_connection(actual.contact.host,actual.contact.port,expected.contact)
            except ProtocolError as exc:
                ensure("expected NodeID/key" in str(exc),"other protocol error: "+str(exc))
                return {"rejected":True,"reason":str(exc),"expected":expected.identity.node_id,
                        "presented":actual.identity.node_id}
            await conn.close()
            raise RuntimeError("wrong identity accepted")
        if op=="wait" and len(a)==1:
            seconds=float(a[0]);ensure(0<=seconds<=310,"wait limit 310 seconds")
            await asyncio.sleep(seconds);return {"waited_seconds":seconds}
        if op=="refresh" and len(a)==1: return (await self.node(a[0]).refresh_once()).as_dict()
        raise ValueError("unknown command or wrong parameters; type help")

    async def execute(self,line):
        self.counter+=1
        where=self.folder/"commands"/f"{self.counter:03d}"
        where.mkdir(parents=True)
        started=utc_now()
        try:
            result=await self.command(line,where)
            state="ok"
        except (ValueError,OSError,TimeoutError,RuntimeError) as e:
            result={"error":type(e).__name__,"detail":str(e)}
            state="rejected"
        # Text is a demonstration phrase, but do not publish text or private data in logs.
        entry={"command":line.strip().split(maxsplit=1)[0] if line.strip() else "", "started_utc":started,
               "status":state,"result":result}
        dump(where/"result.json",entry)
        print(json.dumps(entry,ensure_ascii=False),flush=True)
        return entry

async def main(args):
    folder=args.output.resolve();folder.mkdir(parents=True,exist_ok=False)
    profile=load_profile(ROOT/"configs/stage6"/f"{args.scheme}.json")
    deps={k:importlib.metadata.version(k) for k in ("msgpack","cryptography")}
    req=dict(line.split("==") for line in (ROOT/"requirements.txt").read_text().splitlines() if line)
    ensure(args.diagnostic or deps==req,"install pinned requirements before defense")
    run_id=uuid.uuid4().hex
    code=code_version()
    try:
        tag=subprocess.check_output(["git","describe","--tags","--exact-match","HEAD"],cwd=ROOT,text=True,stderr=subprocess.DEVNULL).strip()
    except (OSError,subprocess.SubprocessError): tag=None
    dump(folder/"manifest.json",{"run_id":run_id,"created_utc":utc_now(),"platform":platform.platform(),
         "python":sys.version,"openssl":ssl.OPENSSL_VERSION,"dependencies":deps,"dependencies_exact":deps==req,
         "profile":profile,"code_version":code,"tag":tag,
         "console_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),"diagnostic":args.diagnostic,
         "experimental_parameters":args.experimental_parameters or args.parameters_smoke})
    pilot=ScalePilot(ROOT/"state/defense_console"/run_id,profile)
    console=Console(pilot,folder)
    try:
        t=time.perf_counter()
        await pilot.start()
        for n in pilot.nodes: console.pin_port(n)
        elapsed,_=await converge(pilot,folder,t)
        tables=pilot.tables();degree=nondegenerate(tables,profile["nodes"])
        dump(folder/"routing_before.json",tables);dump(folder/"nondegenerate.json",degree)
        ensure(degree["passed"],"DHT not ready: degenerate tables")
        dump(folder/"initial_configuration.json",{**profile,"node_configs":pilot.node_configs,
                                                  "bootstrap_edges":pilot.edges})
        # Activate only after original baseline convergence; no peer can enable this mode.
        if args.experimental_parameters or args.parameters_smoke:
            for n in pilot.nodes:
                n.config=replace(n.config,experimental_parameters=True)
        print("DEFENSE CONSOLE READY",json.dumps({"elapsed_ms":elapsed,**degree}),flush=True)
        if args.smoke or args.parameters_smoke:
            if args.parameters_smoke:
                await parameters_smoke(console)
            else:
                await smoke(console)
            dump(folder/"summary.json",{"status":"diagnostic_passed" if args.diagnostic else "passed",
                "mode":"parameters_smoke" if args.parameters_smoke else "smoke","commands":console.counter,"dependencies_exact":deps==req,"finished_utc":utc_now()})
            print("DEFENSE PARAMETERS SMOKE OK" if args.parameters_smoke else "DEFENSE CONSOLE SMOKE OK",flush=True)
        else:
            print(HELP,flush=True)
            while True:
                try: line=await asyncio.to_thread(input,"overlay> ")
                except EOFError: break
                if line.strip()=="quit": break
                try: await console.execute(line)
                except ValueError as exc: print("Invalid command:",exc,flush=True)
            dump(folder/"summary.json",{"status":"session_closed","mode":"interactive","commands":console.counter,
                "dependencies_exact":deps==req,"finished_utc":utc_now()})
    except BaseException as exc:
        dump(folder/"summary.json",{"status":"failed","error":f"{type(exc).__name__}: {exc}","commands":console.counter})
        raise
    finally:
        await pilot.stop()
        pilot.export(folder)
        dump(folder/"evidence_sha256.json",hashes(folder))

async def smoke(c):
    # Parameterized actual operations, not synthetic assertions.
    async def cmd(line,status="ok"):
        r=await c.execute(line);ensure(r["status"]==status, f"smoke failure: {line}");return r["result"]
    ns=c.pilot.online()
    source=next(n for n in ns if any(other is not n and not n.routing.contains(other.identity.node_id) for other in ns))
    dest=next(n for n in ns if n is not source and not source.routing.contains(n.identity.node_id))
    s,d=source.c.name,dest.c.name
    r=await cmd(f"lookup {s} {d}");ensure(r["success"],"unknown target lookup")
    r=await cmd(f"lookup {s} {'0'*64} 1");ensure(not r["success"],"nonexistent target")
    r=await cmd(f"store {d} 120");ensure(r["store"]["ack_count"]==3,"three replicas")
    holder=next(n for n in r["holders"] if n not in (s,d))
    await cmd(f"stop {holder}")
    r=await cmd(f"find {s} {d}");ensure(r["success"],"holder read")
    await cmd(f"send {s} {d} 'defense smoke marker 2026'")
    await cmd(f"capture {s}")
    await cmd(f"replay {s}")
    await cmd(f"restart-replay {s}")
    await cmd(f"failrelay {s} 2 'another smoke marker 2026'")
    await cmd(f"capture {s}")
    await cmd(f"size {s} {d} 4097","rejected")
    available=[n.c.name for n in c.pilot.online() if n.c.name!=s]
    await cmd(f"wrong-pin {s} {available[0]} {available[1]}")
    await cmd(f"timeout {s} 2")
    await cmd(f"lookup {s} {d} 3")
    await cmd(f"restart {holder}")
    await cmd(f"add newnode {s}")
    await cmd(f"referrals {s} {d} {available[0]}")
    peer=c.node(d)
    await cmd(f"ping {s} {peer.contact.host} {peer.contact.port} {peer.identity.node_id}")
    # Application and transport bounds differ: 4096 text bytes vs 65536 frame payload.
    await cmd(f"size {s} {d} 4096")
    await cmd(f"size {s} {d} 65536","rejected")
    # Change owner -> different valid record key. Query with the raw key.
    owner=next(n for n in c.pilot.online() if n.c.name not in (s,d))
    stored=await cmd(f"store {owner.c.name} 180")
    ensure(stored["store"]["ack_count"]==3,"second record replicas")
    holders=stored["holders"]
    reader=next(n.c.name for n in c.pilot.online() if n.c.name not in holders)
    await cmd(f"find {reader} {stored['key']}")
    await cmd("stop "+" ".join(holders[:2]))
    await cmd(f"find {reader} {stored['key']}")
    await cmd(f"stop {holders[2]}")
    absent=await cmd(f"find {reader} {stored['key']}")
    ensure(not absent["success"],"all replicas stopped but record returned")
    for h in holders: await cmd(f"restart {h}")
    await cmd(f"stop {d}")
    await cmd(f"send {s} {d} 'offline destination test'","rejected")
    await cmd(f"restart {d}")
    if c.node("node1",False).server is not None:
        await cmd("stop node1")
        live=c.pilot.online()
        await cmd(f"lookup {live[0].c.name} {live[-1].c.name}")
        await cmd("restart node1")

async def parameters_smoke(c):
    """Check observable changes using real authenticated RPC and TLS delivery."""
    async def cmd(line,status="ok"):
        r=await c.execute(line)
        ensure(r["status"]==status, f"parameter smoke failure: {line}")
        return r["result"]

    nodes=c.pilot.online()
    peer=max(nodes,key=lambda n:len(n.routing.all_contacts()))
    src=next(n for n in nodes if n is not peer)
    dest=next(n for n in nodes if n not in (peer,src))
    s,p,d=src.c.name,peer.c.name,dest.c.name
    before=await cmd(f"limits {p}")
    ensure(before["k"]==3,"initial k")
    for k in (2,4):
        resized=await cmd(f"set-k {p} {k}")
        ensure(resized["max_bucket_size"]<=k and resized["new_k"]==k,"bucket bound")
        response=await cmd(f"referrals {s} {p} {d}")
        ensure(response["count"]==k,"actual FIND_NODE response count")
    await cmd(f"set-k {p} 1","rejected")
    await cmd(f"set-k {p} 3")
    # New keys ensure old replicas cannot inflate the count.
    owners=[n for n in nodes if n not in (src,dest,peer)][:2]
    for owner,r in zip(owners,(2,4)):
        name=owner.c.name
        change=await cmd(f"set-r {name} {r}")
        ensure(change["quorum"]==r//2+1,"quorum")
        outcome=await cmd(f"store {name} 180")
        ensure(outcome["store"]["success"] and outcome["store"]["ack_count"]==r
               and len(outcome["store"]["selected"])==r and len(outcome["holders"])==r,
               "actual replica count")
        holders=await cmd(f"holders {name}")
        ensure(len(holders["live_holders"])==r,"physical holders")
        reader=next(n for n in nodes if n.c.name not in holders["live_holders"])
        value=await cmd(f"find {reader.c.name} {name}")
        ensure(value["success"],"read from non-holder")
        await cmd(f"set-r {name} 3")
    await cmd(f"set-r {s} 5","rejected")
    first=await cmd(f"send {s} {d} 'baseline route message 2026'")
    ensure(len(first["route"])==4,"two relay baseline")
    for count in (3,4):
        await cmd(f"set-relays {s} {count}")
        delivery=await cmd(f"send {s} {d} 'experiment {count} relays marker 2026'")
        ensure(delivery["delivered"] and len(delivery["route"])==count+2
               and len(set(delivery["route"]))==count+2
               and delivery["tunnel_id"]!=first["tunnel_id"],"real new tunnel length")
        captures=await cmd(f"capture {s}")
        ensure(len(captures)==count and all(x["raw_stream_match"] and x["exact_phrase_absent"]
                                               for x in captures),"capture at all relays")
        first=delivery
    recovery=await cmd(f"failrelay {s} 3 'after middle relay stop 2026'")
    ensure(len(recovery["new_route"])==6 and recovery["send"]["delivered"],"four relay recovery")
    await cmd(f"set-relays {s} 1","rejected")
    await cmd(f"set-relays {s} 2")
    result=await cmd(f"send {s} {d} 'restored two relay route 2026'")
    ensure(result["delivered"] and len(result["route"])==4,"restored baseline")
    dump(c.folder/"parameters_verified.json",{"k_values":[2,4,3],"replica_counts":[2,4],
         "relay_counts":[2,3,4,2],"middle_relay_recovery":True,
         "actual_rpc_and_tls":True,"invalid_values_rejected":True})

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--scheme",choices=["star","ring"],default="star")
    p.add_argument("--diagnostic",action="store_true",help="local dependency mismatch; not acceptance")
    checks=p.add_mutually_exclusive_group()
    checks.add_argument("--smoke",action="store_true",help="exercise real commands and check outcomes")
    checks.add_argument("--parameters-smoke",action="store_true",help="check actual k/R/relay changes")
    p.add_argument("--experimental-parameters",action="store_true",help="enable bounded interactive parameter changes")
    a=p.parse_args()
    asyncio.run(main(a))
