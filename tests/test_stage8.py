import copy
import math
from pathlib import Path
import tempfile
import unittest
from xml.etree import ElementTree
from scripts.stage8_demo import hashes, schedule
from scripts.stage8_report import describe, svg_chart, verify_messages


class ExperimentTests(unittest.TestCase):
    def config(self):
        return {"schemes":["star","ring"],"repeats_per_scheme":5,
                "active_messages_per_run":30,"orchestrator_seed":123}

    def test_schedule_balanced_and_repeatable(self):
        config=self.config()
        plan=schedule(config)
        self.assertEqual(plan,schedule(config))
        self.assertEqual(len(plan),10)
        self.assertEqual(len({p["run_id"] for p in plan}),10)
        for i in range(0,len(plan),2):
            self.assertEqual({p["scheme"] for p in plan[i:i+2]},{"star","ring"})
            self.assertEqual(plan[i]["workload_seed"],plan[i+1]["workload_seed"])
            if i:
                self.assertNotEqual(plan[i]["scheme"],plan[i-2]["scheme"])

    def test_below_required_counts_rejected(self):
        for key,value in (("repeats_per_scheme",4),("active_messages_per_run",29)):
            config=self.config()
            config[key]=value
            with self.assertRaises(ValueError):
                schedule(config)

    def test_statistics_quantiles_and_invalid_values(self):
        self.assertEqual(describe([1,4,3,2]),dict(n=4,min=1,max=4,median=2.5,mean=2.5,p95=None))
        self.assertEqual(describe(list(range(1,21)))["p95"],19)
        self.assertIsNone(describe(list(range(19)))["p95"])
        for bad in ([],[-1],[math.inf],[math.nan]):
            with self.assertRaises(ValueError):
                describe(bad)

    def test_hashes_immutable(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"data.json"
            p.write_text("{}")
            before=hashes(Path(tmp))
            p.write_text("{\"changed\":true}")
            self.assertNotEqual(before,hashes(Path(tmp)))

    def test_active_message_evidence(self):
        acks=[dict(message_id=str(i),sha256="h"+str(i),delivered=True,duplicate=False,
                   route=["s","r1","r2","t"],tunnel_id="one",duration_ms=1.0,attempt=1) for i in range(32)]
        acks[-1].update(tunnel_id="two",route=["s","r3","r4","t"])
        deliveries=[dict(phase="cold" if i==0 else "after_recovery" if i==31 else "active",
                         index=i,**v) for i,v in enumerate(acks)]
        relay=dict(first=acks[0],active=acks[1],active_deliveries=acks[1:-1],after=acks[-1],
                   cold_delivery_ms=1.0,active_delivery_ms=1.0,tunnel_build_ms=.5,rebuilt_ms=1.0,recovery_ms=2.0)
        events=[dict(event="message_received",**v) for v in acks]
        verify_messages(deliveries,relay,events,30)
        with self.assertRaises(ValueError):
            verify_messages(deliveries,relay,events+events[:1],30)
        bad=copy.deepcopy(deliveries)
        bad[2]["tunnel_id"]="two"
        bad_relay=copy.deepcopy(relay)
        bad_relay["active_deliveries"][1]["tunnel_id"]="two"
        with self.assertRaises(ValueError):
            verify_messages(bad,bad_relay,events,30)

    def test_graph_valid_svg_and_all_observations(self):
        root=ElementTree.fromstring(svg_chart("lookup_ms",{"star":[1,2,9],"ring":[4,5]}))
        ns={"s":"http://www.w3.org/2000/svg"}
        self.assertEqual(len(root.findall(".//s:circle",ns)),5)
        self.assertIn("n=3", "".join(root.itertext()))


if __name__=="__main__":
    unittest.main()
