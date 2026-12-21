from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from overlay.config import Config
from overlay.discovery import DiscoveryConfig, DiscoveryNode
from overlay.identity import Identity
from overlay.routing import Contact
from scripts.stage7_demo import load_configs, summarize


class ExperimentTests(unittest.TestCase):
    def test_only_one_changed_factor(self):
        a,b=load_configs().values()
        self.assertEqual((a["lookup_alpha"],b["lookup_alpha"]),(1,3))
        self.assertEqual({k:v for k,v in a.items() if k!="lookup_alpha"},
                         {k:v for k,v in b.items() if k!="lookup_alpha"})

    def test_config_preserves_mandatory_alpha(self):
        config=DiscoveryConfig(Config("test","127.0.0.1",0,0,2,1,65536,64,1000),Path("state/test"))
        self.assertEqual(config.alpha,3)
        with self.assertRaises(ValueError):
            replace(config,alpha=1)

    def test_hypothesis_can_be_rejected(self):
        rows=[{"lookup_alpha":1,"pair_id":1,"success":True,"duration_ms":2,"rpc_count":2,"iteration_count":2},
              {"lookup_alpha":3,"pair_id":1,"success":True,"duration_ms":4,"rpc_count":4,"iteration_count":2}]
        outcome=summarize(rows)
        self.assertFalse(outcome["hypothesis_supported"])
        self.assertEqual(outcome["median_paired_latency_delta_ms_alpha3_minus_alpha1"],2)
        rows[1]["duration_ms"]=1
        self.assertTrue(summarize(rows)["hypothesis_supported"])


class LookupAlphaTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root=Path(self.temp.name)
        self.node=DiscoveryNode(DiscoveryConfig(Config("source","127.0.0.1",0,0,2,1,65536,64,1000),root/"source"))
        contacts=[]
        for i in range(4):
            identity=Identity.load_or_create(root/f"peer{i}")
            contacts.append(Contact(identity.node_id,identity.public_key.hex(),"127.0.0.1",8500+i))
        self.target=contacts[-1]
        async def live(contact):
            return True
        for c in contacts[:3]:
            await self.node.routing.observe(c,live)
        # Controlled RPC replies for unit testing batch scheduling only.
        # The stage7 integration experiment uses actual secured TCP peers.
        async def find(contact,target):
            return contact,[] if contact==self.target else [self.target]
        self.node.find_node=find

    async def test_real_lookup_scheduler_batch_limit(self):
        sequential=await self.node.lookup_node(self.target.node_id,experimental_alpha=1)
        parallel=await self.node.lookup_node(self.target.node_id,experimental_alpha=3)
        normal=await self.node.lookup_node(self.target.node_id)
        self.assertIsNotNone(sequential.result)
        self.assertIsNotNone(parallel.result)
        self.assertTrue(sequential.experimental)
        self.assertEqual(sequential.lookup_alpha,1)
        self.assertEqual(max(len(i["queried"]) for i in sequential.iterations),1)
        self.assertEqual(max(len(i["queried"]) for i in parallel.iterations),3)
        self.assertEqual(normal.lookup_alpha,3)
        self.assertFalse(normal.experimental)
        self.assertEqual(normal.iterations,parallel.iterations)
        self.assertEqual(self.node.config.alpha,3)

    async def test_bad_override_rejected(self):
        for invalid in (0,2,4,True,"1"):
            with self.assertRaises(ValueError):
                await self.node.lookup_node(self.target.node_id,experimental_alpha=invalid)
