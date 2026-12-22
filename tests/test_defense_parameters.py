"""Regression tests for bounded, explicitly enabled defense parameters."""
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path

from overlay.config import Config
from overlay.discovery import DiscoveryConfig, DiscoveryNode
from overlay.identity import Identity
from overlay.protocol import ProtocolError
from overlay.routing import Contact, RoutingTable
from overlay.storage import StorageConfig, StoreResult
from overlay.tunnel import Route


class ParameterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.transport = Config("test", "127.0.0.1", 0, 0, 5, 1, 65536, 64, 1000)

    def contacts(self, n):
        out = []
        for i in range(n):
            key = Identity.load_or_create(self.root / f"contact{i}")
            out.append(Contact(key.node_id, key.public_key.hex(), "127.0.0.1", 9200+i))
        return out

    def test_baseline_config_stays_fixed(self):
        for kwargs in ({"k": 4}, {"replication_factor": 2}, {"alpha": 1}):
            with self.assertRaises(ValueError):
                StorageConfig(self.transport, self.root, **kwargs)

    def test_experimental_bounds(self):
        config = StorageConfig(self.transport, self.root, experimental_parameters=True)
        for k,r in ((2,2),(4,5),(8,8),(3,1)):
            self.assertEqual(replace(config,k=k,replication_factor=r).replication_factor,r)
        for kwargs in ({"k":1},{"k":9},{"k":True},{"replication_factor":0},
                       {"replication_factor":5},{"replication_factor":True}):
            with self.assertRaises(ValueError):
                replace(config,**kwargs)

    def test_variable_quorum(self):
        for r in (1,2,3,4,8):
            selected=[{"node_id":str(i)} for i in range(r)]
            quorum=r//2+1
            for accepted in (quorum-1,quorum):
                acks=[{"accepted":i<accepted} for i in range(r)]
                self.assertEqual(StoreResult("key",1,selected,acks,{},r).success,accepted==quorum)
            self.assertFalse(StoreResult("key",1,selected[:-1],[{"accepted":True}]*r,{},r).success)

    def test_experimental_contact_limit_interop(self):
        node=DiscoveryNode(DiscoveryConfig(self.transport,self.root/"node"))
        contacts=sorted(self.contacts(4),key=lambda c:int(c.node_id,16))
        raw=[c.as_dict() for c in contacts]
        with self.assertRaises(ProtocolError):
            node.parse_contacts(raw,"0"*64)
        node.config=replace(node.config,experimental_parameters=True,k=2)
        self.assertEqual(node.parse_contacts(raw,"0"*64),contacts)
        for bad in ([raw[0],raw[0]],raw[::-1],raw*3):
            with self.assertRaises(ProtocolError):
                node.parse_contacts(bad,"0"*64)

    def test_variable_routes_are_bounded_and_distinct(self):
        contacts=self.contacts(7)
        for count in (2,3,4):
            path=contacts[:count+2]
            route=Route.new(path)
            self.assertEqual(route.max_hops,count+1)
            self.assertEqual(Route.from_dict(route.as_dict()),route)
            for i in range(1,len(path)):
                route.position(path[i],path[i-1],i)
            with self.assertRaises(ProtocolError):
                replace(route,max_hops=count)
        for path in (contacts[:3],contacts,contacts[:4]+[contacts[0]]):
            with self.assertRaises(ProtocolError):
                Route.new(path)


class BucketResizeTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_bucket_resize_retains_most_recent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            own=Identity.load_or_create(root/"own").node_id
            table=RoutingTable(own,4)
            # Find four genuine keys in one bucket (highest XOR bit).
            contacts=[]
            for i in range(100):
                ident=Identity.load_or_create(root/str(i))
                c=Contact(ident.node_id,ident.public_key.hex(),"127.0.0.1",9300+i)
                if table.index(c.node_id)==255:
                    contacts.append(c)
                if len(contacts)==5:
                    break
            self.assertEqual(len(contacts),5)
            async def live(_): return True
            for c in contacts[:4]:
                await table.observe(c,live)
            self.assertEqual(await table.resize(2),[c.node_id for c in contacts[:2]])
            self.assertEqual(table.buckets[255],contacts[2:4])
            await table.resize(3)
            await table.observe(contacts[4],live)
            self.assertEqual(table.buckets[255],contacts[2:5])
