import argparse
import asyncio
import json
import logging
from overlay.config import Config
from overlay.node import Node


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("config")
    parser.add_argument("mode", choices=["serve", "ping", "dht-serve", "dht-lookup", "dht-state", "dht-publish", "dht-get"])
    parser.add_argument("--target", help="64-character NodeID for dht-lookup or dht-get")
    args = parser.parse_args()
    if args.mode.startswith("dht-"):
        from overlay.storage import StorageConfig, StorageNode
        from overlay.records import record_key
        node = StorageNode(StorageConfig.load(args.config))
        await node.start()
        try:
            print("NodeID:", node.identity.node_id, flush=True)
            await node.join()
            if args.mode == "dht-serve":
                record, outcome = await node.publish_own_record()
                print("Published:", json.dumps(outcome.as_dict()), flush=True)
                await asyncio.Event().wait()
            elif args.mode == "dht-publish":
                record, outcome = await node.publish_own_record(auto_republish=False)
                print(json.dumps({"record": record.as_dict(), "store": outcome.as_dict()}, indent=2))
                if not outcome.success:
                    return 1
            elif args.mode == "dht-get":
                if not args.target:
                    parser.error("dht-get requires --target")
                trace = await node.lookup_value(record_key(args.target))
                print(json.dumps(trace.as_dict(), indent=2))
                if trace.record is None:
                    return 1
            elif args.mode == "dht-state":
                print(json.dumps(node.export(), indent=2))
            else:
                if not args.target:
                    parser.error("dht-lookup requires --target")
                trace = await node.lookup_node(args.target)
                print(json.dumps(trace.as_dict(), indent=2))
                if trace.result is None:
                    return 1
        finally:
            await node.stop()
    else:
        node = Node(Config.load(args.config))
        if args.mode == "ping":
            server = await node.start()
            async with server:
                await node.ping()
        else:
            server = await node.start()
            async with server:
                await server.serve_forever()
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        pass
