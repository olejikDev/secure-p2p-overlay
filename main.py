import argparse
import asyncio
import json
import logging
from overlay.config import Config
from overlay.node import Node


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("config")
    parser.add_argument("mode", choices=["serve", "ping", "dht-serve", "dht-lookup", "dht-state"])
    parser.add_argument("--target", help="64-character NodeID for dht-lookup")
    args = parser.parse_args()
    if args.mode.startswith("dht-"):
        from overlay.discovery import DiscoveryConfig, DiscoveryNode
        node = DiscoveryNode(DiscoveryConfig.load(args.config))
        await node.start()
        try:
            print("NodeID:", node.identity.node_id, flush=True)
            await node.join()
            if args.mode == "dht-serve":
                await asyncio.Event().wait()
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
