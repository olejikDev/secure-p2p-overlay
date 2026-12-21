import argparse
import asyncio
import json
import logging
from overlay.config import Config
from overlay.node import Node


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("config")
    parser.add_argument("mode", choices=["serve", "ping", "dht-serve", "dht-lookup", "dht-state", "dht-publish", "dht-get", "dht-message", "dht-chat", "dht-history"])
    parser.add_argument("--target", help="64-character NodeID for dht-lookup or dht-get")
    parser.add_argument("--text", help="UTF-8 text for dht-message")
    args = parser.parse_args()
    if args.mode.startswith("dht-"):
        from overlay.secure import SecureConfig
        from overlay.tunnel import TunnelNode
        from overlay.records import record_key
        config = SecureConfig.load(args.config)
        if args.mode == "dht-history":
            import sqlite3
            db_path = (config.state_dir / "messages.sqlite3").resolve()
            if not db_path.exists():
                print("No local message history yet.")
                return 0
            with sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True) as db:
                db.row_factory = sqlite3.Row
                result = {"received": [dict(row) for row in db.execute("SELECT * FROM received ORDER BY at")],
                          "sent": [dict(row) for row in db.execute("SELECT * FROM sent ORDER BY at")]}
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        node = TunnelNode(config)
        await node.start()
        try:
            print("NodeID:", node.identity.node_id, flush=True)
            await node.join()
            if args.mode == "dht-serve":
                record, outcome = await node.publish_own_record()
                print("Published:", json.dumps(outcome.as_dict()), flush=True)
                await asyncio.Event().wait()
            elif args.mode in ("dht-message", "dht-chat"):
                if not args.target:
                    parser.error("message mode requires --target NodeID")
                if args.mode == "dht-message":
                    if not args.text:
                        parser.error("dht-message requires --text")
                    print(json.dumps(await node.manager.send(args.target, args.text), ensure_ascii=False))
                else:
                    # Interactive sender remains running for heartbeat/rebuild.
                    print("Enter messages; /quit exits.", flush=True)
                    while True:
                        text = await asyncio.to_thread(input, "> ")
                        if text == "/quit":
                            break
                        if text:
                            try:
                                print(json.dumps(await node.manager.send(args.target, text), ensure_ascii=False), flush=True)
                            except (OSError, ValueError, TimeoutError) as exc:
                                print("Delivery failed:", exc, flush=True)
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
