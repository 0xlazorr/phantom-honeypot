import argparse
import asyncio
from phantom.logger import ThreatLogger
from phantom.ssh_trap import SSHTrap
from phantom.redis_trap import RedisTrap
from phantom.http_trap import HttpTrap

async def run_traps(traps: list):
    logger = ThreatLogger()
    active_traps = []

    try:
        if "ssh" in traps:
            ssh = SSHTrap(port=2222, logger=logger)
            await ssh.start()
            active_traps.append(ssh)

        if "redis" in traps:
            redis_s = RedisTrap(port=6380, logger=logger)
            await redis_s.start()
            active_traps.append(redis_s)

        if "http" in traps:
            http_s = HttpTrap(port=8080, logger=logger)
            await http_s.start()
            active_traps.append(http_s)

        if not active_traps:
            print("No valid traps selected. Choose from: ssh, redis, http.")
            return

        print("All honeypot deception traps activated. Press Ctrl+C to terminate.")
        await asyncio.gather(*[t.server.serve_forever() for t in active_traps if t.server is not None])
    except (asyncio.CancelledError, KeyboardInterrupt):
        pass
    finally:
        for trap in active_traps:
            await trap.stop()

def main():
    parser = argparse.ArgumentParser(description="Phantom Honeypot Sensor")
    subparsers = parser.add_subparsers(dest="command")

    start_p = subparsers.add_parser("start", help="Start deception traps")
    start_p.add_argument("--traps", default="ssh,redis,http", help="Comma-separated traps")

    args = parser.parse_args()
    if args.command == "start":
        trap_list = [t.strip().lower() for t in args.traps.split(",") if t.strip()]
        asyncio.run(run_traps(trap_list))
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
