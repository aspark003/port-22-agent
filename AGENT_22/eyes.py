import asyncio
from pathlib import Path
import json


async def watch(journal):
    journal_log = await asyncio.subprocess.create_subprocess_exec(
        *journal, stdout=asyncio.subprocess.PIPE,
    )

    async for line in journal_log.stdout:
        yield line.decode(errors='backslashreplace')


async def main(journal):
    async for line in watch(journal):
        entry = json.loads(line)
        entry = {k.strip('_'): v for k, v in entry.items()}
        yield json.dumps(entry, indent=4)


CURSOR_FILE = Path(__file__).resolve().parent / 'log' / 'eyes.cursor'

JOURNALCTL = [
    "journalctl", "-f", "--utc",
    "-o", "json",
    "-u", "ssh",
    f"--cursor-file={CURSOR_FILE}"
]

if __name__ == "__main__":
    async def _standalone():
        async for item in main(JOURNALCTL):
            print(item)

    asyncio.run(_standalone())