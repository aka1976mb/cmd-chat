import asyncio
from rich.console import Console
from .server import ChatServer
from ..chat_utils.utils import load_config

def main():
    console = Console()
    config = load_config()
    chat_server = ChatServer(config['server'])
    try:
        asyncio.run(chat_server.start())
    except KeyboardInterrupt:
        console.print("\n[bold orange]Server shutting down.[/bold orange]")

if __name__ == "__main__":
    main()