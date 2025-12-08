import asyncio
from .client import ChatClient
from ..chat_utils.utils import load_config

def main():
    config = load_config()
    try:
        username_input = input("Enter your username: ").strip()
        if not username_input:
            print("Username cannot be empty.")
        else:
            client = ChatClient(username=username_input, config=config['server'])
            asyncio.run(client.start())
    except KeyboardInterrupt:
        print("\nClient shutting down.")

if __name__ == "__main__":
    main()