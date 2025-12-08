import asyncio
import json
import base64
import secrets
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.text import Text
from ..chat_crypto.crypto import CryptoManager

class ChatClient:
    def __init__(self, username, config):
        self.host = config['host']
        self.port = config['port']
        self.username = username
        self.reader = None
        self.writer = None
        self.crypto_manager = CryptoManager()
        self.peer_public_keys = {}
        self.peer_symmetric_keys = {}
        self.messages_rich = [] # Use rich.Text objects for messages
        self.layout = self.make_layout()
        self.console = Console()

    def make_layout(self):
        layout = Layout()
        layout.split(
            Layout(name="header", size=3),
            Layout(ratio=1, name="main"),
            Layout(size=3, name="footer"),
        )
        layout["main"].split_row(Layout(name="side"), Layout(name="body", ratio=2))
        layout["body"].split(Layout(name="content"), Layout(name="input_area", size=3))
        return layout

    def update_layout(self, message_panel, input_text):
        self.layout["header"].update(Panel(Text(f"Modern Secured CMD Chat - Logged in as {self.username}", justify="center"), title="[bold blue]Welcome[/bold blue]"))
        
        peer_list = Text("\n")
        if self.peer_public_keys:
            for peer_username in self.peer_public_keys.keys():
                key_status = " (Connected)" if peer_username in self.peer_symmetric_keys else ""
                peer_list.append(f"  - {peer_username}{key_status}\n", style="green")
        else:
            peer_list.append("  No other users online\n", style="dim")
            
        self.layout["side"].update(Panel(peer_list, title="[bold green]Online Peers[/bold green]"))
        self.layout["content"].update(message_panel)
        self.layout["footer"].update(Panel(Text(f"Connected to {self.host}:{self.port}", justify="left"), border_style="dim"))
        self.layout["input_area"].update(Panel(f"> {input_text}", title="[bold yellow]Your Message[/bold yellow]"))
        return self.layout

    async def connect(self):
        try:
            self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
            # Register with the server
            public_key_pem = self.crypto_manager.serialize_public_key()
            register_payload = {
                "type": "register",
                "username": self.username,
                "public_key": public_key_pem
            }
            self.writer.write(json.dumps(register_payload).encode() + b'\n')
            await self.writer.drain()
            self.messages_rich.append(Text("Registered with server.", style="green"))
            return True
        except ConnectionRefusedError:
            self.console.print(f"[bold red]Connection refused. Is the server running at {self.host}:{self.port}?[/bold red]")
            return False

    async def receive_messages(self):
        while True:
            try:
                data = await self.reader.readuntil(b'\n')
                message_str = data.decode().strip()
                json_data = json.loads(message_str)
                msg_type = json_data.get("type")

                if msg_type == "list_response":
                    self.handle_list_response(json_data)
                elif msg_type == "key_exchange":
                    await self.handle_key_exchange(json_data)
                elif msg_type == "chat":
                    self.handle_chat_message(json_data)
                elif msg_type == "error":
                    self.messages_rich.append(Text(f"Server Error: {json_data.get('message')}", style="bold red"))

            except (ConnectionResetError, asyncio.CancelledError):
                self.messages_rich.append(Text("Connection lost.", style="bold red"))
                break
            except Exception as e:
                self.messages_rich.append(Text(f"An error occurred: {e}", style="bold red"))
                break

    def handle_list_response(self, json_data):
        self.peer_public_keys = {}  # Clear existing keys
        client_list = json_data.get("clients", [])
        for client_info in client_list:
            peer_username = client_info.get("username")
            public_key_pem = client_info.get("public_key")
            if peer_username and public_key_pem and peer_username != self.username:
                try:
                    public_key = self.crypto_manager.deserialize_public_key(public_key_pem)
                    self.peer_public_keys[peer_username] = public_key
                except Exception as e:
                    self.messages_rich.append(Text(f"Failed to parse public key for {peer_username}: {e}", style="red"))
        
        online_usernames = list(self.peer_public_keys.keys())
        self.messages_rich.append(Text(f"Online users: {', '.join(online_usernames)}", style="yellow"))

    async def handle_key_exchange(self, json_data):
        from_username = json_data.get("from")
        encrypted_key_b64 = json_data.get("encrypted_key")
        encrypted_key = base64.b64decode(encrypted_key_b64)
        
        symmetric_key = self.crypto_manager.decrypt_symmetric_key(encrypted_key)
        self.peer_symmetric_keys[from_username] = symmetric_key
        self.messages_rich.append(Text(f"Established secure session with {from_username}.", style="italic green"))

    def handle_chat_message(self, json_data):
        from_username = json_data.get("from")
        encrypted_message = json_data.get("encrypted_message")
        
        if from_username in self.peer_symmetric_keys:
            symmetric_key = self.peer_symmetric_keys[from_username]
            decrypted_message = self.crypto_manager.decrypt_message(encrypted_message, symmetric_key)
            self.messages_rich.append(Text(f"{from_username}: {decrypted_message}", style="cyan"))
        else:
            self.messages_rich.append(Text(f"Received chat message from {from_username} but no session key established.", style="red"))

    async def send_chat_message(self, to_username, message):
        if to_username not in self.peer_symmetric_keys:
            self.messages_rich.append(Text(f"No secure session with {to_username}. Use /connect {to_username} to start one.", style="red"))
            return

        symmetric_key = self.peer_symmetric_keys[to_username]
        encrypted_message = self.crypto_manager.encrypt_message(message, symmetric_key)

        payload = {
            "type": "chat",
            "from": self.username,
            "to": to_username,
            "encrypted_message": encrypted_message
        }
        self.writer.write(json.dumps(payload).encode() + b'\n')
        await self.writer.drain()
        self.messages_rich.append(Text(f"You to {to_username}: {message}", style="bold cyan"))

    async def initiate_key_exchange(self, to_username):
        if to_username not in self.peer_public_keys:
            self.messages_rich.append(Text(f"Public key for {to_username} not found. Use /list to refresh users and keys.", style="red"))
            return

        peer_public_key = self.peer_public_keys.get(to_username)
        if not peer_public_key:
            self.messages_rich.append(Text(f"Error: Public key for {to_username} is not available.", style="bold red"))
            return
            
        symmetric_key = secrets.token_bytes(32)  # AES-256
        encrypted_symmetric_key = self.crypto_manager.encrypt_symmetric_key(symmetric_key, peer_public_key)
        encrypted_symmetric_key_b64 = base64.b64encode(encrypted_symmetric_key).decode('utf-8')

        payload = {
            "type": "key_exchange",
            "from": self.username,
            "to": to_username,
            "encrypted_key": encrypted_symmetric_key_b64
        }
        self.writer.write(json.dumps(payload).encode() + b'\n')
        await self.writer.drain()
        
        self.peer_symmetric_keys[to_username] = symmetric_key
        self.messages_rich.append(Text(f"Key exchange initiated with {to_username}.", style="italic green"))

    async def start(self):
        if not await self.connect():
            return

        receive_task = asyncio.create_task(self.receive_messages())
        
        input_text = ""
        with Live(self.update_layout(Panel(Text("..."), title="Chat"), ""), screen=True, redirect_stderr=False, refresh_per_second=4) as live:
            loop = asyncio.get_event_loop()
            while True:
                message_panel = Panel(
                    "\n".join(str(msg) for msg in self.messages_rich[-20:]), # Display last 20 messages
                    title="[bold green]Chat Room[/bold green]",
                    border_style="green"
                )
                live.update(self.update_layout(message_panel, input_text))

                try:
                    user_input = await loop.run_in_executor(None, lambda: input("> "))
                    
                    if user_input.lower().startswith('/list'):
                        self.writer.write(json.dumps({"type": "list"}).encode() + b'\n')
                        await self.writer.drain()
                    
                    elif user_input.lower().startswith('/connect'):
                        parts = user_input.split()
                        if len(parts) == 2:
                            to_username = parts[1]
                            await self.initiate_key_exchange(to_username)
                        else:
                            self.messages_rich.append(Text("Usage: /connect <username>", style="red"))
                    
                    elif user_input.lower().startswith('/chat'):
                        parts = user_input.split(maxsplit=2)
                        if len(parts) == 3:
                            to_username, message = parts[1], parts[2]
                            await self.send_chat_message(to_username, message)
                        else:
                            self.messages_rich.append(Text("Usage: /chat <username> <message>", style="red"))

                    elif user_input.lower() == '/quit':
                        break

                except EOFError:
                    break
        
        receive_task.cancel()
        self.writer.close()
        await self.writer.wait_closed()