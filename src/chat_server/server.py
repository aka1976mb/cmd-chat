import asyncio
import json
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

class ChatServer:
    def __init__(self, config):
        self.host = config['host']
        self.port = config['port']
        self.clients = {}  # {username: {"writer": writer, "public_key": public_key_str}}
        self.console = Console()

    async def handle_client(self, reader, writer):
        addr = writer.get_extra_info('peername')
        self.console.print(f"[bold green]New connection from {addr}[/bold green]")
        
        registered_username = None
        try:
            while True:
                data = await reader.readuntil(b'\n')
                if not data:
                    break
                
                message_str = data.decode().strip()
                try:
                    json_data = json.loads(message_str)
                    msg_type = json_data.get("type")

                    if msg_type == "register":
                        username = json_data.get("username")
                        public_key = json_data.get("public_key")
                        if username and public_key:
                            if username in self.clients:
                                error_payload = {"type": "error", "message": "Username already taken."}
                                writer.write(json.dumps(error_payload).encode() + b'\n')
                                await writer.drain()
                                self.console.print(f"[bold red]Registration failed for {addr}: Username '{username}' already taken.[/bold red]")
                                continue

                            self.clients[username] = {"writer": writer, "public_key": public_key}
                            registered_username = username
                            self.console.print(f"[bold green]User '{username}' registered from {addr}.[/bold green]")
                        else:
                            self.console.print(f"[bold red]Invalid register message from {addr}.[/bold red]")
                    
                    elif msg_type == "list":
                        online_clients_data = [
                            {"username": u, "public_key": c["public_key"]} 
                            for u, c in self.clients.items()
                        ]
                        response = {"type": "list_response", "clients": online_clients_data}
                        writer.write(json.dumps(response).encode() + b'\n')
                        await writer.drain()
                        self.console.print(f"Sent client list to '{registered_username or addr}'.")

                    elif msg_type in ["key_exchange", "chat"]:
                        to_username = json_data.get("to")
                        if to_username in self.clients:
                            recipient_writer = self.clients[to_username]["writer"]
                            try:
                                recipient_writer.write(data) # Forward the raw data
                                await recipient_writer.drain()
                                self.console.print(f"Relayed '{msg_type}' message from '{registered_username}' to '{to_username}'.")
                            except ConnectionError:
                                self.console.print(f"[bold red]Failed to relay message to '{to_username}': Connection Error.[/bold red]")
                        else:
                            error_payload = {"type": "error", "message": f"User '{to_username}' not found."}
                            writer.write(json.dumps(error_payload).encode() + b'\n')
                            await writer.drain()
                            self.console.print(f"[bold yellow]User '{to_username}' not found for message from '{registered_username}'.[/bold yellow]")
                    
                    else:
                        self.console.print(f"Received unknown JSON type from '{registered_username or addr}': {msg_type}")

                except json.JSONDecodeError:
                    self.console.print(f"Received non-JSON message from '{registered_username or addr}': {message_str}")

        except asyncio.CancelledError:
            pass # Normal shutdown
        except Exception as e:
            self.console.print(f"[bold red]Error with client {registered_username or addr}: {e}[/bold red]")
        finally:
            if registered_username and registered_username in self.clients:
                del self.clients[registered_username]
                self.console.print(f"[bold red]User '{registered_username}' from {addr} has disconnected.[/bold red]")
            else:
                self.console.print(f"[bold red]Connection from {addr} lost (was not fully registered).[/bold red]")
            
            writer.close()
            await writer.wait_closed()
    
    async def start(self):
        server = await asyncio.start_server(
            self.handle_client, self.host, self.port)

        addr = server.sockets[0].getsockname()
        self.console.print(Panel(
            Text(f"Server listening on {addr[0]}:{addr[1]}", justify="center"),
            title="[bold blue]Secure Chat Server[/bold blue]",
            border_style="blue"
        ))

        async with server:
            await server.serve_forever()