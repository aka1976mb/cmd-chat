import asyncio
import socket
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
import json
import secrets # For nonces
import hashlib # For key derivation
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.asymmetric.dh import generate_parameters, ParameterWith<ctrl61>DomainParameters, ParameterNumbers
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


console = Console()

class ChatServer:
    def __init__(self, host='127.0.0.1', port=8888):
        self.host = host
        self.port = port
        self.clients = {}  # {writer: (reader, addr, dh_private_key, shared_key)}
        self.dh_parameters = self._generate_dh_parameters()

    def _generate_dh_parameters(self):
        console.print("[bold yellow]Generating Diffie-Hellman parameters... (This may take a moment)[/bold yellow]")
        # Use a common key size; 2048 is a good balance for prototyping
        parameters = dh.generate_parameters(generator=2, key_size=2048)
        console.print("[bold green]Diffie-Hellman parameters generated.[/bold green]")
        return parameters

    async def handle_client(self, reader, writer):
        addr = writer.get_extra_info('peername')
        console.print(f"[bold green]New connection from {addr}[/bold green]")
        
        # Server's ephemeral DH key for this client
        server_private_key = self.dh_parameters.generate_private_key()
        server_public_key = server_private_key.public_key()
        
        # Store client info with server's DH private key for this session
        self.clients[writer] = {"reader": reader, "addr": addr, "server_private_key": server_private_key, "shared_key": None}

        try:
            # 1. Send DH parameters and server's public key to client
            dh_params_pem = self._serialize_dh_parameters()
            server_public_key_pem = self._serialize_dh_public_key(server_public_key)

            exchange_data = {
                "type": "dh_exchange",
                "parameters": dh_params_pem.decode('utf-8'),
                "server_public_key": server_public_key_pem.decode('utf-8')
            }
            writer.write(json.dumps(exchange_data).encode('utf-8') + b'\n')
            await writer.drain()
            console.print(f"Sent DH params and server public key to {addr}")

            # 2. Receive client's public key
            client_public_key_data = await reader.readuntil(b'\n')
            client_public_key_json = json.loads(client_public_key_data.decode('utf-8'))
            
            if client_public_key_json.get("type") != "client_public_key":
                raise ValueError("Expected client public key, got different type.")

            client_public_key_pem = client_public_key_json["public_key"].encode('utf-8')
            client_public_key = serialization.load_pem_public_key(client_public_key_pem)
            console.print(f"Received client public key from {addr}")

            # 3. Derive shared secret
            shared_key = server_private_key.exchange(client_public_key)
            self.clients[writer]["shared_key"] = shared_key
            console.print(f"Derived shared secret with {addr}")

            # Send confirmation back to client (optional, but good for sync)
            confirmation = {"type": "dh_complete"}
            writer.write(json.dumps(confirmation).encode('utf-8') + b'\n')
            await writer.drain()
            console.print(f"Sent DH completion confirmation to {addr}")

            # 4. Receive client's chat public key
            client_chat_public_key_data = await reader.readuntil(b'\n')
            client_chat_public_key_json = json.loads(client_chat_public_key_data.decode('utf-8'))
            
            if client_chat_public_key_json.get("type") != "client_chat_public_key":
                raise ValueError("Expected client chat public key, got different type.")
            
            client_chat_public_key_pem = client_chat_public_key_json["public_key"].encode('utf-8')
            client_chat_public_key = serialization.load_pem_public_key(client_chat_public_key_pem)
            self.clients[writer]["client_chat_public_key"] = client_chat_public_key
            console.print(f"Received client chat public key from {addr}")

            # Send existing client chat public keys to the new client
            for other_writer, other_client_data in self.clients.items():
                if other_writer != writer and "client_chat_public_key" in other_client_data:
                    existing_client_chat_public_key_pem = self._serialize_dh_public_key(other_client_data["client_chat_public_key"])
                    existing_key_payload = {
                        "type": "peer_chat_public_key",
                        "addr": str(other_client_data["addr"]), # Send address to identify the peer
                        "public_key": existing_client_chat_public_key_pem.decode('utf-8')
                    }
                    writer.write(json.dumps(existing_key_payload).encode('utf-8') + b'\n')
                    await writer.drain()
                    console.print(f"Sent {other_client_data['addr']}'s chat public key to new client {addr}")

            # Broadcast new client's chat public key to all existing clients
            new_client_chat_public_key_payload = {
                "type": "peer_chat_public_key",
                "addr": str(addr), # Send address to identify the new peer
                "public_key": client_chat_public_key_json["public_key"] # Use already decoded string
            }
            for other_writer, other_client_data in self.clients.items():
                if other_writer != writer: # Don't send to self
                    other_writer.write(json.dumps(new_client_chat_public_key_payload).encode('utf-8') + b'\n')
                    await other_writer.drain()
                    console.print(f"Broadcasted new client {addr}'s chat public key to {other_client_data['addr']}")

            while True:
                data = await reader.readuntil(b'\n')
                if not data:
                    break
                message_str = data.decode().strip()

                try:
                    json_data = json.loads(message_str)
                    msg_type = json_data.get("type")

                    if msg_type == "encrypted_message":
                        recipient_addr_str = json_data["recipient"]
                        recipient_addr = tuple(eval(recipient_addr_str)) # Convert string representation of tuple

                        found_recipient = False
                        for client_writer, client_data in self.clients.items():
                            if client_data["addr"] == recipient_addr:
                                try:
                                    # Forward the entire encrypted JSON message to the intended recipient
                                    client_writer.write(message_str.encode('utf-8') + b'\n')
                                    await client_writer.drain()
                                    console.print(f"Relayed encrypted message from {addr} to {recipient_addr}")
                                    found_recipient = True
                                    break
                                except ConnectionError:
                                    console.print(f"[bold red]Failed to relay to {recipient_addr}: Connection Error.[/bold red]")
                                    pass # Connection will be cleaned up by its own handler
                        if not found_recipient:
                            console.print(f"[bold yellow]Recipient {recipient_addr} not found for encrypted message from {addr}.[/bold yellow]")
                    else:
                        # Handle other JSON types or treat as regular (non-E2EE) messages for now
                        # Or other control messages. For now, we'll just log
                        console.print(f"Received JSON (non-E2EE) from {addr}: {message_str}")
                        # If it's not an encrypted message, broadcast it as before (for non-E2EE chat)
                        await self.broadcast(f"Message from {addr}: {message_str}", writer)

                except json.JSONDecodeError:
                    # Not JSON, treat as a regular (non-E2EE) message
                    console.print(f"Received from {addr}: {message_str}")
                    await self.broadcast(f"Message from {addr}: {message_str}", writer)
        except asyncio.CancelledError:
            pass
        except Exception as e:
            console.print(f"[bold red]Error during E2EE setup or message handling with {addr}: {e}[/bold red]")
        finally:
            console.print(f"[bold red]Connection lost from {addr}[/bold red]")
            # Ensure proper cleanup if E2EE setup failed
            if writer in self.clients:
                del self.clients[writer]
            writer.close()
            await writer.wait_closed()
            
            # Inform other clients about disconnection
            disconnect_payload = {
                "type": "peer_disconnected",
                "addr": str(addr)
            }
            for other_writer, other_client_data in self.clients.items():
                try:
                    other_writer.write(json.dumps(disconnect_payload).encode('utf-8') + b'\n')
                    await other_writer.drain()
                except ConnectionError:
                    pass # Will be cleaned up by its own handler
            console.print(f"Broadcasted client {addr} disconnection.")

            # Removed the original broadcast about user leaving, as it's now handled by the peer_disconnected message.
            # await self.broadcast(f"User {addr} has left the chat.", writer) 
    def _serialize_dh_public_key(self, public_key):
        return public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def _serialize_dh_parameters(self):
        # Parameters are generated once, so we can serialize them once
        # and store as an attribute or return
        return self.dh_parameters.parameter_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.ParameterFormat.PKCS3
        )

        for writer, (reader, addr) in self.clients.items():
            if writer is not sender_writer:
                try:
                    writer.write(message.encode())
                    await writer.drain()
                except ConnectionError:
                    # The client is disconnected, we'll clean it up later
                    pass

    async def start(self):
        server = await asyncio.start_server(
            self.handle_client, self.host, self.port)

        addr = server.sockets[0].getsockname()
        console.print(Panel(
            Text(f"Server listening on {addr[0]}:{addr[1]}", justify="center"),
            title="[bold blue]Secure Chat Server[/bold blue]",
            border_style="blue"
        ))

        async with server:
            await server.serve_forever()

if __name__ == "__main__":
    chat_server = ChatServer()
    try:
        asyncio.run(chat_server.start())
    except KeyboardInterrupt:
        console.print("\n[bold orange]Server shutting down.[/bold orange]")
